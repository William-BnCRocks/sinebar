const std = @import("std");
const auto_shrink = @import("auto_shrink.zig");
const bfs = @import("bfs.zig");
const env = @import("env.zig");
const shadow = @import("shadow.zig");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");
const verify = @import("verify.zig");

const testing = std.testing;

const ReactorState = struct {
    armed: bool = false,
    charge: u8 = 0,
    released: u8 = 0,
    pings: u8 = 0,

    fn arm(self: *ReactorState) void {
        self.armed = true;
    }

    fn disarm(self: *ReactorState) void {
        self.armed = false;
        self.charge = 0;
    }

    fn isArmed(self: *const ReactorState) bool {
        return self.armed;
    }

    fn canLoad(self: *const ReactorState, amount: u8) bool {
        return self.armed and self.charge + amount <= 16;
    }

    fn load(self: *ReactorState, amount: u8) void {
        self.charge += amount;
    }

    fn release(self: *ReactorState) void {
        self.released = self.charge;
        self.charge = 0;
    }

    fn ping(self: *ReactorState) void {
        self.pings = (self.pings + 1) % 4;
    }

    fn releaseIsSafe(self: *const ReactorState) bool {
        return self.released < 5;
    }

    fn chargeIsBounded(self: *const ReactorState) bool {
        return self.charge <= 16;
    }
};

const ReactorAction = union(enum) {
    ping,
    arm,
    disarm,
    load: u8,
    release,
};

const Reactor = verify.model(.{
    .name = "reactor",
    .State = ReactorState,
    .Action = ReactorAction,
    .init = ReactorState{},
    .actions = [_]ReactorAction{ .ping, .arm, .disarm, .{ .load = 1 }, .{ .load = 3 }, .{ .load = 4 }, .{ .load = 8 }, .release },
    .transitions = .{
        .ping = ReactorState.ping,
        .arm = ReactorState.arm,
        .disarm = ReactorState.disarm,
        .load = .{ .requires = ReactorState.canLoad, .apply = ReactorState.load },
        .release = .{ .requires = ReactorState.isArmed, .apply = ReactorState.release },
    },
    .invariants = .{
        .charge_is_bounded = ReactorState.chargeIsBounded,
        .release_is_safe = ReactorState.releaseIsSafe,
    },
});

const ReactorStep = trace.TraceStep(ReactorAction);
const ReactorShrinker = auto_shrink.BfsShrinker(Reactor, ReactorAction);

const CounterState = struct {
    value: u8 = 0,

    fn increment(self: *CounterState) void {
        self.value += 1;
    }

    fn belowLimit(self: *const CounterState) bool {
        return self.value < 10;
    }

    fn atLimit(self: *const CounterState) bool {
        return self.value == 10;
    }

    fn withinLimit(self: *const CounterState) bool {
        return self.value <= 10;
    }

    fn atOne(self: *const CounterState) bool {
        return self.value == 1;
    }

    fn atMostOne(self: *const CounterState) bool {
        return self.value <= 1;
    }
};

const CounterAction = enum { increment };

const Counter = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{},
    .transitions = .{ .increment = .{ .requires = CounterState.belowLimit, .apply = CounterState.increment } },
    .invariants = .{ .within_limit = CounterState.withinLimit },
    .terminal = CounterState.atLimit,
});

const DeadlockCounter = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{},
    .transitions = .{ .increment = .{ .requires = CounterState.belowLimit, .apply = CounterState.increment } },
    .invariants = .{ .within_limit = CounterState.withinLimit },
});

const QuiescentCounter = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{},
    .transitions = .{ .increment = .{ .requires = CounterState.belowLimit, .apply = CounterState.increment } },
    .invariants = .{ .within_limit = CounterState.withinLimit },
    .allow_deadlock = true,
});

const StopsAtOne = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{},
    .transitions = .{ .increment = CounterState.increment },
    .invariants = .{ .at_most_one = CounterState.atMostOne },
    .terminal = CounterState.atOne,
});

const PassesOne = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{},
    .transitions = .{ .increment = CounterState.increment },
    .invariants = .{ .at_most_one = CounterState.atMostOne },
});

const StuckStart = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{ .value = 10 },
    .transitions = .{ .increment = .{ .requires = CounterState.belowLimit, .apply = CounterState.increment } },
    .invariants = .{ .within_limit = CounterState.withinLimit },
});

const BrokenStart = verify.model(.{
    .State = CounterState,
    .Action = CounterAction,
    .init = CounterState{ .value = 11 },
    .transitions = .{ .increment = CounterState.increment },
    .invariants = .{ .within_limit = CounterState.withinLimit },
});

fn expectStepsEqual(expected: []const ReactorStep, actual: []const ReactorStep) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |want, got| {
        try testing.expect(std.meta.eql(want.action, got.action));
        try testing.expectEqualSlices(u8, &want.fault_plan.toBytes(), &got.fault_plan.toBytes());
    }
}

fn expectReleaseFailure(steps: []const ReactorStep, reproduces: bool) !void {
    const signature = ReactorShrinker.shrinkOracle(.{}, steps);
    const matched = if (signature) |found|
        std.mem.eql(u8, "release_is_safe", found.failed_invariant_id)
    else
        false;
    try testing.expectEqual(reproduces, matched);
}

fn expectReactorMinimal(steps: []const ReactorStep) !void {
    try testing.expect(steps.len > 0 and steps.len <= 16);
    try expectReleaseFailure(steps, true);

    var scratch: [16]ReactorStep = undefined;
    for (0..steps.len) |skip| {
        @memcpy(scratch[0..skip], steps[0..skip]);
        @memcpy(scratch[skip .. steps.len - 1], steps[skip + 1 ..]);
        try expectReleaseFailure(scratch[0 .. steps.len - 1], false);
    }
    for (steps, 0..) |step, idx| {
        for (Reactor.action_domain) |candidate| {
            if (std.meta.eql(candidate, step.action)) break;
            if (std.meta.activeTag(candidate) != std.meta.activeTag(step.action)) continue;
            @memcpy(scratch[0..steps.len], steps);
            scratch[idx].action = candidate;
            try expectReleaseFailure(scratch[0..steps.len], false);
        }
    }
}

fn buildNoisyTrace(out: []ReactorStep) void {
    std.debug.assert(out.len >= 40);
    for (out) |*step| step.* = .init(.ping);
    out[3] = .init(.arm);
    out[7] = .init(.{ .load = 8 });
    out[9] = .init(.release);
    out[11] = .init(.disarm);
    out[20] = .init(.arm);
    out[25] = .init(.{ .load = 3 });
    out[30] = .init(.{ .load = 8 });
    out[38] = .init(.release);
}

test "noisy failing sequence shrinks to the same minimal counterexample on every run" {
    var steps: [200]ReactorStep = undefined;
    buildNoisyTrace(&steps);

    var first = try ReactorShrinker.shrinkFailure(testing.allocator, &steps, null, .{}, .{});
    defer first.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 200), first.original_len);
    try testing.expectEqualStrings("release_is_safe", first.failingInvariant());
    try testing.expect(first.is_minimal);
    try testing.expectEqual(@as(usize, 3), first.steps.len);
    try expectReactorMinimal(first.steps);

    for (0..8) |_| {
        var again = try ReactorShrinker.shrinkFailure(testing.allocator, &steps, null, .{}, .{});
        defer again.deinit(testing.allocator);
        try expectStepsEqual(first.steps, again.steps);
        try testing.expectEqual(first.shrink_steps, again.shrink_steps);
    }
}

test "seeded walks find the injected fault and reproduce the same minimal trace" {
    const options: verify.ShadowOptions = .{ .seed = 0x5eed, .runs = 32, .steps_per_run = 96 };
    var first = try verify.verifyWalks(Reactor, testing.allocator, options);
    defer first.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, first.outcome);
    try testing.expectError(error.CounterexampleFound, first.expectNoFailure());
    try testing.expectEqualStrings("release_is_safe", first.failingInvariant().?);
    const found = first.counterexample.?;
    try testing.expect(found.is_minimal);
    try testing.expect(found.original_len > found.steps.len);
    try testing.expect(found.shrink_steps > 0);
    try expectReactorMinimal(found.steps);

    for (0..4) |_| {
        var again = try verify.verifyWalks(Reactor, testing.allocator, options);
        defer again.deinit(testing.allocator);
        try testing.expectEqual(first.failing_seed, again.failing_seed);
        try testing.expectEqual(first.runs, again.runs);
        try testing.expectEqual(found.original_len, again.counterexample.?.original_len);
        try testing.expectEqual(found.shrink_steps, again.counterexample.?.shrink_steps);
        try expectStepsEqual(found.steps, again.counterexample.?.steps);
    }
}

test "bfs verify reports the failing invariant with a replayable minimal trace" {
    var report = try verify.verify(Reactor, testing.allocator, .{});
    defer report.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, report.outcome);
    try testing.expectEqualStrings("release_is_safe", report.failingInvariant().?);
    const found = report.counterexample.?;
    try testing.expectEqual(@as(usize, 3), found.original_len);
    try testing.expectEqual(@as(usize, 3), found.steps.len);
    try testing.expect(found.shrink_steps > 0);
    try expectReactorMinimal(found.steps);
}

test "bfs verify distinguishes full exploration from state and depth bounds" {
    var full = try verify.verify(Counter, testing.allocator, .{});
    defer full.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.verified, full.outcome);
    try testing.expectEqual(@as(usize, 11), full.explored_states);
    try testing.expectEqual(@as(u32, 10), full.max_depth_reached);

    var by_states = try verify.verify(Counter, testing.allocator, .{ .max_states = 4 });
    defer by_states.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, by_states.outcome);
    try testing.expectEqual(@as(usize, 4), by_states.explored_states);

    var by_depth = try verify.verify(Counter, testing.allocator, .{ .max_depth = 3 });
    defer by_depth.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, by_depth.outcome);
    try testing.expectEqual(@as(u32, 3), by_depth.max_depth_reached);

    var shallow = try verify.verify(Reactor, testing.allocator, .{ .max_depth = 1 });
    defer shallow.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, shallow.outcome);
    try testing.expect(shallow.counterexample == null);
}

test "out of range verify and shrink bounds are rejected" {
    const alloc = testing.allocator;
    try testing.expectError(error.InvalidStateBound, verify.verify(Counter, alloc, .{ .max_states = 0 }));
    try testing.expectError(error.InvalidStateBound, verify.verify(Counter, alloc, .{ .max_states = verify.MAX_STATES + 1 }));
    try testing.expectError(error.InvalidDepthBound, verify.verify(Counter, alloc, .{ .max_depth = verify.MAX_DEPTH + 1 }));
    try testing.expectError(error.InvalidRunBound, verify.verifyWalks(Counter, alloc, .{ .runs = 0 }));
    try testing.expectError(error.InvalidRunLength, verify.verifyWalks(Counter, alloc, .{
        .steps_per_run = auto_shrink.MAX_TRACE_LEN + 1,
    }));

    const long = try alloc.alloc(ReactorStep, auto_shrink.MAX_TRACE_LEN + 1);
    defer alloc.free(long);
    @memset(long, .init(.ping));
    try testing.expectError(error.TraceTooLong, ReactorShrinker.shrinkFailure(alloc, long, null, .{}, .{}));
    try testing.expectError(error.FailureNotReproduced, ReactorShrinker.shrinkFailure(alloc, long[0..4], null, .{}, .{}));
    try testing.expectError(error.ShrinkBudgetTooLarge, ReactorShrinker.shrinkFailure(alloc, long[0..4], null, .{}, .{
        .max_steps = auto_shrink.MAX_SHRINK_STEPS + 1,
    }));
    try testing.expectError(error.ZeroEvalBudget, ReactorShrinker.shrinkFailure(alloc, long[0..4], null, .{}, .{
        .max_steps = 0,
    }));
}

test "every shrink budget is respected and still yields a failing trace" {
    var steps: [40]ReactorStep = undefined;
    buildNoisyTrace(&steps);
    var full = try ReactorShrinker.shrinkFailure(testing.allocator, &steps, null, .{}, .{});
    defer full.deinit(testing.allocator);

    for (1..full.shrink_steps + 2) |budget| {
        var partial = try ReactorShrinker.shrinkFailure(testing.allocator, &steps, null, .{}, .{ .max_steps = budget });
        defer partial.deinit(testing.allocator);
        try testing.expect(partial.shrink_steps <= budget);
        try expectReleaseFailure(partial.steps, true);
        if (partial.is_minimal) try expectReactorMinimal(partial.steps);
        if (budget > full.shrink_steps) try testing.expect(partial.is_minimal);
    }
}

test "deadlock is a failure unless the model allows it" {
    var stuck = try verify.verify(DeadlockCounter, testing.allocator, .{});
    defer stuck.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, stuck.outcome);
    try testing.expectEqualStrings(auto_shrink.deadlock_code, stuck.failingInvariant().?);
    try testing.expectEqual(@as(usize, 10), stuck.counterexample.?.steps.len);

    var quiescent = try verify.verify(QuiescentCounter, testing.allocator, .{});
    defer quiescent.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.verified, quiescent.outcome);
}

test "seeded walks stop at a terminal state" {
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 2 };
    var stopped = try verify.verifyWalks(StopsAtOne, testing.allocator, options);
    defer stopped.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, stopped.outcome);
    try testing.expect(stopped.counterexample == null);

    var unbounded = try verify.verifyWalks(PassesOne, testing.allocator, options);
    defer unbounded.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, unbounded.outcome);
    try testing.expectEqualStrings("at_most_one", unbounded.failingInvariant().?);

    const Shrinker = auto_shrink.ShadowShrinker(StopsAtOne, verify.ModelSut(StopsAtOne), CounterAction);
    const steps: [2]trace.TraceStep(CounterAction) = @splat(.init(.increment));
    const walk = try Shrinker.runWalk(&steps, .{});
    try testing.expectEqual(@as(usize, 1), walk.steps_executed);
    try testing.expect(walk.boundary == .terminal);
    try testing.expectError(
        error.FailureNotReproduced,
        Shrinker.shrinkFailure(testing.allocator, &steps, null, .{}, .{}),
    );
}

test "seeded walks report deadlock unless the model allows it" {
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 12 };
    var stuck = try verify.verifyWalks(DeadlockCounter, testing.allocator, options);
    defer stuck.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, stuck.outcome);
    try testing.expectEqualStrings(auto_shrink.deadlock_code, stuck.failingInvariant().?);
    const found = stuck.counterexample.?;
    try testing.expectEqual(@as(usize, 10), found.original_len);
    try testing.expectEqual(@as(usize, 10), found.steps.len);
    try testing.expect(found.is_minimal);
    try testing.expectEqual(bfs.BfsStatus.deadlock, bfs.replayTraceFor(DeadlockCounter, found.steps, .{}).status);

    var quiescent = try verify.verifyWalks(QuiescentCounter, testing.allocator, options);
    defer quiescent.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, quiescent.outcome);
    try testing.expect(quiescent.counterexample == null);

    var at_start = try verify.verifyWalks(StuckStart, testing.allocator, options);
    defer at_start.deinit(testing.allocator);
    try testing.expectEqualStrings(auto_shrink.deadlock_code, at_start.failingInvariant().?);
    try testing.expectEqual(@as(usize, 0), at_start.counterexample.?.steps.len);
}

fn UnconditionalCounter(comptime stops_at_one: bool) type {
    return struct {
        pub const State = CounterState;
        pub const Action = CounterAction;
        pub const name: []const u8 = "unconditional_counter";
        pub const action_domain: []const Action = &.{.increment};
        pub const max_actions: usize = 1;

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .increment;
            return out[0..1];
        }

        pub fn step(state: *State, _: Action) verify.PreconditionError!void {
            if (state.atOne()) return error.PreconditionFailed;
            state.increment();
        }

        pub fn isTerminal(state: *const State) bool {
            return stops_at_one and state.atOne();
        }
    };
}

test "seeded walks report deadlock when every enumerated action rejects" {
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 4 };
    const Stuck = UnconditionalCounter(false);
    var stuck = try verify.verifyWalks(Stuck, testing.allocator, options);
    defer stuck.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, stuck.outcome);
    try testing.expectEqualStrings(auto_shrink.deadlock_code, stuck.failingInvariant().?);
    const found = stuck.counterexample.?;
    try testing.expectEqual(@as(usize, 1), found.original_len);
    try testing.expectEqual(@as(usize, 1), found.steps.len);
    const replay = bfs.replayTraceFor(Stuck, found.steps, .{});
    try testing.expectEqual(bfs.BfsStatus.deadlock, replay.status);
    try testing.expectEqual(@as(u8, 1), replay.final_state.value);

    var stopped = try verify.verifyWalks(UnconditionalCounter(true), testing.allocator, options);
    defer stopped.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, stopped.outcome);
}

test "walk boundary checks never step a model state that owns mutable memory" {
    const HeapCounter = struct {
        pub const State = struct {
            cell: *u8,

            pub fn canonicalView(self: *const State) u8 {
                return self.cell.*;
            }
        };

        pub fn init(allocator: std.mem.Allocator) !State {
            const cell = try allocator.create(u8);
            cell.* = 0;
            return .{ .cell = cell };
        }

        pub fn deinit(state: *State, allocator: std.mem.Allocator) void {
            allocator.destroy(state.cell);
        }

        pub fn actions(_: *const State, out: []CounterAction) []const CounterAction {
            out[0] = .increment;
            return out[0..1];
        }

        pub fn step(state: *State, _: CounterAction) void {
            state.cell.* += 1;
        }
    };
    const HeapSut = struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        state: HeapCounter.State,

        pub fn init(allocator: std.mem.Allocator) !Self {
            return .{ .allocator = allocator, .state = try HeapCounter.init(allocator) };
        }

        pub fn deinit(self: *Self) void {
            HeapCounter.deinit(&self.state, self.allocator);
        }

        pub fn step(self: *Self, action: CounterAction) void {
            HeapCounter.step(&self.state, action);
        }

        pub fn projectToModel(self: *const Self) HeapCounter.State {
            return self.state;
        }
    };
    const steps: [3]trace.TraceStep(CounterAction) = @splat(.init(.increment));
    const walk = try auto_shrink.ShadowShrinker(HeapCounter, HeapSut, CounterAction).runWalk(&steps, .{});
    try testing.expect(walk.signature == null);
    try testing.expect(walk.boundary == .open);
    try testing.expectEqual(@as(usize, 3), walk.steps_executed);
}

const FullDisk = struct {
    pub const State = CounterState;
    pub const Action = CounterAction;
    pub const name: []const u8 = "full_disk";
    pub const action_domain: []const Action = &.{.increment};
    pub const max_actions: usize = 1;

    pub fn init() State {
        return .{};
    }

    pub fn actions(_: *const State, out: []Action) []const Action {
        out[0] = .increment;
        return out[0..1];
    }

    pub fn step(state: *State, _: Action) error{ PreconditionFailed, DiskFull }!void {
        if (state.atOne()) return error.DiskFull;
        state.increment();
    }
};

test "seeded walks treat operational model errors as enabled actions" {
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 4 };
    var agreed = try verify.verifyWalks(FullDisk, testing.allocator, options);
    defer agreed.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.bound_reached, agreed.outcome);
    try testing.expect(agreed.counterexample == null);

    const steps: [4]trace.TraceStep(CounterAction) = @splat(.init(.increment));
    const walk = try auto_shrink.ShadowShrinker(FullDisk, verify.ModelSut(FullDisk), CounterAction).runWalk(&steps, .{});
    try testing.expect(walk.boundary == .open);
    try testing.expectEqual(@as(usize, 4), walk.steps_executed);

    const SilentSut = struct {
        const Self = @This();

        state: CounterState = .{},

        pub fn init() Self {
            return .{};
        }

        pub fn step(self: *Self, _: CounterAction) void {
            if (!self.state.atOne()) self.state.increment();
        }

        pub fn projectToModel(self: *const Self) CounterState {
            return self.state;
        }
    };
    var silent = try verify.verifyShadow(FullDisk, SilentSut, testing.allocator, options);
    defer silent.deinit(testing.allocator);
    const found = silent.counterexample.?;
    try testing.expect(found.signature.failure_kind == .missing_expected_error);
    try testing.expectEqualStrings("DiskFull", found.signature.expected_error_code);
    try testing.expectEqual(@as(usize, 2), found.steps.len);
}

fn PlannedCounter(comptime PlanArg: type, comptime candidate_plan: env.StepFaultPlan) type {
    return struct {
        pub const State = CounterState;
        pub const Action = CounterAction;
        pub const name: []const u8 = "planned_counter";
        pub const action_domain: []const Action = &.{.increment};
        pub const max_actions: usize = 1;

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .increment;
            return out[0..1];
        }

        pub fn traceFaultPlan(_: Action) env.StepFaultPlan {
            return candidate_plan;
        }

        pub fn step(state: *State, _: Action, fault_plan: PlanArg) verify.PreconditionError!void {
            if (state.atOne() and fault_plan.mono_delta_ns == 0) return error.PreconditionFailed;
            if (!state.atOne()) state.increment();
        }
    };
}

const PlannedSut = struct {
    const Self = @This();

    state: CounterState = .{},
    last_mono_ns: u64 = 0,

    pub fn init() Self {
        return .{};
    }

    pub fn step(self: *Self, e: *env.Env, _: CounterAction) verify.PreconditionError!void {
        const elapsed = e.clock.mono_ns - self.last_mono_ns;
        self.last_mono_ns = e.clock.mono_ns;
        if (self.state.atOne() and elapsed == 0) return error.PreconditionFailed;
        if (!self.state.atOne()) self.state.increment();
    }

    pub fn projectToModel(self: *const Self) CounterState {
        return self.state;
    }
};

test "seeded walks report deadlock when a fault plan step rejects every action" {
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 4 };
    inline for (.{ env.StepFaultPlan, *const env.StepFaultPlan }) |PlanArg| {
        const Stuck = PlannedCounter(PlanArg, .none);
        var stuck = try verify.verifyShadow(Stuck, PlannedSut, testing.allocator, options);
        defer stuck.deinit(testing.allocator);
        try testing.expectEqualStrings(auto_shrink.deadlock_code, stuck.failingInvariant().?);
        const found = stuck.counterexample.?;
        try testing.expectEqual(@as(usize, 1), found.steps.len);
        try testing.expectEqual(bfs.BfsStatus.deadlock, bfs.replayTraceFor(Stuck, found.steps, .{}).status);

        var open = try verify.verifyShadow(PlannedCounter(PlanArg, .withClock(1, 0)), PlannedSut, testing.allocator, options);
        defer open.deinit(testing.allocator);
        try testing.expectEqual(verify.Outcome.bound_reached, open.outcome);
    }
}

test "seeded walks execute the fault plan the boundary probe assumes" {
    const Model = struct {
        const Base = PlannedCounter(env.StepFaultPlan, .withClock(1, 0));
        pub const State = Base.State;
        pub const Action = Base.Action;
        pub const name = Base.name;
        pub const action_domain = Base.action_domain;
        pub const max_actions = Base.max_actions;
        pub const init = Base.init;
        pub const actions = Base.actions;
        pub const traceFaultPlan = Base.traceFaultPlan;

        pub fn step(state: *State, _: Action, fault_plan: env.StepFaultPlan) verify.PreconditionError!void {
            if (fault_plan.mono_delta_ns == 0) return error.PreconditionFailed;
            state.increment();
        }

        pub fn checkInvariants(state: *const State) ?[]const u8 {
            return if (state.value >= 3) "below_three" else null;
        }
    };
    const Sut = struct {
        const Self = @This();

        state: CounterState = .{},
        last_mono_ns: u64 = 0,

        pub fn init() Self {
            return .{};
        }

        pub fn step(self: *Self, e: *env.Env, action: CounterAction) verify.PreconditionError!void {
            const elapsed = e.clock.mono_ns - self.last_mono_ns;
            self.last_mono_ns = e.clock.mono_ns;
            return Model.step(&self.state, action, .withClock(elapsed, 0));
        }

        pub fn projectToModel(self: *const Self) CounterState {
            return self.state;
        }
    };
    var report = try verify.verifyShadow(Model, Sut, testing.allocator, .{ .runs = 1, .steps_per_run = 8 });
    defer report.deinit(testing.allocator);
    try testing.expectEqualStrings("below_three", report.failingInvariant().?);
    try testing.expectEqual(@as(usize, 3), report.counterexample.?.steps.len);
}

test "walk boundary checks honor the fault plan of the next explicit step" {
    const Step = trace.TraceStep(CounterAction);
    const planned: Step = .{ .action = .increment, .fault_plan = .withClock(1, 0) };
    const plain: Step = .init(.increment);
    inline for (.{ env.StepFaultPlan, *const env.StepFaultPlan }) |PlanArg| {
        const Stuck = auto_shrink.ShadowShrinker(PlannedCounter(PlanArg, .none), PlannedSut, CounterAction);
        const kept = try Stuck.runWalk(&.{ plain, planned, planned, plain }, .{});
        try testing.expect(kept.boundary == .deadlock);
        try testing.expectEqualStrings(auto_shrink.deadlock_code, kept.signature.?.error_code);
        try testing.expectEqual(@as(usize, 3), kept.steps_executed);

        const rejected = try Stuck.runWalk(&.{ plain, plain, planned }, .{});
        try testing.expect(rejected.boundary == .deadlock);
        try testing.expectEqual(@as(usize, 1), rejected.steps_executed);

        const Open = auto_shrink.ShadowShrinker(PlannedCounter(PlanArg, .withClock(1, 0)), PlannedSut, CounterAction);
        const open = try Open.runWalk(&.{ plain, plain, planned }, .{});
        try testing.expect(open.boundary == .open);
        try testing.expect(open.signature == null);
        try testing.expectEqual(@as(usize, 3), open.steps_executed);
    }
}

test "walk boundary checks honor isEnabled over non-default explicit fault plans" {
    const Step = trace.TraceStep(CounterAction);
    const planned: Step = .{ .action = .increment, .fault_plan = .withClock(1, 0) };
    inline for (.{ env.StepFaultPlan, *const env.StepFaultPlan }) |PlanArg| {
        const Base = PlannedCounter(PlanArg, .none);
        const Model = struct {
            pub const State = Base.State;
            pub const Action = Base.Action;
            pub const name = Base.name;
            pub const action_domain = Base.action_domain;
            pub const max_actions = Base.max_actions;
            pub const init = Base.init;
            pub const actions = Base.actions;
            pub const traceFaultPlan = Base.traceFaultPlan;
            pub const step = Base.step;

            pub fn isEnabled(state: *const State, action: Action) bool {
                return action == .increment and !state.atOne();
            }
        };
        const Shrinker = auto_shrink.ShadowShrinker(Model, PlannedSut, CounterAction);
        const walk = try Shrinker.runWalk(&.{ .init(.increment), planned }, .{});
        try testing.expect(walk.boundary == .deadlock);
        try testing.expectEqualStrings(auto_shrink.deadlock_code, walk.signature.?.error_code);
        try testing.expectEqual(@as(usize, 1), walk.steps_executed);
    }
}

test "walk boundary checks give clock driven steps the current clock" {
    const Model = struct {
        pub const State = CounterState;

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []CounterAction) []const CounterAction {
            out[0] = .increment;
            return out[0..1];
        }

        pub fn step(state: *State, clock: *const env.VirtualClock, _: CounterAction) verify.PreconditionError!void {
            if (clock.mono_ns >= 10) return error.PreconditionFailed;
            state.increment();
        }
    };
    const Sut = struct {
        const Self = @This();

        state: CounterState = .{},

        pub fn init() Self {
            return .{};
        }

        pub fn step(self: *Self, e: *env.Env, action: CounterAction) verify.PreconditionError!void {
            return Model.step(&self.state, &e.clock, action);
        }

        pub fn projectToModel(self: *const Self) CounterState {
            return self.state;
        }
    };
    const steps: [4]trace.TraceStep(CounterAction) = @splat(.{ .action = .increment, .fault_plan = .withClock(3, 0) });
    const walk = try auto_shrink.ShadowShrinker(Model, Sut, CounterAction).runWalk(&steps, .{ .initial_mono_ns = 4 });
    try testing.expect(walk.boundary == .deadlock);
    try testing.expectEqual(@as(usize, 2), walk.steps_executed);
}

const HeapAction = enum { refuse, increment };

fn HeapModel(comptime limit: u8, comptime declares_enabled: bool) type {
    const Cells = struct { value: u8 = 0, refused: u8 = 0, ooms: u8 = 0 };
    const Base = struct {
        pub const State = struct {
            cells: *Cells,

            pub fn canonicalView(self: *const @This()) Cells {
                return self.cells.*;
            }
        };
        pub const Action = HeapAction;
        pub const name: []const u8 = "heap_model";
        pub const action_domain: []const Action = &.{ .refuse, .increment };
        pub const max_actions: usize = 2;

        pub fn init(allocator: std.mem.Allocator) !State {
            const cells = try allocator.create(Cells);
            cells.* = .{};
            return .{ .cells = cells };
        }

        pub fn deinit(state: *State, allocator: std.mem.Allocator) void {
            allocator.destroy(state.cells);
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .refuse;
            out[1] = .increment;
            return out[0..2];
        }

        pub fn step(state: *State, action: Action) verify.PreconditionError!void {
            if (action == .refuse or (!declares_enabled and state.cells.value >= limit)) {
                state.cells.refused += 1;
                return error.PreconditionFailed;
            }
            state.cells.value += 1;
        }

        pub fn onOom(state: *State) void {
            state.cells.ooms +%= 1;
        }
    };
    if (!declares_enabled) return Base;
    return struct {
        pub const State = Base.State;
        pub const Action = Base.Action;
        pub const name = Base.name;
        pub const action_domain = Base.action_domain;
        pub const max_actions = Base.max_actions;
        pub const init = Base.init;
        pub const deinit = Base.deinit;
        pub const actions = Base.actions;
        pub const step = Base.step;
        pub const onOom = Base.onOom;

        pub fn isEnabled(state: *const State, action: Action) bool {
            return action == .increment and state.cells.value < limit;
        }
    };
}

fn HeapModelSut(comptime Model: type) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        state: Model.State,

        pub fn init(allocator: std.mem.Allocator) !Self {
            return .{ .allocator = allocator, .state = try Model.init(allocator) };
        }

        pub fn deinit(self: *Self) void {
            Model.deinit(&self.state, self.allocator);
        }

        pub fn step(self: *Self, action: HeapAction) error{ PreconditionFailed, OutOfMemory }!void {
            const scratch = self.allocator.create(u8) catch |err| {
                Model.onOom(&self.state);
                return err;
            };
            defer self.allocator.destroy(scratch);
            return Model.step(&self.state, action);
        }

        pub fn projectToModel(self: *const Self) Model.State {
            return self.state;
        }
    };
}

test "seeded walks report deadlock for mutable pointer states without touching them" {
    inline for (.{ false, true }) |declares_enabled| {
        const Model = HeapModel(2, declares_enabled);
        const Sut = HeapModelSut(Model);
        const Shrinker = auto_shrink.ShadowShrinker(Model, Sut, HeapAction);
        const Step = trace.TraceStep(HeapAction);

        var stuck = try verify.verifyShadow(Model, Sut, testing.allocator, .{ .runs = 1, .steps_per_run = 32 });
        defer stuck.deinit(testing.allocator);
        try testing.expectEqualStrings(auto_shrink.deadlock_code, stuck.failingInvariant().?);
        try testing.expectEqual(@as(usize, 2), stuck.counterexample.?.steps.len);

        const steps = [_]Step{
            .init(.refuse),
            .{ .action = .increment, .fault_plan = .withOom(0) },
            .init(.increment),
            .init(.refuse),
            .init(.increment),
            .init(.increment),
        };
        const early = try Shrinker.runWalk(steps[0..4], .{});
        try testing.expect(early.signature == null);
        try testing.expect(early.boundary == .open);
        const walk = try Shrinker.runWalk(&steps, .{});
        try testing.expectEqualStrings(auto_shrink.deadlock_code, walk.signature.?.error_code);
        try testing.expect(walk.boundary == .deadlock);
        try testing.expectEqual(@as(usize, 5), walk.steps_executed);
    }
}

test "seeded walks surface replay storage exhaustion instead of an open boundary" {
    const Model = HeapModel(2, false);
    const Sut = HeapModelSut(Model);
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 32 };
    var starved = options;
    starved.shadow.replay_allocator = testing.failing_allocator;
    try testing.expectError(error.OutOfMemory, verify.verifyShadow(Model, Sut, testing.allocator, starved));

    var storage: [4]u8 = undefined;
    var live_only = std.heap.FixedBufferAllocator.init(&storage);
    var independent = options;
    independent.shadow.model_allocator = live_only.allocator();
    var stuck = try verify.verifyShadow(Model, Sut, testing.allocator, independent);
    defer stuck.deinit(testing.allocator);
    try testing.expectEqualStrings(auto_shrink.deadlock_code, stuck.failingInvariant().?);
}

const ReplayFault = enum { init_error, diverges, step_allocation };

fn UnreplayableModel(comptime fault: ReplayFault) type {
    return struct {
        const Base = HeapModel(0, false);
        const Self = @This();
        var inits: usize = 0;

        pub const State = struct {
            base: Base.State,
            allocator: std.mem.Allocator,

            pub fn canonicalView(self: *const State) u8 {
                return self.base.cells.value;
            }
        };
        pub const Action = Base.Action;
        pub const name: []const u8 = "unreplayable_model";
        pub const action_domain = Base.action_domain;
        pub const max_actions = Base.max_actions;

        pub fn init(allocator: std.mem.Allocator) !State {
            const replaying = Self.inits > 0;
            Self.inits += 1;
            if (fault == .init_error and replaying) return error.ReplayUnavailable;
            const state: State = .{ .base = try Base.init(allocator), .allocator = allocator };
            if (fault == .diverges and replaying) state.base.cells.value = 1;
            return state;
        }

        pub fn deinit(state: *State) void {
            Base.deinit(&state.base, state.allocator);
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            return Base.actions(&state.base, out);
        }

        pub fn step(state: *State, action: Action) error{ PreconditionFailed, OutOfMemory }!void {
            if (fault == .step_allocation) {
                const scratch = try state.allocator.create(u64);
                defer state.allocator.destroy(scratch);
                return Base.step(&state.base, action);
            }
            return Base.step(&state.base, action);
        }
    };
}

fn UnreplayableSut(comptime Model: type) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        base: Model.Base.State,

        pub fn init(allocator: std.mem.Allocator) !Self {
            return .{ .allocator = allocator, .base = try Model.Base.init(allocator) };
        }

        pub fn deinit(self: *Self) void {
            Model.Base.deinit(&self.base, self.allocator);
        }

        pub fn step(self: *Self, action: HeapAction) verify.PreconditionError!void {
            return Model.Base.step(&self.base, action);
        }

        pub fn projectToModel(self: *const Self) Model.State {
            return .{ .base = self.base, .allocator = self.allocator };
        }
    };
}

test "seeded walks surface model replay failures instead of an open boundary" {
    const options: verify.ShadowOptions = .{ .runs = 1, .steps_per_run = 4 };
    inline for (.{
        .{ ReplayFault.init_error, error.ModelReplayInitFailed },
        .{ ReplayFault.diverges, error.ModelReplayDiverged },
    }) |case| {
        const Model = UnreplayableModel(case[0]);
        Model.inits = 0;
        try testing.expectError(case[1], verify.verifyShadow(Model, UnreplayableSut(Model), testing.allocator, options));
    }

    const Model = UnreplayableModel(.step_allocation);
    var storage: [4]u8 align(8) = undefined;
    var init_only = std.heap.FixedBufferAllocator.init(&storage);
    var starved = options;
    starved.shadow.replay_allocator = init_only.allocator();
    try testing.expectError(
        error.OutOfMemory,
        verify.verifyShadow(Model, UnreplayableSut(Model), testing.allocator, starved),
    );
}

test "walks longer than the replay capacity report an explicit error" {
    const Model = HeapModel(255, false);
    const Shrinker = auto_shrink.ShadowShrinker(Model, HeapModelSut(Model), HeapAction);
    const Unbounded = auto_shrink.ShadowShrinker(FullDisk, verify.ModelSut(FullDisk), CounterAction);
    const Observed = trace.TraceStep(HeapAction);
    const steps = try testing.allocator.alloc(Observed, auto_shrink.MAX_TRACE_LEN + 1);
    defer testing.allocator.free(steps);
    @memset(steps, .{ .action = .increment, .fault_plan = .withOom(0) });
    try testing.expectError(error.TraceTooLong, Shrinker.runWalk(steps, .{}));

    const pointer_free: [auto_shrink.MAX_TRACE_LEN + 1]trace.TraceStep(CounterAction) = @splat(.init(.increment));
    const walk = try Unbounded.runWalk(&pointer_free, .{});
    try testing.expectEqual(pointer_free.len, walk.steps_executed);
}

test "shadow shrinking preserves the original projection mismatch detail" {
    const Action = union(enum) { add: u8 };
    const Model = struct {
        pub const State = struct { total: u32 = 0 };

        pub fn init() State {
            return .{};
        }

        pub fn step(state: *State, action: Action) void {
            state.total += action.add;
        }
    };
    const Sut = struct {
        const Self = @This();

        state: Model.State = .{},

        pub fn init() Self {
            return .{};
        }

        pub fn step(self: *Self, action: Action) void {
            Model.step(&self.state, action);
        }

        pub fn projectToModel(self: *const Self) Model.State {
            return .{ .total = if (self.state.total >= 10) self.state.total + 1 else self.state.total };
        }

        pub fn failureTriggerId(_: *const Self) []const u8 {
            return "overflow";
        }
    };
    const steps = [_]trace.TraceStep(Action){ .init(.{ .add = 4 }), .init(.{ .add = 90 }) };
    var detail_buf: [256]u8 = @splat(0);
    const config: shadow.ShadowConfig = .{ .detail_buffer = &detail_buf, .trigger_buffer = &detail_buf };
    const summary = shadow.ShadowRunner(Model, Sut, Action).runTrace(&steps, config);
    const detail = summary.failure.?.mismatch_detail;
    try testing.expect(std.mem.indexOf(u8, detail, "95") != null);
    try testing.expect(detail.ptr == &detail_buf);
    const original = detail_buf;

    var found = try auto_shrink.ShadowShrinker(Model, Sut, Action).shrinkFailure(
        testing.allocator,
        &steps,
        summary.signature(),
        config,
        .{},
    );
    defer found.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), found.steps.len);
    try testing.expectEqual(@as(u8, 10), found.steps[0].action.add);
    try testing.expectEqualStrings("overflow", found.signature.trigger_id);
    try testing.expectEqualSlices(u8, &original, &detail_buf);
}

test "initial state violation yields an empty minimal trace" {
    var report = try verify.verify(BrokenStart, testing.allocator, .{});
    defer report.deinit(testing.allocator);
    try testing.expectEqual(verify.Outcome.failed, report.outcome);
    try testing.expectEqualStrings("within_limit", report.failingInvariant().?);
    try testing.expectEqual(@as(usize, 0), report.counterexample.?.steps.len);
}

test "shadow verify catches a faulty implementation and shrinks its trace" {
    const FaultySut = struct {
        const Self = @This();

        inner: verify.ModelSut(Reactor),

        pub fn init() Self {
            return .{ .inner = .init() };
        }

        pub fn step(self: *Self, action: ReactorAction) verify.PreconditionError!void {
            try self.inner.step(action);
            if (action == .disarm and self.inner.state.pings == 2) self.inner.state.armed = true;
        }

        pub fn projectToModel(self: *const Self) ReactorState {
            return self.inner.projectToModel();
        }
    };

    const options: verify.ShadowOptions = .{ .seed = 7, .runs = 64, .steps_per_run = 12 };
    var checked: usize = 0;
    for (0..32) |offset| {
        var attempt = options;
        attempt.seed = offset *% 1000;
        var report = try verify.verifyShadow(Reactor, FaultySut, testing.allocator, attempt);
        defer report.deinit(testing.allocator);
        const found = report.counterexample orelse continue;
        if (found.signature.failure_kind != .state_mismatch) continue;
        checked += 1;
        try testing.expectEqualStrings("armed", report.failingInvariant().?);
        try testing.expectEqual(@as(usize, 3), found.steps.len);
        try testing.expect(found.steps[0].action == .ping);
        try testing.expect(found.steps[1].action == .ping);
        try testing.expect(found.steps[2].action == .disarm);
    }
    try testing.expect(checked > 0);
}

test "free payload shrinking finds exact argument boundaries without a declared domain" {
    const Action = union(enum) { noise: u16, add: u32 };
    const Oracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(Action)) ?shrink.FailureSignature {
            for (steps) |step| switch (step.action) {
                .noise => {},
                .add => |amount| if (amount >= 1234) return .{
                    .failure_kind = .invariant_violation,
                    .failed_invariant_id = "amount_is_small",
                },
            };
            return null;
        }
    };
    const steps = [_]trace.TraceStep(Action){
        .init(.{ .noise = 9 }), .init(.{ .add = 900_000 }), .init(.{ .noise = 4 }), .init(.{ .add = 5000 }),
    };
    var found = try auto_shrink.shrinkWithOracle(Action, testing.allocator, &steps, null, &.{}, .{}, {}, Oracle.eval);
    defer found.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), found.steps.len);
    try testing.expectEqual(@as(u32, 1234), found.steps[0].action.add);
}

const LoadAction = union(enum) { load: u8 };
const LoadStep = trace.TraceStep(LoadAction);
const load_domain = [_]LoadAction{ .{ .load = 1 }, .{ .load = 3 } };

fn LoadOracle(comptime wanted_len: usize) type {
    return struct {
        fn eval(buffer: *[32]u8, steps: []const LoadStep) ?shrink.FailureSignature {
            if (steps.len != wanted_len) return null;
            var total: usize = 0;
            for (steps) |step| total += step.action.load;
            return .{
                .failure_kind = .invariant_violation,
                .failed_invariant_id = "load_is_safe",
                .trigger_id = std.fmt.bufPrint(buffer, "load_{d}", .{total}) catch unreachable,
            };
        }
    };
}

test "domain substitution that spends the budget keeps the replayed trigger" {
    const alloc = testing.allocator;
    var buffer: [32]u8 = undefined;
    const single = LoadOracle(1).eval;
    const steps = [_]LoadStep{.init(.{ .load = 3 })};
    var found = try auto_shrink.shrinkWithOracle(LoadAction, alloc, &steps, null, &load_domain, .{ .max_steps = 3 }, &buffer, single);
    defer found.deinit(alloc);
    try testing.expectEqual(@as(usize, 3), found.shrink_steps);
    try testing.expect(!found.is_minimal);
    try testing.expectEqual(@as(u8, 1), found.steps[0].action.load);
    try testing.expect(found.signature.eql(single(&buffer, found.steps).?));
    try testing.expectEqualStrings("load_1", found.signature.trigger_id);

    const pair = LoadOracle(2).eval;
    const two_steps: [2]LoadStep = @splat(.init(.{ .load = 3 }));
    var partly_substituted = false;
    for (1..32) |budget| {
        var partial = try auto_shrink.shrinkWithOracle(LoadAction, alloc, &two_steps, null, &load_domain, .{ .max_steps = budget }, &buffer, pair);
        defer partial.deinit(alloc);
        try testing.expect(partial.signature.eql(pair(&buffer, partial.steps).?));
        if (partial.steps[0].action.load != partial.steps[1].action.load) partly_substituted = true;
    }
    try testing.expect(partly_substituted);
}

test "domain substitution propagates oracle allocation failure" {
    const Oracle = struct {
        fn eval(_: void, steps: []const LoadStep) error{OutOfMemory}!?shrink.FailureSignature {
            if (steps.len == 0) return null;
            if (steps[0].action.load < 3) return error.OutOfMemory;
            return .{ .failure_kind = .invariant_violation, .failed_invariant_id = "load_is_safe" };
        }
    };
    const steps = [_]LoadStep{.init(.{ .load = 3 })};
    try testing.expectError(
        error.OutOfMemory,
        auto_shrink.shrinkWithOracle(LoadAction, testing.allocator, &steps, null, &load_domain, .{}, {}, Oracle.eval),
    );
}

fn exerciseTriggerShrink(allocator: std.mem.Allocator) !void {
    var buffer: [32]u8 = undefined;
    const steps = [_]LoadStep{.init(.{ .load = 3 })};
    var found = try auto_shrink.shrinkWithOracle(LoadAction, allocator, &steps, null, &load_domain, .{}, &buffer, LoadOracle(1).eval);
    defer found.deinit(allocator);
}

test "shrunk trace round-trips through SBTR bytes and base64 and still fails on replay" {
    const alloc = testing.allocator;
    var report = try verify.verifyWalks(Reactor, alloc, .{});
    defer report.deinit(alloc);
    const found = report.counterexample.?;

    const bytes = try found.toSbtr(alloc);
    defer alloc.free(bytes);
    try testing.expectEqualStrings("SBTR", bytes[0..4]);
    const decoded = try trace.decodeTrace(ReactorAction, alloc, bytes);
    defer alloc.free(decoded);
    try expectStepsEqual(found.steps, decoded);

    const replay = bfs.replayTraceFor(Reactor, decoded, .{});
    try testing.expectEqual(bfs.BfsStatus.safety_violation, replay.status);
    try testing.expectEqualStrings("release_is_safe", replay.failed_invariant.?);
    try testing.expectEqual(decoded.len - 1, replay.failed_step_index.?);

    var text: std.Io.Writer.Allocating = .init(alloc);
    defer text.deinit();
    try found.writeSbtrBase64(&text.writer);
    const from_text = try trace.decodeTraceBase64(ReactorAction, alloc, text.written());
    defer alloc.free(from_text);
    try expectStepsEqual(found.steps, from_text);
}

test "report summary names the model, the invariant and each minimal step" {
    var report = try verify.verify(Reactor, testing.allocator, .{});
    defer report.deinit(testing.allocator);
    var text: std.Io.Writer.Allocating = .init(testing.allocator);
    defer text.deinit();
    try report.writeSummary(&text.writer);
    for ([_][]const u8{ "verify 'reactor'", "outcome=failed", "release_is_safe", "3 -> 3 steps", "  [2] " }) |needle| {
        try testing.expect(std.mem.find(u8, text.written(), needle) != null);
    }
}

fn exerciseBfs(allocator: std.mem.Allocator) !void {
    var report = try verify.verify(Reactor, allocator, .{});
    defer report.deinit(allocator);
    const bytes = try report.counterexample.?.toSbtr(allocator);
    defer allocator.free(bytes);
}

fn exerciseShrink(allocator: std.mem.Allocator) !void {
    var steps: [40]ReactorStep = undefined;
    buildNoisyTrace(&steps);
    var found = try ReactorShrinker.shrinkFailure(allocator, &steps, null, .{}, .{});
    defer found.deinit(allocator);
}

fn exerciseWalks(allocator: std.mem.Allocator) !void {
    var report = try verify.verifyWalks(Reactor, allocator, .{ .runs = 8, .steps_per_run = 64 });
    defer report.deinit(allocator);
}

test "every allocation failure in verify and auto shrink is leak free" {
    try testing.checkAllAllocationFailures(testing.allocator, exerciseBfs, .{});
    try testing.checkAllAllocationFailures(testing.allocator, exerciseShrink, .{});
    try testing.checkAllAllocationFailures(testing.allocator, exerciseWalks, .{});
    try testing.checkAllAllocationFailures(testing.allocator, exerciseTriggerShrink, .{});
}
