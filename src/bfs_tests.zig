const std = @import("std");
const env = @import("env.zig");
const hash_mod = @import("hash.zig");
const trace = @import("trace.zig");
const bfs = @import("bfs.zig");

const BfsStatus = bfs.BfsStatus;
const BfsConfig = bfs.BfsConfig;
const ActionCoverage = bfs.ActionCoverage;
const PropertyWitness = bfs.PropertyWitness;
const WitnessKind = bfs.WitnessKind;
const BfsResult = bfs.BfsResult;
const ReplayResult = bfs.ReplayResult;
const BfsModelChecker = bfs.BfsModelChecker;
const BfsModelCheckerFor = bfs.BfsModelCheckerFor;
const replayTraceFor = bfs.replayTraceFor;
const replayTrace = bfs.replayTrace;

test "BfsModelChecker Exit Gate 1: forced hash collision verifies exact state equality prevents silent skips" {
    const Action = enum(u8) { choose_left = 0, choose_right = 1, trigger_right_bug = 2 };

    const ForcedCollisionModel = struct {
        pub const State = struct {
            branch: u8 = 0,
        };

        pub fn hashOverride(_: *const State) u32 {
            return 0x0bad_c0de;
        }

        pub fn init() State {
            return .{ .branch = 0 };
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.branch) {
                0 => {
                    out[0] = .choose_left;
                    out[1] = .choose_right;
                    return out[0..2];
                },
                1 => {
                    out[0] = .choose_left;
                    return out[0..1];
                },
                2 => {
                    out[0] = .trigger_right_bug;
                    return out[0..1];
                },
                else => return out[0..0],
            }
        }

        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .choose_left => state.branch = 1,
                .choose_right => state.branch = 2,
                .trigger_right_bug => if (state.branch == 2) {
                    state.branch = 3;
                },
            }
        }

        pub fn inv_no_right_bug(state: *const State) bool {
            return state.branch != 3;
        }
    };

    const Checker = BfsModelChecker(ForcedCollisionModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 64,
        .max_depth = 8,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.safety_violation, res.status);
    try std.testing.expectEqualStrings("inv_no_right_bug", res.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 2), res.counterexample.len);
    try std.testing.expectEqual(Action.choose_right, res.counterexample[0].action);
    try std.testing.expectEqual(Action.trigger_right_bug, res.counterexample[1].action);
}

test "BfsModelChecker Exit Gate 2: depth and state cutoffs with unexplored successor report budget_exhausted" {
    const Action = enum(u8) { inc = 0 };

    const ChainModel = struct {
        pub const State = struct {
            count: u32 = 0,
        };

        pub fn init() State {
            return .{ .count = 0 };
        }

        pub fn isTerminal(state: *const State) bool {
            return state.count >= 5;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.count >= 5) return out[0..0];
            out[0] = .inc;
            return out[0..1];
        }

        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .inc => state.count += 1,
            }
        }
    };

    const Checker = BfsModelChecker(ChainModel, Action);

    var depth_cut = try Checker.check(std.testing.allocator, .{
        .max_states = 64,
        .max_depth = 3,
    });
    defer depth_cut.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, depth_cut.status);
    try std.testing.expectEqual(@as(usize, 4), depth_cut.explored_states);
    try std.testing.expectEqual(@as(u32, 3), depth_cut.max_depth_reached);

    var state_cut = try Checker.check(std.testing.allocator, .{
        .max_states = 3,
        .max_depth = 16,
    });
    defer state_cut.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, state_cut.status);
    try std.testing.expectEqual(@as(usize, 3), state_cut.explored_states);

    var full = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 5,
    });
    defer full.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.completed, full.status);
    try std.testing.expectEqual(@as(usize, 6), full.explored_states);

    const five_steps: [5]trace.TraceStep(Action) = @splat(.{ .action = .inc });
    const replay_five = replayTrace(ChainModel, Action, &five_steps, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay_five.status);
    try std.testing.expectEqual(@as(u32, 5), replay_five.final_state.count);

    const six_steps: [6]trace.TraceStep(Action) = @splat(.{ .action = .inc });
    const replay_six = replayTrace(ChainModel, Action, &six_steps, .{});
    try std.testing.expectEqual(BfsStatus.rejected_step, replay_six.status);
    try std.testing.expectEqual(@as(?usize, 5), replay_six.failed_step_index);
    try std.testing.expectEqual(@as(u32, 5), replay_six.final_state.count);
}

test "BfsModelChecker Exit Gate 3: valid terminal state does not trigger false deadlock" {
    const Action = enum(u8) { start = 0, finish = 1 };

    const TerminalWorkflowModel = struct {
        pub const State = enum(u8) {
            idle = 0,
            running = 1,
            done = 2,
        };

        pub fn init() State {
            return .idle;
        }

        pub fn isTerminal(state: *const State) bool {
            return state.* == .done;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.*) {
                .idle => {
                    out[0] = .start;
                    return out[0..1];
                },
                .running => {
                    out[0] = .finish;
                    return out[0..1];
                },
                .done => return out[0..0],
            }
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .start => {
                    if (state.* != .idle) return false;
                    state.* = .running;
                    return true;
                },
                .finish => {
                    if (state.* != .running) return false;
                    state.* = .done;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(TerminalWorkflowModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expectEqual(@as(usize, 3), res.explored_states);

    const bad_steps = [_]trace.TraceStep(Action){
        .{ .action = .finish },
    };
    const bad_replay = replayTrace(TerminalWorkflowModel, Action, &bad_steps, .{});
    try std.testing.expectEqual(BfsStatus.rejected_step, bad_replay.status);
    try std.testing.expectEqual(@as(?usize, 0), bad_replay.failed_step_index);
}

test "BfsModelChecker detects cross-branch non-progressing livelock cycle and matches replay final_state" {
    const Action = enum(u8) { go_a = 0, go_b = 1, bounce_to_b = 2, bounce_to_a = 3 };

    const SiblingCycleModel = struct {
        pub const State = enum(u8) {
            start = 0,
            branch_a = 1,
            branch_b = 2,
        };

        pub fn init() State {
            return .start;
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.* == .start) 0 else 1;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.*) {
                .start => {
                    out[0] = .go_a;
                    out[1] = .go_b;
                    return out[0..2];
                },
                .branch_a => {
                    out[0] = .bounce_to_b;
                    return out[0..1];
                },
                .branch_b => {
                    out[0] = .bounce_to_a;
                    return out[0..1];
                },
            }
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .go_a => {
                    if (state.* != .start) return false;
                    state.* = .branch_a;
                    return true;
                },
                .go_b => {
                    if (state.* != .start) return false;
                    state.* = .branch_b;
                    return true;
                },
                .bounce_to_b => {
                    if (state.* != .branch_a) return false;
                    state.* = .branch_b;
                    return true;
                },
                .bounce_to_a => {
                    if (state.* != .branch_b) return false;
                    state.* = .branch_a;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(SiblingCycleModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expect(res.counterexample.len >= 4);

    const replay = replayTrace(SiblingCycleModel, Action, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expectEqual(res.failing_state.?, replay.final_state);
}

test "BfsModelChecker preserves alternate stutter contexts on DAG revisits" {
    const Action = enum(u8) { to_b = 0, to_a = 1, to_c = 2, to_t = 3 };

    const DagStutterModel = struct {
        pub const State = enum(u8) { r = 0, a = 1, b = 2, c = 3, t = 4 };

        pub fn init() State {
            return .r;
        }

        pub fn isTerminal(state: *const State) bool {
            return state.* == .t;
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.* == .t) 1 else 0;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.*) {
                .r => {
                    out[0] = .to_b;
                    out[1] = .to_a;
                    return out[0..2];
                },
                .a => {
                    out[0] = .to_b;
                    return out[0..1];
                },
                .b => {
                    out[0] = .to_c;
                    return out[0..1];
                },
                .c => {
                    out[0] = .to_t;
                    return out[0..1];
                },
                .t => return out[0..0],
            }
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .to_b => {
                    if (state.* != .r and state.* != .a) return false;
                    state.* = .b;
                    return true;
                },
                .to_a => {
                    if (state.* != .r) return false;
                    state.* = .a;
                    return true;
                },
                .to_c => {
                    if (state.* != .b) return false;
                    state.* = .c;
                    return true;
                },
                .to_t => {
                    if (state.* != .c) return false;
                    state.* = .t;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(DagStutterModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expectEqual(@as(usize, 3), res.counterexample.len);
    try std.testing.expectEqual(Action.to_a, res.counterexample[0].action);
    try std.testing.expectEqual(Action.to_b, res.counterexample[1].action);
    try std.testing.expectEqual(Action.to_c, res.counterexample[2].action);

    const replay = replayTrace(DagStutterModel, Action, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expectEqual(res.failing_state.?, replay.final_state);
}

test "BfsModelChecker and replayTrace enforce two-state checkTransition invariants" {
    const Action = enum(u8) { advance = 0, regress = 1, finish = 2 };

    const MonotonicAttemptModel = struct {
        pub const State = struct {
            attempt: u8 = 0,
            done: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.done) return out[0..0];
            out[0] = .advance;
            out[1] = .regress;
            out[2] = .finish;
            return out[0..3];
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .advance => {
                    if (state.attempt >= 3) return false;
                    state.attempt += 1;
                    return true;
                },
                .regress => {
                    if (state.attempt < 2) return false;
                    state.attempt -= 1;
                    return true;
                },
                .finish => {
                    state.done = true;
                    return true;
                },
            }
        }

        pub fn inv_attempt_in_range(state: *const State) bool {
            return state.attempt <= 3;
        }

        pub fn checkTransition(before: *const State, after: *const State, action: Action) ?[]const u8 {
            _ = action;
            if (after.attempt < before.attempt) return "trans_attempt_monotonic";
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const Checker = BfsModelChecker(MonotonicAttemptModel, Action);
    var res = try Checker.check(alloc, .{ .max_states = 64, .max_depth = 8 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.safety_violation, res.status);
    try std.testing.expectEqualStrings("trans_attempt_monotonic", res.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 3), res.counterexample.len);
    try std.testing.expectEqual(Action.advance, res.counterexample[0].action);
    try std.testing.expectEqual(Action.advance, res.counterexample[1].action);
    try std.testing.expectEqual(Action.regress, res.counterexample[2].action);
    try std.testing.expectEqual(@as(u8, 1), res.failing_state.?.attempt);

    const replay = replayTrace(MonotonicAttemptModel, Action, res.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings("trans_attempt_monotonic", replay.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 2), replay.failed_step_index);
    try std.testing.expectEqual(@as(u8, 1), replay.final_state.attempt);
}

test "BfsModelChecker min_depth_reached prevents false-pass on budget_exhausted and supports expectExploredAtLeast" {
    const Action = enum(u8) { inc = 0 };

    const ChainModel = struct {
        pub const State = struct { n: u8 = 0 };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.n >= 5;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.n >= 5) return out[0..0];
            out[0] = .inc;
            return out[0..1];
        }

        pub fn step(state: *State, _: Action) bool {
            if (state.n >= 5) return false;
            state.n += 1;
            return true;
        }
    };

    const alloc = std.testing.allocator;
    const Checker = BfsModelChecker(ChainModel, Action);

    var zero_cut = try Checker.check(alloc, .{ .max_states = 0, .min_depth_reached = 1 });
    defer zero_cut.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.insufficient_coverage, zero_cut.status);
    try std.testing.expectError(error.InsufficientCoverage, zero_cut.expectExploredAtLeast(1, 1));

    var shallow_cut = try Checker.check(alloc, .{ .max_states = 3, .max_depth = 10, .min_depth_reached = 4 });
    defer shallow_cut.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.insufficient_coverage, shallow_cut.status);
    try std.testing.expectEqual(@as(u32, 2), shallow_cut.max_depth_reached);
    try std.testing.expectError(error.InsufficientCoverage, shallow_cut.expectExploredAtLeast(1, 1));

    var enough_cut = try Checker.check(alloc, .{ .max_states = 4, .max_depth = 10, .min_depth_reached = 3 });
    defer enough_cut.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, enough_cut.status);
    try std.testing.expectEqual(@as(u32, 3), enough_cut.max_depth_reached);
    try enough_cut.expectExploredAtLeast(4, 3);
    try std.testing.expectError(error.InsufficientCoverage, enough_cut.expectExploredAtLeast(5, 3));

    var full = try Checker.check(alloc, .{ .max_states = 16, .max_depth = 10, .min_depth_reached = 99 });
    defer full.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, full.status);
    try full.expectExploredAtLeast(6, 5);
    try std.testing.expectError(error.InsufficientCoverage, full.expectExploredAtLeast(6, 6));
}

test "bfs.replayTrace passes decoded StepFaultPlan to 3-arg Model.step" {
    const Action = enum(u8) { tick = 0, finish = 1 };

    const FaultAwareModel = struct {
        pub const State = struct {
            clock_ns: u64 = 0,
            saw_oom: bool = false,
            done: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.done) return out[0..0];
            out[0] = .tick;
            out[1] = .finish;
            return out[0..2];
        }

        pub fn traceFaultPlan(action: Action) env.StepFaultPlan {
            return switch (action) {
                .tick => .{ .mono_delta_ns = 100 },
                .finish => .none,
            };
        }

        pub fn step(state: *State, action: Action, fault_plan: env.StepFaultPlan) bool {
            state.clock_ns +|= fault_plan.mono_delta_ns;
            if (fault_plan.oomIndex() != null) {
                state.saw_oom = true;
            }
            switch (action) {
                .tick => return state.clock_ns <= 1000,
                .finish => {
                    state.done = true;
                    return true;
                },
            }
        }

        pub fn inv_clock_within_limit(state: *const State) bool {
            return !(state.saw_oom and state.clock_ns >= 500);
        }
    };

    const alloc = std.testing.allocator;
    const Checker = BfsModelChecker(FaultAwareModel, Action);
    var bfs_res = try Checker.check(alloc, .{ .max_states = 64, .max_depth = 16 });
    defer bfs_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, bfs_res.status);

    const steps = [_]trace.TraceStep(Action){
        .{
            .fault_plan = .{ .mono_delta_ns = 500, .oom_on_nth_alloc = 0 },
            .action = .tick,
        },
        .{
            .fault_plan = .none,
            .action = .finish,
        },
    };
    const replay = replayTrace(FaultAwareModel, Action, &steps, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings("inv_clock_within_limit", replay.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 0), replay.failed_step_index);
    try std.testing.expectEqual(@as(u64, 500), replay.final_state.clock_ns);
    try std.testing.expect(replay.final_state.saw_oom);
}

test "BfsModelChecker Model.canonicalize collapses N! slot permutations and preserves counterexample replay" {
    const alloc = std.testing.allocator;

    const SlotAction = union(enum) {
        acquire: u8,
        bump: u8,
        release: u8,
    };

    const PoolState = struct {
        slots: [4]u8 = .{ 0, 0, 0, 0 },
    };

    const UnreducedModel = struct {
        pub const State = PoolState;

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(_: *const State) bool {
            return false;
        }

        pub fn actions(_: *const State, out: []SlotAction) []const SlotAction {
            var n: usize = 0;
            for (0..4) |i| {
                out[n] = .{ .acquire = @intCast(i) };
                n += 1;
                out[n] = .{ .bump = @intCast(i) };
                n += 1;
                out[n] = .{ .release = @intCast(i) };
                n += 1;
            }
            return out[0..n];
        }

        pub fn step(state: *State, action: SlotAction) bool {
            switch (action) {
                .acquire => |idx| {
                    if (state.slots[idx] != 0) return false;
                    state.slots[idx] = 1;
                    return true;
                },
                .bump => |idx| {
                    if (state.slots[idx] == 0 or state.slots[idx] >= 2) return false;
                    state.slots[idx] += 1;
                    return true;
                },
                .release => |idx| {
                    if (state.slots[idx] == 0) return false;
                    state.slots[idx] = 0;
                    return true;
                },
            }
        }
    };

    const ReducedModel = struct {
        pub const State = PoolState;
        pub const init = UnreducedModel.init;
        pub const isTerminal = UnreducedModel.isTerminal;
        pub const actions = UnreducedModel.actions;
        pub const step = UnreducedModel.step;

        pub fn canonicalize(state: *State) void {
            hash_mod.sortCanonicalPool(u8, &state.slots);
        }
    };

    var full_res = try BfsModelChecker(UnreducedModel, SlotAction).check(alloc, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer full_res.deinit(alloc);

    var reduced_res = try BfsModelChecker(ReducedModel, SlotAction).check(alloc, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer reduced_res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, full_res.status);
    try std.testing.expectEqual(BfsStatus.completed, reduced_res.status);
    try std.testing.expectEqual(@as(usize, 81), full_res.explored_states);
    try std.testing.expectEqual(@as(usize, 15), reduced_res.explored_states);

    const BuggyReducedModel = struct {
        pub const State = PoolState;
        pub const isTerminal = UnreducedModel.isTerminal;
        pub const actions = UnreducedModel.actions;
        pub const step = UnreducedModel.step;
        pub const canonicalize = ReducedModel.canonicalize;

        pub fn init() State {
            return .{ .slots = .{ 0, 0, 1, 0 } };
        }

        pub fn inv_at_most_one_high(state: *const State) bool {
            var count: usize = 0;
            for (state.slots) |v| {
                if (v == 2) count += 1;
            }
            return count <= 1;
        }
    };

    var buggy_res = try BfsModelChecker(BuggyReducedModel, SlotAction).check(alloc, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer buggy_res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.safety_violation, buggy_res.status);
    try std.testing.expectEqualStrings("inv_at_most_one_high", buggy_res.failed_invariant.?);
    try std.testing.expect(buggy_res.counterexample.len > 0);

    const replay = replayTrace(BuggyReducedModel, SlotAction, buggy_res.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings("inv_at_most_one_high", replay.failed_invariant.?);
    try std.testing.expect(hash_mod.canonicalEql(buggy_res.failing_state.?, replay.final_state));
}

test "BfsModelChecker SymId canonicalization collapses peer permutations" {
    const alloc = std.testing.allocator;
    const PeerId = hash_mod.SymId(.peer);

    const PeerAction = union(enum) {
        elect: u16,
        join: u16,
    };

    const PeerState = struct {
        leader: ?PeerId = null,
        follower: ?PeerId = null,
    };

    const PeerModelBase = struct {
        pub const State = PeerState;

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.leader != null and state.follower != null;
        }

        pub fn actions(_: *const State, out: []PeerAction) []const PeerAction {
            out[0] = .{ .elect = 1 };
            out[1] = .{ .elect = 2 };
            out[2] = .{ .elect = 3 };
            out[3] = .{ .join = 1 };
            out[4] = .{ .join = 2 };
            out[5] = .{ .join = 3 };
            return out[0..6];
        }

        pub fn step(state: *State, action: PeerAction) bool {
            switch (action) {
                .elect => |id| {
                    if (state.leader != null) return false;
                    state.leader = PeerId.init(id);
                    return true;
                },
                .join => |id| {
                    if (state.follower != null) return false;
                    state.follower = PeerId.init(id);
                    return true;
                },
            }
        }
    };

    const PeerModelSym = struct {
        pub const State = PeerState;
        pub const init = PeerModelBase.init;
        pub const isTerminal = PeerModelBase.isTerminal;
        pub const actions = PeerModelBase.actions;
        pub const step = PeerModelBase.step;

        pub fn canonicalize(state: *State) void {
            hash_mod.canonicalizeSymIds(PeerId, 4, state);
        }
    };

    var base_res = try BfsModelChecker(PeerModelBase, PeerAction).check(alloc, .{
        .max_states = 64,
        .max_depth = 4,
    });
    defer base_res.deinit(alloc);

    var sym_res = try BfsModelChecker(PeerModelSym, PeerAction).check(alloc, .{
        .max_states = 64,
        .max_depth = 4,
    });
    defer sym_res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, base_res.status);
    try std.testing.expectEqual(BfsStatus.completed, sym_res.status);
    try std.testing.expectEqual(@as(usize, 16), base_res.explored_states);
    try std.testing.expectEqual(@as(usize, 5), sym_res.explored_states);
}

test "BfsModelChecker detects concretely replayable livelock cycles under Model.canonicalize" {
    const alloc = std.testing.allocator;

    const SpinAction = union(enum) {
        spin: u8,
    };

    const SpinModel = struct {
        pub const State = struct {
            slots: [2]u8 = .{ 1, 0 },
            progress: u64 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(_: *const State) bool {
            return false;
        }

        pub fn progressMetric(state: *const State) u64 {
            return state.progress;
        }

        pub fn canonicalize(state: *State) void {
            hash_mod.sortCanonicalPool(u8, &state.slots);
        }

        pub fn actions(_: *const State, out: []SpinAction) []const SpinAction {
            out[0] = .{ .spin = 0 };
            return out[0..1];
        }

        pub fn step(state: *State, action: SpinAction) bool {
            switch (action) {
                .spin => |idx| {
                    if (state.slots[idx] == 0) return false;
                    return true;
                },
            }
        }
    };

    var res = try BfsModelChecker(SpinModel, SpinAction).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expect(res.counterexample.len >= 3);

    const replay = replayTrace(SpinModel, SpinAction, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
}

test "BfsModelChecker detects two-sibling symmetric livelock at max_depth = 1 under Model.canonicalize" {
    const alloc = std.testing.allocator;

    const SwapAction = enum(u8) { enter_a = 0, enter_b = 1, move_to_1 = 2, move_to_0 = 3 };

    const SiblingSwapModel = struct {
        pub const State = struct {
            slots: [2]u8 = .{ 0, 0 },
        };

        pub fn init() State {
            return .{};
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.slots[0] == 0 and state.slots[1] == 0) 0 else 1;
        }

        pub fn canonicalize(state: *State) void {
            hash_mod.sortCanonicalPool(u8, &state.slots);
        }

        pub fn actions(state: *const State, out: []SwapAction) []const SwapAction {
            if (state.slots[0] == 0 and state.slots[1] == 0) {
                out[0] = .enter_a;
                out[1] = .enter_b;
                return out[0..2];
            }
            if (state.slots[0] == 1) {
                out[0] = .move_to_1;
                return out[0..1];
            }
            out[0] = .move_to_0;
            return out[0..1];
        }

        pub fn step(state: *State, action: SwapAction) bool {
            switch (action) {
                .enter_a => {
                    if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                    state.slots = .{ 1, 0 };
                    return true;
                },
                .enter_b => {
                    if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                    state.slots = .{ 0, 1 };
                    return true;
                },
                .move_to_1 => {
                    if (state.slots[0] != 1 or state.slots[1] != 0) return false;
                    state.slots = .{ 0, 1 };
                    return true;
                },
                .move_to_0 => {
                    if (state.slots[0] != 0 or state.slots[1] != 1) return false;
                    state.slots = .{ 1, 0 };
                    return true;
                },
            }
        }
    };

    var res = try BfsModelChecker(SiblingSwapModel, SwapAction).check(alloc, .{
        .max_states = 32,
        .max_depth = 1,
        .max_stutter_steps = 3,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expectEqual(@as(usize, 4), res.counterexample.len);

    const replay = replayTrace(SiblingSwapModel, SwapAction, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expect(hash_mod.canonicalEql(res.failing_state.?, replay.final_state));
}

test "BfsModelChecker detects multi-step symmetric permutation livelock at max_depth = 2" {
    const alloc = std.testing.allocator;
    const NodeId = hash_mod.SymId(.node);

    const PhaseAction = enum(u8) { start_0 = 0, start_1 = 1, to_b = 2, to_a = 3 };

    const TwoStepSymModel = struct {
        pub const State = struct {
            phase: enum(u8) { init = 0, a = 1, b = 2 } = .init,
            holder: ?NodeId = null,
        };

        pub fn init() State {
            return .{};
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.phase == .init) 0 else 1;
        }

        pub fn canonicalize(state: *State) void {
            hash_mod.canonicalizeSymIds(NodeId, 2, state);
        }

        pub fn actions(state: *const State, out: []PhaseAction) []const PhaseAction {
            switch (state.phase) {
                .init => {
                    out[0] = .start_0;
                    out[1] = .start_1;
                    return out[0..2];
                },
                .a => {
                    out[0] = .to_b;
                    return out[0..1];
                },
                .b => {
                    out[0] = .to_a;
                    return out[0..1];
                },
            }
        }

        pub fn step(state: *State, action: PhaseAction) bool {
            switch (action) {
                .start_0 => {
                    if (state.phase != .init) return false;
                    state.phase = .a;
                    state.holder = NodeId.init(0);
                    return true;
                },
                .start_1 => {
                    if (state.phase != .init) return false;
                    state.phase = .a;
                    state.holder = NodeId.init(1);
                    return true;
                },
                .to_b => {
                    if (state.phase != .a) return false;
                    state.phase = .b;
                    state.holder = NodeId.init(1 - state.holder.?.raw);
                    return true;
                },
                .to_a => {
                    if (state.phase != .b) return false;
                    state.phase = .a;
                    return true;
                },
            }
        }
    };

    var res = try BfsModelChecker(TwoStepSymModel, PhaseAction).check(alloc, .{
        .max_states = 32,
        .max_depth = 2,
        .max_stutter_steps = 4,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expectEqual(@as(usize, 5), res.counterexample.len);

    const replay = replayTrace(TwoStepSymModel, PhaseAction, res.counterexample, .{
        .max_stutter_steps = 4,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expect(hash_mod.canonicalEql(res.failing_state.?, replay.final_state));
}

test "bfs: BfsResult and ReplayResult writeSummary, writeJson, action coverage, and Model.Action inference" {
    const Model = struct {
        pub const Action = enum(u8) { inc, dec, finish };
        pub const State = struct {
            val: i8 = 0,
            done: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            out[1] = .dec;
            out[2] = .finish;
            return out[0..3];
        }

        pub fn step(state: *State, action: Action) bool {
            if (state.done) return false;
            switch (action) {
                .inc => {
                    if (state.val >= 2) return false;
                    state.val += 1;
                    return true;
                },
                .dec => {
                    if (state.val <= 0) return false;
                    state.val -= 1;
                    return true;
                },
                .finish => {
                    state.done = true;
                    return true;
                },
            }
        }

        pub fn inv_bounded(state: *const State) bool {
            return state.val >= 0 and state.val <= 2;
        }
    };

    const Checker = BfsModelCheckerFor(Model);
    var res = try Checker.check(std.testing.allocator, .{ .max_states = 64, .max_depth = 8 });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expect(res.invariants_checked >= res.explored_transitions + 1);
    try std.testing.expect(res.transitions_rejected > 0);
    try std.testing.expect(res.action_coverage.countOf(.inc) > 0);
    try std.testing.expect(res.action_coverage.countOf(.dec) > 0);
    try std.testing.expect(res.action_coverage.countOf(.finish) > 0);

    var sum_buf: [256]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.startsWith(u8, sw.buffered(), "bfs status=completed "));

    var json_buf: [2048]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("completed", parsed.value.object.get("status").?.string);
    const cov_obj = parsed.value.object.get("action_coverage").?.object;
    try std.testing.expect(cov_obj.get("inc").?.integer > 0);
    try std.testing.expect(cov_obj.get("finish").?.integer > 0);

    const Step = trace.TraceStep(Model.Action);
    const replay = replayTraceFor(Model, &.{ Step.init(.inc), Step.init(.finish) }, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay.status);
    var rjson_buf: [256]u8 = undefined;
    var rjw = std.Io.Writer.fixed(&rjson_buf);
    try replay.writeJson(&rjw);
    const rparsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, rjw.buffered(), .{});
    defer rparsed.deinit();
    try std.testing.expectEqualStrings("completed", rparsed.value.object.get("status").?.string);
}

test "bfs: static action slices > max_actions, max_actions=0 deadlock, zero invariants_checked, and non-UTF-8 enum coverage JSON" {
    const alloc = std.testing.allocator;

    const StaticSliceModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub const Action = u8;
        const static_actions = blk: {
            var arr: [65]u8 = undefined;
            for (&arr, 0..) |*slot, i| slot.* = @intCast(i);
            break :blk arr;
        };

        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, _: []Action) []const Action {
            return &static_actions;
        }
        pub fn step(s: *State, a: Action) bool {
            if (a == 64 and s.v == 0) {
                s.v = 1;
                return true;
            }
            return false;
        }
        pub fn isTerminal(s: *const State) bool {
            return s.v == 1;
        }
    };

    var static_res = try BfsModelCheckerFor(StaticSliceModel).check(alloc, .{});
    defer static_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, static_res.status);
    try std.testing.expectEqual(@as(usize, 2), static_res.explored_states);
    try std.testing.expectEqual(@as(usize, 1), static_res.explored_transitions);
    try std.testing.expectEqual(@as(usize, 0), static_res.invariants_checked);

    const replay_static = replayTraceFor(StaticSliceModel, &.{}, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay_static.status);

    const ZeroActionModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub const Action = enum(u8) { a };
        pub const max_actions: usize = 0;

        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            return out[0..0];
        }
        pub fn step(_: *State, _: Action) bool {
            return false;
        }
    };

    var zero_res = try BfsModelCheckerFor(ZeroActionModel).check(alloc, .{});
    defer zero_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.deadlock, zero_res.status);
    try std.testing.expectEqual(@as(usize, 0), zero_res.invariants_checked);

    const zero_replay = replayTraceFor(ZeroActionModel, &.{}, .{});
    try std.testing.expectEqual(BfsStatus.deadlock, zero_replay.status);

    const RawEnum = enum(u8) { @"\xff" = 1, @"\xfe" = 2 };
    var cov: ActionCoverage(RawEnum) = .{};
    cov.record(.@"\xff");
    var json_buf: [128]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try cov.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("tag_1").?.integer);
    try std.testing.expectEqual(@as(i64, 0), parsed.value.object.get("tag_2").?.integer);
}

test "bfs: sometimes_* and reachable_* properties record shortest witnesses, replay cleanly, and format summary/JSON" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { slow_a = 0, slow_b = 1, fast_commit = 2, finish = 3 };

    const MilestoneModel = struct {
        pub const State = struct {
            stage: u8 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            return switch (state.stage) {
                0 => {
                    out[0] = .slow_a;
                    out[1] = .fast_commit;
                    return out[0..2];
                },
                1 => {
                    out[0] = .slow_b;
                    return out[0..1];
                },
                2 => {
                    out[0] = .fast_commit;
                    return out[0..1];
                },
                3 => {
                    out[0] = .finish;
                    return out[0..1];
                },
                else => out[0..0],
            };
        }
        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .slow_a => if (state.stage == 0) {
                    state.stage = 1;
                    return true;
                },
                .slow_b => if (state.stage == 1) {
                    state.stage = 2;
                    return true;
                },
                .fast_commit => if (state.stage == 0 or state.stage == 2) {
                    state.stage = 3;
                    return true;
                },
                .finish => if (state.stage == 3) {
                    state.stage = 4;
                    return true;
                },
            }
            return false;
        }
        pub fn isTerminal(state: *const State) bool {
            return state.stage == 4;
        }
        pub fn sometimes_initial(state: *const State) bool {
            return state.stage == 0;
        }
        pub fn sometimes_committed(state: *const State) bool {
            return state.stage == 3;
        }
        pub fn reachable_done(state: State) bool {
            return state.stage == 4;
        }
    };

    const Checker = BfsModelChecker(MilestoneModel, Action);
    var res = try Checker.check(alloc, .{ .max_states = 32, .max_depth = 8 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try res.expectAllPropertiesReached();
    try std.testing.expectEqual(@as(usize, 3), res.properties_total);
    try std.testing.expectEqual(@as(usize, 3), res.properties_reached);
    try std.testing.expectEqual(@as(?[]const u8, null), res.unreached_property);

    const w_init = res.propertyWitness("sometimes_initial").?;
    try std.testing.expect(w_init.reached);
    try std.testing.expectEqual(@as(usize, 1), w_init.hit_count);
    try std.testing.expectEqual(@as(?u32, 0), w_init.witness_depth);
    try std.testing.expectEqual(@as(usize, 0), w_init.steps.len);

    const w_commit = res.propertyWitness("sometimes_committed").?;
    try std.testing.expect(w_commit.reached);
    try std.testing.expectEqual(@as(?u32, 1), w_commit.witness_depth);
    try std.testing.expectEqual(@as(usize, 1), w_commit.steps.len);
    try std.testing.expectEqual(Action.fast_commit, w_commit.steps[0].action);

    const commit_replay = replayTrace(MilestoneModel, Action, w_commit.steps, .{});
    try std.testing.expectEqual(BfsStatus.completed, commit_replay.status);
    try std.testing.expect(MilestoneModel.sometimes_committed(&commit_replay.final_state));

    const w_done = res.propertyWitness("reachable_done").?;
    try std.testing.expect(w_done.reached);
    try std.testing.expectEqual(@as(?u32, 2), w_done.witness_depth);
    try std.testing.expectEqual(@as(usize, 2), w_done.steps.len);
    try std.testing.expectEqual(Action.fast_commit, w_done.steps[0].action);
    try std.testing.expectEqual(Action.finish, w_done.steps[1].action);

    const sbtr_bytes = try trace.encodeTrace(Action, alloc, w_done.steps);
    defer alloc.free(sbtr_bytes);
    const decoded = try trace.decodeTrace(Action, alloc, sbtr_bytes);
    defer alloc.free(decoded);
    const done_replay = replayTrace(MilestoneModel, Action, decoded, .{});
    try std.testing.expectEqual(BfsStatus.completed, done_replay.status);
    try std.testing.expect(MilestoneModel.reachable_done(done_replay.final_state));

    var no_wit = try Checker.check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_property_witnesses = false,
    });
    defer no_wit.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, no_wit.status);
    const nw_done = no_wit.propertyWitness("reachable_done").?;
    try std.testing.expect(nw_done.reached);
    try std.testing.expectEqual(@as(?u32, 2), nw_done.witness_depth);
    try std.testing.expectEqual(@as(usize, 0), nw_done.steps.len);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "properties=3/3") != null);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("properties_reached").?.integer);
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("properties_total").?.integer);
    try std.testing.expect(parsed.value.object.get("unreached_property").? == .null);
    try std.testing.expectEqual(@as(usize, 3), parsed.value.object.get("property_witnesses").?.array.items.len);
}

test "bfs: unsatisfied sometimes_* / reachable_* properties fail closed on unreachable, under-budgeted, zero-budget, and invalid-init runs" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { inc = 0 };

    const LinearModel = struct {
        pub const State = struct { n: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            return out[0..1];
        }
        pub fn step(state: *State, _: Action) bool {
            if (state.n >= 4) return false;
            state.n += 1;
            return true;
        }
        pub fn isTerminal(state: *const State) bool {
            return state.n >= 4;
        }
        pub fn sometimes_reaches_two(state: *const State) bool {
            return state.n == 2;
        }
        pub fn reachable_impossible(state: *const State) bool {
            return state.n == 99;
        }
    };

    const Checker = BfsModelChecker(LinearModel, Action);

    var unreach = try Checker.check(alloc, .{ .max_states = 32, .max_depth = 8 });
    defer unreach.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, unreach.status);
    try std.testing.expectEqual(@as(usize, 2), unreach.properties_total);
    try std.testing.expectEqual(@as(usize, 1), unreach.properties_reached);
    try std.testing.expectEqualStrings("reachable_impossible", unreach.unreached_property.?);
    try std.testing.expectError(error.UnsatisfiedProperty, unreach.expectAllPropertiesReached());
    try std.testing.expect(unreach.propertyWitness("sometimes_reaches_two").?.reached);
    try std.testing.expect(!unreach.propertyWitness("reachable_impossible").?.reached);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try unreach.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "status=unsatisfied_property") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "properties=1/2") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "unreached_property=\"reachable_impossible\"") != null);

    var zero = try Checker.check(alloc, .{ .max_states = 0 });
    defer zero.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, zero.status);
    try std.testing.expectEqual(@as(usize, 0), zero.properties_reached);
    try std.testing.expectEqualStrings("sometimes_reaches_two", zero.unreached_property.?);

    var zero_cov = try Checker.check(alloc, .{ .max_states = 0, .min_depth_reached = 1 });
    defer zero_cov.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.insufficient_coverage, zero_cov.status);

    const ReachTwoModel = struct {
        pub const State = struct { n: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            return out[0..1];
        }
        pub fn step(state: *State, _: Action) bool {
            if (state.n >= 10) return false;
            state.n += 1;
            return true;
        }
        pub fn isTerminal(state: *const State) bool {
            return state.n >= 10;
        }
        pub fn sometimes_reaches_two(state: *const State) bool {
            return state.n == 2;
        }
    };
    const ReachTwoChecker = BfsModelChecker(ReachTwoModel, Action);

    var too_shallow = try ReachTwoChecker.check(alloc, .{ .max_states = 32, .max_depth = 1 });
    defer too_shallow.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, too_shallow.status);
    try std.testing.expectEqualStrings("sometimes_reaches_two", too_shallow.unreached_property.?);
    try std.testing.expect(!too_shallow.propertyWitness("sometimes_reaches_two").?.reached);

    var too_few_states = try ReachTwoChecker.check(alloc, .{ .max_states = 2, .max_depth = 8 });
    defer too_few_states.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, too_few_states.status);
    try std.testing.expect(!too_few_states.propertyWitness("sometimes_reaches_two").?.reached);

    var reached_bounded = try ReachTwoChecker.check(alloc, .{ .max_states = 32, .max_depth = 2 });
    defer reached_bounded.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, reached_bounded.status);
    try reached_bounded.expectAllPropertiesReached();
    try std.testing.expectEqual(@as(?u32, 2), reached_bounded.propertyWitness("sometimes_reaches_two").?.witness_depth);

    const BadInitModel = struct {
        pub const State = struct { bad: bool = true };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            return out[0..0];
        }
        pub fn step(_: *State, _: Action) bool {
            return false;
        }
        pub fn inv_not_bad(state: *const State) bool {
            return !state.bad;
        }
        pub fn sometimes_bad(state: *const State) bool {
            return state.bad;
        }
    };
    const BadInitChecker = BfsModelChecker(BadInitModel, Action);
    var bad_init = try BadInitChecker.check(alloc, .{ .max_states = 8 });
    defer bad_init.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, bad_init.status);
    try std.testing.expectEqual(@as(usize, 0), bad_init.properties_reached);
    try std.testing.expect(!bad_init.propertyWitness("sometimes_bad").?.reached);
}

test "bfs: reachable_* witness trace replays concretely under Model.canonicalize symmetry reduction" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { set_a = 0, set_b = 1, done = 2 };

    const SymPropModel = struct {
        pub const State = struct {
            slots: [2]u8 = .{ 0, 0 },
            finished: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn canonicalize(state: *State) void {
            if (state.slots[0] > state.slots[1]) {
                std.mem.swap(u8, &state.slots[0], &state.slots[1]);
            }
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.finished) return out[0..0];
            out[0] = .set_a;
            out[1] = .set_b;
            out[2] = .done;
            return out[0..3];
        }
        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .set_a => {
                    if (state.slots[0] == 1) return false;
                    state.slots[0] = 1;
                    return true;
                },
                .set_b => {
                    if (state.slots[1] == 1) return false;
                    state.slots[1] = 1;
                    return true;
                },
                .done => {
                    if (state.slots[0] != 1 or state.slots[1] != 1) return false;
                    state.finished = true;
                    return true;
                },
            }
        }
        pub fn isTerminal(state: *const State) bool {
            return state.finished;
        }
        pub fn reachable_both_and_done(state: *const State) bool {
            return state.finished and state.slots[0] == 1 and state.slots[1] == 1;
        }
    };

    const Checker = BfsModelChecker(SymPropModel, Action);
    var res = try Checker.check(alloc, .{ .max_states = 32, .max_depth = 8 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try res.expectAllPropertiesReached();
    const w = res.propertyWitness("reachable_both_and_done").?;
    try std.testing.expect(w.reached);
    try std.testing.expectEqual(@as(?u32, 3), w.witness_depth);
    try std.testing.expectEqual(@as(usize, 3), w.steps.len);

    const replay = replayTrace(SymPropModel, Action, w.steps, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay.status);
    try std.testing.expect(SymPropModel.reachable_both_and_done(&replay.final_state));
}

test "bfs: asymmetric sometimes_* predicate under Model.canonicalize fails closed regardless of action order" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { set_a = 0, set_b = 1 };

    const MakeAsymModel = struct {
        fn build(comptime a_first: bool) type {
            return struct {
                pub const State = struct {
                    slots: [2]u8 = .{ 0, 0 },
                };
                pub fn init() State {
                    return .{};
                }
                pub fn canonicalize(state: *State) void {
                    if (state.slots[0] > state.slots[1]) {
                        std.mem.swap(u8, &state.slots[0], &state.slots[1]);
                    }
                }
                pub fn actions(_: *const State, out: []Action) []const Action {
                    if (comptime a_first) {
                        out[0] = .set_a;
                        out[1] = .set_b;
                    } else {
                        out[0] = .set_b;
                        out[1] = .set_a;
                    }
                    return out[0..2];
                }
                pub fn step(state: *State, action: Action) bool {
                    switch (action) {
                        .set_a => {
                            if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                            state.slots[0] = 1;
                            return true;
                        },
                        .set_b => {
                            if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                            state.slots[1] = 1;
                            return true;
                        },
                    }
                }
                pub fn isTerminal(state: *const State) bool {
                    return state.slots[0] != 0 or state.slots[1] != 0;
                }
                pub fn sometimes_right_only(state: *const State) bool {
                    return state.slots[0] == 0 and state.slots[1] == 1;
                }
            };
        }
    };

    var res_a_first = try BfsModelChecker(MakeAsymModel.build(true), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 4,
    });
    defer res_a_first.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, res_a_first.status);
    try std.testing.expectEqualStrings("sometimes_right_only", res_a_first.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 1), res_a_first.counterexample.len);
    try std.testing.expectEqual(Action.set_a, res_a_first.counterexample[0].action);

    var res_b_first = try BfsModelChecker(MakeAsymModel.build(false), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 4,
    });
    defer res_b_first.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, res_b_first.status);
    try std.testing.expectEqualStrings("sometimes_right_only", res_b_first.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 1), res_b_first.counterexample.len);
    try std.testing.expectEqual(Action.set_a, res_b_first.counterexample[0].action);

    const replay_a = replayTrace(MakeAsymModel.build(true), Action, res_a_first.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay_a.status);
    try std.testing.expectEqualStrings("sometimes_right_only", replay_a.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 0), replay_a.failed_step_index);

    const replay_b = replayTrace(MakeAsymModel.build(false), Action, res_b_first.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay_b.status);
    try std.testing.expectEqualStrings("sometimes_right_only", replay_b.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 0), replay_b.failed_step_index);

    try std.testing.expect(!@hasDecl(PropertyWitness(Action), "deinit"));
}

test "bfs: synthesized symmetric cycle checks property canonical invariance and matches replayTrace" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { rotate = 0 };

    const MakeRotModel = struct {
        fn build(comptime asymmetric: bool) type {
            return struct {
                pub const State = struct {
                    slots: [3]u8 = .{ 1, 0, 0 },
                };
                pub fn init() State {
                    return .{};
                }
                pub fn progressMetric(_: *const State) u64 {
                    return 0;
                }
                pub fn canonicalize(state: *State) void {
                    hash_mod.sortCanonicalPool(u8, &state.slots);
                }
                pub fn actions(_: *const State, out: []Action) []const Action {
                    out[0] = .rotate;
                    return out[0..1];
                }
                pub fn step(state: *State, _: Action) bool {
                    const a = state.slots[0];
                    const b = state.slots[1];
                    const c = state.slots[2];
                    state.slots = .{ b, c, a };
                    return true;
                }
                pub fn sometimes_check(state: *const State) bool {
                    if (comptime asymmetric) {
                        return state.slots[1] == 0;
                    }
                    return state.slots[0] + state.slots[1] + state.slots[2] == 1;
                }
            };
        }
    };

    var asym_res = try BfsModelChecker(MakeRotModel.build(true), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer asym_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, asym_res.status);
    try std.testing.expectEqualStrings("sometimes_check", asym_res.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 2), asym_res.counterexample.len);

    const asym_replay = replayTrace(MakeRotModel.build(true), Action, asym_res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.safety_violation, asym_replay.status);
    try std.testing.expectEqualStrings("sometimes_check", asym_replay.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 1), asym_replay.failed_step_index);

    var sym_res = try BfsModelChecker(MakeRotModel.build(false), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer sym_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.livelock, sym_res.status);
    const sym_replay = replayTrace(MakeRotModel.build(false), Action, sym_res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, sym_replay.status);
}

test "bfs: record_witness_corpus synthesizes shortest action, rejection, terminal, bucket, and property witnesses" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { inc = 0, finish = 1 };

    const CorpusModel = struct {
        pub const State = struct {
            count: u8 = 0,
            done: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.done) return out[0..0];
            out[0] = .inc;
            out[1] = .finish;
            return out[0..2];
        }
        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .inc => {
                    if (state.count >= 2) return false;
                    state.count += 1;
                    return true;
                },
                .finish => {
                    if (state.count < 2) return false;
                    state.done = true;
                    return true;
                },
            }
        }
        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }
        pub fn witnessBucket(state: *const State) ?u32 {
            return state.count;
        }
        pub fn sometimes_full(state: *const State) bool {
            return state.count == 2;
        }
    };

    var res = try BfsModelChecker(CorpusModel, Action).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_witness_corpus = true,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    var saw_accept_inc = false;
    var saw_accept_finish = false;
    var saw_reject_inc = false;
    var saw_reject_finish = false;
    var saw_terminal = false;
    var saw_prop = false;
    var bucket_count: usize = 0;

    for (res.witness_corpus) |entry| {
        switch (entry.kind) {
            .action_accepted => {
                if (std.mem.eql(u8, entry.label, "inc")) saw_accept_inc = true;
                if (std.mem.eql(u8, entry.label, "finish")) saw_accept_finish = true;
            },
            .action_rejected => {
                if (std.mem.eql(u8, entry.label, "inc")) saw_reject_inc = true;
                if (std.mem.eql(u8, entry.label, "finish")) saw_reject_finish = true;
            },
            .terminal => {
                saw_terminal = true;
                try std.testing.expectEqual(@as(usize, 3), entry.steps.len);
            },
            .property => {
                if (std.mem.eql(u8, entry.label, "sometimes_full")) {
                    saw_prop = true;
                    try std.testing.expectEqual(@as(usize, 2), entry.steps.len);
                }
            },
            .bucket => {
                bucket_count += 1;
            },
        }
    }

    try std.testing.expect(saw_accept_inc);
    try std.testing.expect(saw_accept_finish);
    try std.testing.expect(saw_reject_inc);
    try std.testing.expect(saw_reject_finish);
    try std.testing.expect(saw_terminal);
    try std.testing.expect(saw_prop);
    try std.testing.expectEqual(@as(usize, 3), bucket_count);

    var corpus_only = try BfsModelChecker(CorpusModel, Action).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_property_witnesses = false,
        .record_witness_corpus = true,
    });
    defer corpus_only.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), corpus_only.propertyWitness("sometimes_full").?.steps.len);
    var found_prop_trace = false;
    for (corpus_only.witness_corpus) |entry| {
        if (entry.kind == .property and std.mem.eql(u8, entry.label, "sometimes_full")) {
            try std.testing.expectEqual(@as(usize, 2), entry.steps.len);
            found_prop_trace = true;
        }
    }
    try std.testing.expect(found_prop_trace);

    const IntActionModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(s: *const State, out: []u8) []const u8 {
            if (s.v >= 1) return out[0..0];
            out[0] = 1;
            return out[0..1];
        }
        pub fn step(s: *State, a: u8) bool {
            if (s.v >= 1 or a != 1) return false;
            s.v = 1;
            return true;
        }
        pub fn isTerminal(s: *const State) bool {
            return s.v >= 1;
        }
        pub fn sometimes_one(s: *const State) bool {
            return s.v == 1;
        }
    };
    var int_res = try BfsModelChecker(IntActionModel, u8).check(alloc, .{
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer int_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, int_res.status);
    try std.testing.expect(int_res.witness_corpus.len >= 2);
}

test "bfs: concrete witnessBucket records distinct buckets before canonical deduplication" {
    const Action = union(enum) {
        set: u1,
    };
    const Model = struct {
        pub const State = struct {
            slots: [2]u8,
        };
        pub fn init() State {
            return .{ .slots = .{ 0, 0 } };
        }
        pub fn canonicalize(s: *State) void {
            if (s.slots[0] > s.slots[1]) {
                const tmp = s.slots[0];
                s.slots[0] = s.slots[1];
                s.slots[1] = tmp;
            }
        }
        pub fn isTerminal(s: *const State) bool {
            return s.slots[0] != 0 or s.slots[1] != 0;
        }
        pub fn witnessBucket(s: *const State) ?u32 {
            if (s.slots[0] == 1 and s.slots[1] == 0) return 10;
            if (s.slots[0] == 0 and s.slots[1] == 1) return 20;
            return null;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            if (isTerminal(s)) return out[0..0];
            out[0] = .{ .set = 0 };
            out[1] = .{ .set = 1 };
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) bool {
            switch (a) {
                .set => |idx| {
                    if (s.slots[idx] != 0) return false;
                    s.slots[idx] = 1;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    var saw_10 = false;
    var saw_20 = false;
    for (res.witness_corpus) |entry| {
        if (entry.kind == .bucket and entry.bucket_id == 10) saw_10 = true;
        if (entry.kind == .bucket and entry.bucket_id == 20) saw_20 = true;
    }
    try std.testing.expect(saw_10);
    try std.testing.expect(saw_20);
}

test "bfs: early deadlock return preserves accumulated witness_corpus" {
    const Action = enum { blocked };
    const Model = struct {
        pub const State = struct { v: u8 };
        pub fn init() State {
            return .{ .v = 0 };
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .blocked;
            return out[0..1];
        }
        pub fn step(_: *State, _: Action) bool {
            return false;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.deadlock, res.status);
    try std.testing.expect(res.witness_corpus.len >= 1);
    try std.testing.expectEqual(WitnessKind.action_rejected, res.witness_corpus[0].kind);
    try std.testing.expectEqualStrings("blocked", res.witness_corpus[0].label);
}

test "bfs: cycle lifting ignores mismatched direct action before checking property invariance" {
    const Action = enum { step_owner0, step_owner1 };
    const Model = struct {
        pub const State = struct {
            owner: u1,
            phase: u1,
            poison: bool = false,
        };
        pub fn init() State {
            return .{ .owner = 0, .phase = 0, .poison = false };
        }
        pub fn canonicalize(s: *State) void {
            s.owner = 0;
            if (s.poison) s.poison = false;
        }
        pub fn progressMetric(_: *const State) u64 {
            return 0;
        }
        pub fn reachable_poisoned(s: *const State) bool {
            return s.poison;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            out[0] = if (s.owner == 0) .step_owner0 else .step_owner1;
            return out[0..1];
        }
        pub fn step(s: *State, a: Action) bool {
            switch (a) {
                .step_owner0 => {
                    if (s.owner == 0) {
                        s.owner = 1;
                        s.phase ^= 1;
                        return true;
                    }
                    s.poison = true;
                    return true;
                },
                .step_owner1 => {
                    if (s.owner == 1) {
                        s.owner = 0;
                        s.phase ^= 1;
                        return true;
                    }
                    return false;
                },
            }
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 8,
        .max_stutter_steps = 4,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expect(res.counterexample.len >= 4);
}

test "bfs: witness_corpus marks from_custom_initial_state when BfsConfig.initial_state is set" {
    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { v: u8 };
        pub fn init() State {
            return .{ .v = 0 };
        }
        pub fn isTerminal(s: *const State) bool {
            return s.v >= 2;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            if (s.v >= 2) return out[0..0];
            out[0] = .inc;
            return out[0..1];
        }
        pub fn step(s: *State, _: Action) bool {
            if (s.v >= 2) return false;
            s.v += 1;
            return true;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .initial_state = .{ .v = 1 },
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expect(res.witness_corpus.len > 0);
    for (res.witness_corpus) |entry| {
        try std.testing.expect(entry.from_custom_initial_state);
    }
}

test "bfs: optional Model.witnessIsRejected classifies void-step state-encoded rejections in witness_corpus" {
    const Action = enum { produce, consume };
    const Outcome = enum { ok, rejected_empty, rejected_full };
    const Model = struct {
        pub const State = struct {
            items: u8 = 0,
            last_outcome: Outcome = .ok,
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .produce;
            out[1] = .consume;
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) void {
            switch (a) {
                .produce => {
                    if (s.items >= 2) {
                        s.last_outcome = .rejected_full;
                        return;
                    }
                    s.items += 1;
                    s.last_outcome = .ok;
                },
                .consume => {
                    if (s.items == 0) {
                        s.last_outcome = .rejected_empty;
                        return;
                    }
                    s.items -= 1;
                    s.last_outcome = .ok;
                },
            }
        }
        pub fn witnessIsRejected(_: *const State, after: *const State, _: Action) bool {
            return after.last_outcome != .ok;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expectEqual(@as(usize, 0), res.transitions_rejected);

    var produce_accept_len: ?usize = null;
    var produce_reject_len: ?usize = null;
    var consume_accept_len: ?usize = null;
    var consume_reject_len: ?usize = null;
    for (res.witness_corpus) |entry| {
        if (entry.kind == .action_accepted and std.mem.eql(u8, entry.label, "produce")) {
            produce_accept_len = entry.steps.len;
        } else if (entry.kind == .action_rejected and std.mem.eql(u8, entry.label, "produce")) {
            produce_reject_len = entry.steps.len;
        } else if (entry.kind == .action_accepted and std.mem.eql(u8, entry.label, "consume")) {
            consume_accept_len = entry.steps.len;
        } else if (entry.kind == .action_rejected and std.mem.eql(u8, entry.label, "consume")) {
            consume_reject_len = entry.steps.len;
        }
    }

    try std.testing.expectEqual(@as(?usize, 1), produce_accept_len);
    try std.testing.expectEqual(@as(?usize, 3), produce_reject_len);
    try std.testing.expectEqual(@as(?usize, 2), consume_accept_len);
    try std.testing.expectEqual(@as(?usize, 1), consume_reject_len);
}

test "bfs: optional Model.witnessIsRejected supports by-value State and *const Action parameters" {
    const Action = enum { inc, dec };
    const Model = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            out[1] = .dec;
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) void {
            switch (a) {
                .inc => if (s.v < 1) {
                    s.v += 1;
                },
                .dec => if (s.v > 0) {
                    s.v -= 1;
                },
            }
        }
        pub fn witnessIsRejected(before: State, after: State, _: *const Action) bool {
            return before.v == after.v;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 6,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    var saw_inc_accept = false;
    var saw_inc_reject = false;
    var saw_dec_accept = false;
    var saw_dec_reject = false;
    for (res.witness_corpus) |entry| {
        if (entry.kind == .action_accepted and std.mem.eql(u8, entry.label, "inc")) saw_inc_accept = true;
        if (entry.kind == .action_rejected and std.mem.eql(u8, entry.label, "inc")) saw_inc_reject = true;
        if (entry.kind == .action_accepted and std.mem.eql(u8, entry.label, "dec")) saw_dec_accept = true;
        if (entry.kind == .action_rejected and std.mem.eql(u8, entry.label, "dec")) saw_dec_reject = true;
    }
    try std.testing.expect(saw_inc_accept);
    try std.testing.expect(saw_inc_reject);
    try std.testing.expect(saw_dec_accept);
    try std.testing.expect(saw_dec_reject);
}

test "bfs: unrelated Model.isRejected helper does not collide with witnessIsRejected" {
    const Action = enum { step_one };
    const Model = struct {
        pub const State = struct {
            rejected: bool = false,
            count: u8 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .step_one;
            return out[0..1];
        }
        pub fn step(s: *State, _: Action) void {
            if (s.count < 1) {
                s.count += 1;
            } else {
                s.rejected = true;
            }
        }
        pub fn isRejected(s: *const State) bool {
            return s.rejected;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res_no_corpus = try Checker.check(std.testing.allocator, .{
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = false,
    });
    defer res_no_corpus.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.completed, res_no_corpus.status);

    var res_with_corpus = try Checker.check(std.testing.allocator, .{
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res_with_corpus.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.completed, res_with_corpus.status);
    try std.testing.expect(Model.isRejected(&.{ .rejected = true }));

    var saw_accept = false;
    var saw_reject = false;
    for (res_with_corpus.witness_corpus) |entry| {
        if (entry.kind == .action_accepted and std.mem.eql(u8, entry.label, "step_one")) saw_accept = true;
        if (entry.kind == .action_rejected and std.mem.eql(u8, entry.label, "step_one")) saw_reject = true;
    }
    try std.testing.expect(saw_accept);
    try std.testing.expect(!saw_reject);
}

test "cost sidecar propagates later paths, excludes rejected transitions and detects cycles" {
    const Action = enum { direct, detour, finish, idle, reject };
    const Model = struct {
        pub const State = struct { at: u8 = 0, cycle: u64 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn isTerminal(s: *const State) bool {
            return s.at == 3;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            if (s.at == 0) {
                out[0..3].* = .{ .direct, .detour, .reject };
                return out[0..3];
            }
            if (s.at == 2) {
                out[0] = .direct;
                return out[0..1];
            }
            out[0..2].* = .{ .finish, .idle };
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) bool {
            switch (a) {
                .reject => return false,
                .direct => s.at = 1,
                .detour => s.at = 2,
                .finish => s.at = 3,
                .idle => {},
            }
            return true;
        }
        pub fn transitionCost(s: *const State, a: Action, _: *const State) u64 {
            return switch (a) {
                .reject => 100,
                .idle => s.cycle,
                .detour => 5,
                else => 2,
            };
        }
    };
    const Checker = BfsModelChecker(Model, Action);
    const alloc = std.testing.allocator;
    for ([_]?u64{ null, 9, 8 }, [_]BfsStatus{ .completed, .completed, .cost_exceeded }) |limit, status| {
        var r = try Checker.check(alloc, .{ .max_cost = limit });
        defer r.deinit(alloc);
        try std.testing.expectEqual(status, r.status);
        try std.testing.expectEqual(@as(usize, 4), r.explored_states);
        try std.testing.expectEqual(@as(?u128, if (limit != null) 9 else null), r.max_cost_reached);
    }
    var cycle = try Checker.check(alloc, .{ .max_cost = std.math.maxInt(u64), .initial_state = .{ .cycle = 1 } });
    defer cycle.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.positive_cost_cycle, cycle.status);
    var frontier = try Checker.check(alloc, .{ .max_cost = 4, .max_depth = 0 });
    defer frontier.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.cost_exceeded, frontier.status);
}

test "cost sidecar widens before summing and ignores zero cycles" {
    const Action = enum { advance, idle };
    const Model = struct {
        pub const State = struct { n: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0..2].* = .{ .idle, .advance };
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) void {
            if (a == .advance) s.n += 1;
        }
        pub fn isTerminal(s: *const State) bool {
            return s.n == 2;
        }
        pub fn transitionCost(_: *const State, a: Action, _: *const State) u64 {
            return if (a == .idle) 0 else std.math.maxInt(u64);
        }
    };
    var r = try BfsModelChecker(Model, Action).check(std.testing.allocator, .{ .max_cost = std.math.maxInt(u64) });
    defer r.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.cost_exceeded, r.status);
    try std.testing.expectEqual(@as(?u128, 2 * std.math.maxInt(u64)), r.max_cost_reached);
}

test "cost sidecar ignores unrelated declarations and accepts by-value state" {
    const Action = enum { advance };
    const Fixture = struct {
        const Snapshot = struct { n: u8 = 0 };
        fn unrelated(_: u32) u64 {
            return 42;
        }
        fn byValue(before: Snapshot, _: Action, after: Snapshot) u64 {
            return 7 * (after.n - before.n);
        }
        fn model(comptime hook: anytype) type {
            return struct {
                pub const State = Snapshot;
                pub const transitionCost = hook;
                pub fn init() State {
                    return .{};
                }
                pub fn isTerminal(s: *const State) bool {
                    return s.n == 1;
                }
                pub fn actions(_: *const State, out: []Action) []const Action {
                    out[0] = .advance;
                    return out[0..1];
                }
                pub fn step(s: *State, _: Action) void {
                    s.n += 1;
                }
            };
        }
    };
    const alloc = std.testing.allocator;
    inline for (.{ Fixture.unrelated, 42, Fixture.byValue }, .{ 1, 1, 7 }) |hook, expected| {
        const Checker = BfsModelChecker(Fixture.model(hook), Action);
        var plain = try Checker.check(alloc, .{});
        defer plain.deinit(alloc);
        try std.testing.expectEqual(BfsStatus.completed, plain.status);
        try std.testing.expectEqual(@as(?u128, null), plain.max_cost_reached);
        var weighted = try Checker.check(alloc, .{ .max_cost = 1 });
        defer weighted.deinit(alloc);
        try std.testing.expectEqual(@as(?u128, expected), weighted.max_cost_reached);
        try std.testing.expectEqual(if (expected == 1) BfsStatus.completed else BfsStatus.cost_exceeded, weighted.status);
    }
}

test "bfs: result JSON embeds a counterexample trace that replays to the same invariant" {
    const alloc = std.testing.allocator;
    const Model = struct {
        pub const State = struct { n: u32 = 0 };
        pub const Action = union(enum) { add: u32, reset };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .{ .add = 3 };
            out[1] = .reset;
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) bool {
            switch (a) {
                .add => |v| s.n += v,
                .reset => s.n = 0,
            }
            return true;
        }
        pub fn inv_below_seven(s: *const State) bool {
            return s.n < 7;
        }
    };
    var res = try BfsModelCheckerFor(Model).check(alloc, .{ .max_states = 64, .max_depth = 8 });
    defer res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, res.status);

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try res.writeJson(&out.writer);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
    defer parsed.deinit();
    const trace_obj = parsed.value.object.get("counterexample_trace").?.object;
    const steps_json = trace_obj.get("steps").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), steps_json.len);
    try std.testing.expectEqual(@as(i64, 3), steps_json[0].object.get("action").?.object.get("add").?.integer);

    const steps = try trace.decodeTraceBase64(Model.Action, alloc, trace_obj.get("sbtr_base64").?.string);
    defer alloc.free(steps);
    const replay = replayTraceFor(Model, steps, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings(res.failed_invariant.?, replay.failed_invariant.?);

    var clean = try BfsModelCheckerFor(Model).check(alloc, .{ .max_states = 64, .max_depth = 1 });
    defer clean.deinit(alloc);
    out.clearRetainingCapacity();
    try clean.writeJson(&out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"counterexample_trace\":null") != null);
}
