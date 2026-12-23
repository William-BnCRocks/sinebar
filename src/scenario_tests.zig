const std = @import("std");
const auto_shrink = @import("auto_shrink.zig");
const env = @import("env.zig");
const replay = @import("replay.zig");
const scenario = @import("scenario.zig");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");

const testing = std.testing;

const Action = union(enum) { idle, reset, add: u8 };

fn Counter(comptime limit: u32) type {
    return struct {
        pub const name: []const u8 = "counter";
        pub const Action = scenario_action;
        pub const State = struct { sum: u32 = 0 };
        pub const action_domain: []const scenario_action = &.{ .idle, .reset, .{ .add = 1 }, .{ .add = 3 } };

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []scenario_action) []const scenario_action {
            @memcpy(out[0..action_domain.len], action_domain);
            return out[0..action_domain.len];
        }

        pub fn step(state: *State, action: scenario_action) void {
            switch (action) {
                .idle => {},
                .reset => state.sum = 0,
                .add => |n| state.sum += n,
            }
        }

        pub fn inv_below_limit(state: *const State) bool {
            return state.sum < limit;
        }
    };
}

const scenario_action = Action;

const LeakySut = struct {
    sum: u32 = 0,
    clock_seen: i64 = 0,

    pub fn init(e: *env.Env) LeakySut {
        return .{ .clock_seen = e.clock.nowWallNs() };
    }

    pub fn step(self: *LeakySut, _: *env.Env, action: Action) void {
        switch (action) {
            .idle => {},
            .reset => if (self.sum != 5) {
                self.sum = 0;
            },
            .add => |n| self.sum += n,
        }
    }

    pub fn projectToModel(self: *const LeakySut) Counter(std.math.maxInt(u32)).State {
        return .{ .sum = self.sum };
    }
};

const bfs_failing = scenario.bfsScenario("counter/bfs", Counter(6), .{});
const bfs_passing = scenario.bfsScenario("counter/bfs-bounded", Counter(1000), .{ .max_depth = 3 });
const shadow_failing = scenario.shadowScenario("counter/shadow", Counter(std.math.maxInt(u32)), LeakySut, .{
    .shadow = .{ .seed = 77, .initial_wall_ns = -5 },
});
const all = [_]scenario.Scenario{ bfs_failing, bfs_passing, shadow_failing };

fn runOnce(target: scenario.Scenario, options: scenario.RunOptions) ![]u8 {
    var log: std.Io.Writer.Discarding = .init(&.{});
    const report = try target.run(testing.allocator, options, &log.writer);
    return report.replay_file orelse error.TestExpectedCounterexample;
}

fn replayVerdict(target: scenario.Scenario, bytes: []const u8) !replay.Verdict {
    var log: std.Io.Writer.Discarding = .init(&.{});
    return target.replayFile(testing.allocator, bytes, &log.writer);
}

fn swapped(bytes: []const u8, from: []const u8, to: []const u8) ![]u8 {
    try testing.expect(std.mem.count(u8, bytes, from) == 1);
    return std.mem.replaceOwned(u8, testing.allocator, bytes, from, to);
}

test "scenario: both engines write identical replay files on every run and replay them verbatim" {
    for ([_]scenario.Scenario{ bfs_failing, shadow_failing }) |target| {
        const first = try runOnce(target, .{});
        defer testing.allocator.free(first);
        const second = try runOnce(target, .{});
        defer testing.allocator.free(second);
        try testing.expectEqualStrings(first, second);
        try testing.expectEqual(.verbatim, try replayVerdict(target, first));
    }
}

test "scenario: an exhausted shrink budget is recorded as not_minimal and still replays" {
    for ([_]scenario.Scenario{ bfs_failing, shadow_failing }) |target| {
        const starved = try runOnce(target, .{ .shrink_budget = 1 });
        defer testing.allocator.free(starved);
        try testing.expect(std.mem.find(u8, starved, "\"minimality\":\"not_minimal\"") != null);
        try testing.expectEqual(.verbatim, try replayVerdict(target, starved));
        const funded = try runOnce(target, .{});
        defer testing.allocator.free(funded);
        try testing.expect(std.mem.find(u8, funded, "\"minimality\":\"minimal\"") != null);
    }
}

test "scenario: replay reports every way a file can stop matching" {
    const bytes = try runOnce(bfs_failing, .{});
    defer testing.allocator.free(bytes);
    const Case = struct { []const u8, []const u8, replay.Verdict };
    for ([_]Case{
        .{ "inv_below_limit", "inv_other", .signature_changed },
        .{ "\"failed_step_index\":1", "\"failed_step_index\":0", .failed_step_changed },
        .{ "\"steps\":[{\"action\":{\"add\":3}", "\"steps\":[{\"action\":{\"add\":4}", .not_canonical },
        .{ "\"scenario\":", "\"scenario\": ", .not_canonical },
    }) |case| {
        const edited = try swapped(bytes, case[0], case[1]);
        defer testing.allocator.free(edited);
        try testing.expectEqual(case[2], try replayVerdict(bfs_failing, edited));
    }
    const fixed = scenario.bfsScenario("counter/bfs", Counter(1000), .{});
    try testing.expectEqual(.no_failure, try replayVerdict(fixed, bytes));
}

test "scenario: malformed replay files are rejected with a specific error" {
    const bytes = try runOnce(shadow_failing, .{});
    defer testing.allocator.free(bytes);
    try testing.expectError(error.InvalidReplayFile, replayVerdict(shadow_failing, bytes[0 .. bytes.len / 2]));
    try testing.expectError(error.InvalidReplayFile, replayVerdict(shadow_failing, "[]"));
    try testing.expectError(error.ScenarioMismatch, replayVerdict(bfs_failing, bytes));
    const Case = struct { []const u8, []const u8, anyerror };
    for ([_]Case{
        .{ "sinebar.replay.v1", "sinebar.replay.v9", error.UnsupportedReplaySchema },
        .{ "\"engine\":\"shadow\"", "\"engine\":\"bfs\"", error.EngineMismatch },
        .{ "\"sbtr_base64\":\"U0JU", "\"sbtr_base64\":\"AAAA", error.InvalidTraceMagic },
        .{ "\"minimality\":\"minimal\"", "\"minimality\":\"tiny\"", error.InvalidReplayFile },
        .{ "\"original_len\":", "\"original_len\":-", error.InvalidReplayFile },
    }) |case| {
        const edited = try swapped(bytes, case[0], case[1]);
        defer testing.allocator.free(edited);
        try testing.expectError(case[2], replayVerdict(shadow_failing, edited));
    }
}

const FakeHost = struct {
    stored: *std.ArrayList(u8),

    pub fn nowNs(_: FakeHost) u64 {
        return 0;
    }

    pub fn readFile(self: FakeHost, allocator: std.mem.Allocator, _: []const u8) ![]u8 {
        return allocator.dupe(u8, self.stored.items);
    }

    pub fn writeFile(self: FakeHost, _: []const u8, bytes: []const u8) !void {
        self.stored.clearRetainingCapacity();
        try self.stored.appendSlice(testing.allocator, bytes);
    }
};

fn expectCli(host: FakeHost, args: []const []const u8, code: scenario.ExitCode, needle: []const u8) !void {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    errdefer std.debug.print("{s}", .{out.written()});
    try testing.expectEqual(code, try scenario.runCli(testing.allocator, &all, args, &out.writer, host));
    try testing.expect(std.mem.find(u8, out.written(), needle) != null);
}

test "scenario: the command line runs exactly one scenario and round-trips its replay file" {
    var stored: std.ArrayList(u8) = .empty;
    defer stored.deinit(testing.allocator);
    const host: FakeHost = .{ .stored = &stored };
    try expectCli(host, &.{"--list"}, .ok, "shadow counter/shadow\n");
    try expectCli(host, &.{ "--test", "counter/bfs", "--out", "f" }, .counterexample, "scenarios_run=1");
    try expectCli(host, &.{ "--replay", "f" }, .ok, "verdict=verbatim");
    try expectCli(host, &.{ "--test", "counter/bfs-bounded" }, .ok, "outcome=bound_reached");
    try expectCli(host, &.{ "--test", "counter/shadow", "--seed", "9", "--out", "f" }, .counterexample, "seed=0x");
    std.mem.replaceScalar(u8, stored.items, 'j', 'k');
    try expectCli(host, &.{ "--test", "counter" }, .usage, "similar: counter/bfs\n");
    for ([_][]const []const u8{
        &.{},
        &.{"--test"},
        &.{ "--test", "a", "--replay", "b" },
        &.{ "--replay", "f", "--seed", "1" },
        &.{ "--test", "counter/bfs", "--seed", "x" },
        &.{ "--list", "--bogus", "1" },
    }) |args| try expectCli(host, args, .usage, "usage:");
    var out: std.Io.Writer.Discarding = .init(&.{});
    try testing.expectError(error.SeedNotSupported, scenario.runCli(
        testing.allocator,
        &all,
        &.{ "--test", "counter/bfs", "--seed", "1" },
        &out.writer,
        host,
    ));
}

test "scenario: a replay that no longer matches exits with replay_mismatch" {
    var stored: std.ArrayList(u8) = .empty;
    defer stored.deinit(testing.allocator);
    const host: FakeHost = .{ .stored = &stored };
    try expectCli(host, &.{ "--test", "counter/bfs", "--out", "f" }, .counterexample, "replay file: f");
    const at = std.mem.find(u8, stored.items, "inv_below_limit").?;
    stored.items[at] = 'x';
    try expectCli(host, &.{ "--replay", "f" }, .replay_mismatch, "verdict=signature_changed");
}

const Wide = struct { bytes: [40]u8 };

fn anyStep(_: void, steps: []const trace.TraceStep(Wide)) ?shrink.FailureSignature {
    return if (steps.len > 0) .{ .failure_kind = .custom, .error_code = "any" } else null;
}

test "shrink: capped array and scalar searches never claim a minimal result" {
    const steps = [_]trace.TraceStep(Wide){.init(.{ .bytes = @splat(0xff) })};
    var capped = try shrink.shrinkTrace(Wide, testing.allocator, &steps, null, .{}, {}, anyStep);
    defer capped.deinit(testing.allocator);
    try testing.expect(!capped.hit_eval_budget and !capped.isMinimal());

    var full = try auto_shrink.shrinkWithOracle(Wide, testing.allocator, &steps, null, &.{}, .{}, {}, anyStep);
    defer full.deinit(testing.allocator);
    try testing.expect(full.is_minimal);
    try testing.expectEqual(@as([40]u8, @splat(0)), full.steps[0].action.bytes);

    const Oracle = struct {
        fn eval(_: void, s: []const trace.TraceStep(u32)) ?shrink.FailureSignature {
            return if (s.len > 0 and s[0].action >= 700) .{ .failure_kind = .custom } else null;
        }
    };
    const scalar = [_]trace.TraceStep(u32){.init(60_000)};
    var stopped = try shrink.shrinkTrace(
        u32,
        testing.allocator,
        &scalar,
        null,
        .{ .max_scalar_shrink_steps = 1 },
        {},
        Oracle.eval,
    );
    defer stopped.deinit(testing.allocator);
    try testing.expectEqual(stopped.steps[0].action == 700, stopped.isMinimal());
}

test "scenario: trigger change on final domain substitution still saves a verbatim replay" {
    const TAction = union(enum) { hit: u8 };
    const TModel = struct {
        pub const name: []const u8 = "trig";
        pub const Action = TAction;
        pub const State = struct { last: u8 = 0 };
        pub const action_domain: []const TAction = &.{ .{ .hit = 1 }, .{ .hit = 2 } };

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []TAction) []const TAction {
            @memcpy(out[0..action_domain.len], action_domain);
            return out[0..action_domain.len];
        }

        pub fn step(state: *State, action: TAction) void {
            state.last = action.hit;
        }

        pub fn inv_ok(state: *const State) bool {
            return state.last == 0;
        }
    };
    const TSut = struct {
        last: u8 = 0,

        pub fn init(_: *env.Env) @This() {
            return .{};
        }

        pub fn step(self: *@This(), _: *env.Env, action: TAction) void {
            self.last = action.hit;
        }

        pub fn projectToModel(self: *const @This()) TModel.State {
            return .{ .last = self.last };
        }

        pub fn failureTriggerId(self: *const @This()) []const u8 {
            return if (self.last == 1) "trig_one" else "trig_two";
        }
    };

    var saw_not_minimal_trig_one = false;
    var budget: usize = 1;
    while (budget <= 12) : (budget += 1) {
        const target = scenario.shadowScenario("trig/shadow", TModel, TSut, .{
            .runs = 1,
            .steps_per_run = 1,
            .seed = 2,
        });
        const bytes = try runOnce(target, .{ .shrink_budget = budget });
        defer testing.allocator.free(bytes);
        if (std.mem.find(u8, bytes, "\"minimality\":\"not_minimal\"") != null and
            std.mem.find(u8, bytes, "\"trig_one\"") != null)
        {
            saw_not_minimal_trig_one = true;
        }
        try testing.expectEqual(.verbatim, try replayVerdict(target, bytes));
    }
    try testing.expect(saw_not_minimal_trig_one);
}

test "replay: contradictory shrink metadata is rejected" {
    const bytes = try runOnce(bfs_failing, .{});
    defer testing.allocator.free(bytes);

    const orig_needle = "\"original_len\":";
    const orig_pos = std.mem.find(u8, bytes, orig_needle).? + orig_needle.len;
    const orig_end = std.mem.findScalarPos(u8, bytes, orig_pos, ',').?;
    const bad_orig = try std.fmt.allocPrint(testing.allocator, "{s}0{s}", .{ bytes[0..orig_pos], bytes[orig_end..] });
    defer testing.allocator.free(bad_orig);
    try testing.expectError(error.InvalidReplayFile, replayVerdict(bfs_failing, bad_orig));

    const eval_needle = "\"shrink_evaluations\":";
    const eval_pos = std.mem.find(u8, bytes, eval_needle).? + eval_needle.len;
    const eval_end = std.mem.findScalarPos(u8, bytes, eval_pos, ',').?;
    const bad_eval = try std.fmt.allocPrint(testing.allocator, "{s}9999999{s}", .{ bytes[0..eval_pos], bytes[eval_end..] });
    defer testing.allocator.free(bad_eval);
    try testing.expectError(error.InvalidReplayFile, replayVerdict(bfs_failing, bad_eval));
}

test "shrink: negative zero beyond array cap is not reported minimal" {
    const Floats = struct { vals: [17]f32 };
    const Oracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(Floats)) ?shrink.FailureSignature {
            return if (steps.len > 0) .{ .failure_kind = .custom, .error_code = "any" } else null;
        }
    };
    var vals: [17]f32 = @splat(0.0);
    vals[16] = -0.0;
    const steps = [_]trace.TraceStep(Floats){.init(.{ .vals = vals })};
    var res = try shrink.shrinkTrace(Floats, testing.allocator, &steps, null, .{}, {}, Oracle.eval);
    defer res.deinit(testing.allocator);
    try testing.expect(!res.isMinimal());
}

test "scenario: shadow deadlocks save and replay verbatim" {
    const DAction = enum { go };
    const DModel = struct {
        pub const name: []const u8 = "deadlock";
        pub const Action = DAction;
        pub const State = struct { done: bool = false };
        pub const action_domain: []const DAction = &.{.go};

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []DAction) []const DAction {
            out[0] = .go;
            return out[0..1];
        }

        pub fn isEnabled(state: *const State, _: DAction) bool {
            return !state.done;
        }

        pub fn step(state: *State, _: DAction) void {
            state.done = true;
        }
    };
    const DSut = struct {
        done: bool = false,

        pub fn init(_: *env.Env) @This() {
            return .{};
        }

        pub fn step(self: *@This(), _: *env.Env, _: DAction) void {
            self.done = true;
        }

        pub fn projectToModel(self: *const @This()) DModel.State {
            return .{ .done = self.done };
        }
    };
    const target = scenario.shadowScenario("deadlock/shadow", DModel, DSut, .{ .runs = 1, .steps_per_run = 4 });
    const bytes = try runOnce(target, .{});
    defer testing.allocator.free(bytes);
    try testing.expect(std.mem.find(u8, bytes, "\"error_code\":\"deadlock\"") != null);
    try testing.expectEqual(.verbatim, try replayVerdict(target, bytes));
}

test "replay: contradictory metadata is rejected even when no failure reproduces" {
    const bytes = try runOnce(bfs_failing, .{});
    defer testing.allocator.free(bytes);
    const fixed = scenario.bfsScenario("counter/bfs", Counter(1000), .{});
    const orig_needle = "\"original_len\":";
    const orig_pos = std.mem.find(u8, bytes, orig_needle).? + orig_needle.len;
    const orig_end = std.mem.findScalarPos(u8, bytes, orig_pos, ',').?;
    const bad_orig = try std.fmt.allocPrint(testing.allocator, "{s}0{s}", .{ bytes[0..orig_pos], bytes[orig_end..] });
    defer testing.allocator.free(bad_orig);
    try testing.expectError(error.InvalidReplayFile, replayVerdict(fixed, bad_orig));
}

test "replay.run accepts both infallible and fallible execute callbacks" {
    const bytes = try runOnce(bfs_failing, .{});
    defer testing.allocator.free(bytes);
    var file = try replay.File.parse(testing.allocator, bytes);
    defer file.deinit();
    const base: replay.Config = .{ .bfs = .{ .max_states = 4096, .max_depth = 16, .max_stutter_steps = 8 } };
    const Callbacks = struct {
        fn infallible(_: []const trace.TraceStep(Action), _: replay.Config) ?replay.Failure {
            return null;
        }
        fn fallible(_: []const trace.TraceStep(Action), _: replay.Config) replay.Error!?replay.Failure {
            return null;
        }
    };
    var r1 = try replay.run(Action, testing.allocator, &file, "counter/bfs", base, Callbacks.infallible);
    defer r1.deinit(testing.allocator);
    try testing.expectEqual(replay.Verdict.no_failure, r1.verdict);
    var r2 = try replay.run(Action, testing.allocator, &file, "counter/bfs", base, Callbacks.fallible);
    defer r2.deinit(testing.allocator);
    try testing.expectEqual(replay.Verdict.no_failure, r2.verdict);
}
