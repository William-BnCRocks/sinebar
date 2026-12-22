const std = @import("std");
const env = @import("env.zig");
const trace = @import("trace.zig");
const shadow = @import("shadow.zig");
const shadow_harness = @import("shadow_harness.zig");

test "verifyHarness certifies dual-polarity survived verdict and emits parseable NDJSON" {
    const alloc = std.testing.allocator;

    const Action = union(enum) {
        add: u8,
        sub: u8,
        reset,
    };
    const Model = struct {
        pub const State = struct {
            total: u16 = 0,
            resets: u16 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) error{Underflow}!void {
            switch (a) {
                .add => |v| s.total +|= v,
                .sub => |v| {
                    if (v > s.total) return error.Underflow;
                    s.total -= v;
                },
                .reset => {
                    s.total = 0;
                    s.resets +|= 1;
                },
            }
        }
        pub fn sometimes_nonzero(s: *const State) bool {
            return s.total > 0;
        }
        pub fn reachable_reset_seen(s: *const State) bool {
            return s.resets > 0;
        }
    };
    const CleanSut = struct {
        state: Model.State = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: Action) error{Underflow}!void {
            try Model.step(&self.state, a);
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return self.state;
        }
    };
    const PlantedBugSut = struct {
        state: Model.State = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: Action) error{Underflow}!void {
            try Model.step(&self.state, a);
            if (self.state.total >= 20) {
                self.state.total +|= 1;
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return self.state;
        }
    };

    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            const pick = prng.next() % 5;
            const action: Action = switch (pick) {
                0, 1, 2 => .{ .add = @intCast((prng.next() % 12) + 1) },
                3 => .{ .sub = @intCast((prng.next() % 4) + 1) },
                else => .reset,
            };
            return trace.TraceStep(Action).init(action);
        }
    };

    var json_out: std.Io.Writer.Allocating = .init(alloc);
    defer json_out.deinit();

    var res = try shadow_harness.verifyHarness(Model, CleanSut, Model, PlantedBugSut, Action, alloc, .{
        .name = "counter_dual",
        .planted_seeds = 8,
        .clean_seeds = 8,
        .steps_per_seed = 32,
        .report_format_override = .json,
        .report_writer = &json_out.writer,
    }, {}, Gen.next);
    defer res.deinit(alloc);

    try res.expectSurvived();
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.survived, res.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.none, res.inconclusive_reason);
    try std.testing.expect(res.planted_bug_killed);
    try std.testing.expect(res.planted_shrunk_len > 0);
    try std.testing.expect(res.planted_shrunk_len <= res.planted_original_len);
    try std.testing.expectEqual(@as(usize, 8), res.clean_seeds_run);
    try std.testing.expectEqual(@as(usize, 256), res.clean_steps_executed);
    try std.testing.expect(res.sensitivity != null and res.sensitivity.?.all_detected);

    const emitted = json_out.written();
    try std.testing.expect(emitted.len > 2);
    try std.testing.expectEqual(@as(u8, '\n'), emitted[emitted.len - 1]);
    const line = emitted[0 .. emitted.len - 1];
    try std.testing.expect(std.mem.indexOfScalar(u8, line, '\n') == null);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, line, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("sinebar.harness_verdict.v2", obj.get("schema").?.string);
    try std.testing.expectEqualStrings("counter_dual", obj.get("harness").?.string);
    try std.testing.expectEqualStrings("survived", obj.get("verdict").?.string);
    try std.testing.expectEqualStrings("none", obj.get("inconclusive_reason").?.string);
    try std.testing.expect(obj.get("planted_bug_killed").?.bool);
    try std.testing.expectEqual(@as(i64, 8), obj.get("clean_seeds_run").?.integer);
    try std.testing.expectEqual(@as(i64, 256), obj.get("clean_steps_executed").?.integer);
}

test "verifyHarness reports inconclusive when planted bug survives and killed when clean SUT fails" {
    const alloc = std.testing.allocator;

    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { n: u16 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.n +|= 1;
        }
    };
    const CleanSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 1;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };
    const BuggyCleanSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 1;
            if (self.n == 5) self.n = 99;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.inc);
        }
    };

    var dead_harness = try shadow_harness.verifyHarness(Model, CleanSut, Model, CleanSut, Action, alloc, .{
        .name = "dead_planted",
        .planted_seeds = 4,
        .clean_seeds = 4,
        .steps_per_seed = 10,
        .emit_report = false,
    }, {}, Gen.next);
    defer dead_harness.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, dead_harness.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.planted_bug_survived, dead_harness.inconclusive_reason);
    try std.testing.expect(!dead_harness.planted_bug_killed);
    try std.testing.expectError(error.HarnessInconclusive, dead_harness.expectSurvived());

    var killed_harness = try shadow_harness.verifyHarness(Model, BuggyCleanSut, Model, BuggyCleanSut, Action, alloc, .{
        .name = "buggy_clean",
        .planted_seeds = 4,
        .clean_seeds = 4,
        .steps_per_seed = 12,
        .emit_report = false,
    }, {}, Gen.next);
    defer killed_harness.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.killed, killed_harness.verdict);
    try std.testing.expect(killed_harness.planted_bug_killed);
    try std.testing.expect(killed_harness.clean_failure != null);
    try std.testing.expect(killed_harness.clean_shrunk_len > 0);
    try std.testing.expect(killed_harness.clean_shrunk_len <= 5);
    try std.testing.expectError(error.HarnessKilled, killed_harness.expectSurvived());
}

test "verifyHarness reports inconclusive on unsatisfied properties and blind projection fields" {
    const alloc = std.testing.allocator;

    const Action = enum { tick };
    const UnreachedModel = struct {
        pub const State = struct { n: u16 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.n +|= 1;
        }
        pub fn reachable_impossible(s: *const State) bool {
            return s.n > 10_000;
        }
    };
    const CleanSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 1;
        }
        pub fn projectToModel(self: *const @This()) UnreachedModel.State {
            return .{ .n = self.n };
        }
    };
    const PlantedSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 2;
        }
        pub fn projectToModel(self: *const @This()) UnreachedModel.State {
            return .{ .n = self.n };
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.tick);
        }
    };

    var prop_res = try shadow_harness.verifyHarness(UnreachedModel, CleanSut, UnreachedModel, PlantedSut, Action, alloc, .{
        .name = "unreached_prop",
        .planted_seeds = 2,
        .clean_seeds = 2,
        .steps_per_seed = 8,
        .emit_report = false,
    }, {}, Gen.next);
    defer prop_res.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, prop_res.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.unsatisfied_properties, prop_res.inconclusive_reason);

    const BlindState = struct {
        visible: u16 = 0,
        hidden: u16 = 0,
        pub fn canonicalView(self: @This()) u16 {
            return self.visible;
        }
    };
    const BlindModel = struct {
        pub const State = BlindState;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.visible +|= 1;
        }
    };
    const BlindCleanSut = struct {
        s: BlindState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.s.visible +|= 1;
        }
        pub fn projectToModel(self: *const @This()) BlindState {
            return self.s;
        }
    };
    const BlindPlantedSut = struct {
        s: BlindState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.s.visible +|= 2;
        }
        pub fn projectToModel(self: *const @This()) BlindState {
            return self.s;
        }
    };

    var blind_res = try shadow_harness.verifyHarness(BlindModel, BlindCleanSut, BlindModel, BlindPlantedSut, Action, alloc, .{
        .name = "blind_proj",
        .planted_seeds = 2,
        .clean_seeds = 2,
        .steps_per_seed = 4,
        .emit_report = false,
    }, {}, Gen.next);
    defer blind_res.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, blind_res.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.blind_projection_fields, blind_res.inconclusive_reason);
}

test "verifyFuzzHarness flags >90% rejections without fuzz_bounds and succeeds with fuzz_bounds" {
    const alloc = std.testing.allocator;

    const UnboundedAction = struct {
        slot: u16,
    };
    const BoundedAction = struct {
        slot: u16,
        pub const fuzz_bounds = .{
            .slot = .{ .min = 10, .max = 13 },
        };
    };

    const MakeHarness = struct {
        fn Model(comptime Act: type) type {
            return struct {
                pub const State = struct {
                    hits: u16 = 0,
                    rejects: u16 = 0,
                };
                pub fn init() State {
                    return .{};
                }
                pub fn step(s: *State, a: Act) error{OutOfRange}!void {
                    if (a.slot < 10 or a.slot > 13) {
                        s.rejects +|= 1;
                        return error.OutOfRange;
                    }
                    s.hits +|= 1;
                }
            };
        }
        fn CleanSut(comptime Act: type) type {
            const M = Model(Act);
            return struct {
                s: M.State = .{},
                pub fn init() @This() {
                    return .{};
                }
                pub fn step(self: *@This(), a: Act) error{OutOfRange}!void {
                    try M.step(&self.s, a);
                }
                pub fn projectToModel(self: *const @This()) M.State {
                    return self.s;
                }
            };
        }
        fn PlantedSut(comptime Act: type) type {
            const M = Model(Act);
            return struct {
                s: M.State = .{},
                pub fn init() @This() {
                    return .{};
                }
                pub fn step(self: *@This(), a: Act) error{OutOfRange}!void {
                    M.step(&self.s, a) catch |err| {
                        if (self.s.rejects == 1) self.s.hits +|= 9;
                        return err;
                    };
                    if (self.s.hits == 3) {
                        self.s.hits +|= 9;
                    }
                }
                pub fn projectToModel(self: *const @This()) M.State {
                    return self.s;
                }
            };
        }
    };

    try std.testing.expect(!shadow_harness.actionHasFuzzBounds(UnboundedAction));
    try std.testing.expect(shadow_harness.actionHasFuzzBounds(BoundedAction));

    var unbounded_res = try shadow_harness.verifyFuzzHarness(
        MakeHarness.Model(UnboundedAction),
        MakeHarness.CleanSut(UnboundedAction),
        MakeHarness.Model(UnboundedAction),
        MakeHarness.PlantedSut(UnboundedAction),
        UnboundedAction,
        alloc,
        .{
            .name = "unbounded_fuzz",
            .planted_seeds = 4,
            .clean_seeds = 4,
            .steps_per_seed = 32,
            .emit_report = false,
        },
    );
    defer unbounded_res.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, unbounded_res.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.excessive_rejections, unbounded_res.inconclusive_reason);
    try std.testing.expect(!unbounded_res.action_has_fuzz_bounds);
    try std.testing.expect(unbounded_res.rejection_rate_bps > 9000);
    try std.testing.expect(std.mem.indexOf(u8, unbounded_res.hint, "fuzz_bounds") != null);

    var bounded_res = try shadow_harness.verifyFuzzHarness(
        MakeHarness.Model(BoundedAction),
        MakeHarness.CleanSut(BoundedAction),
        MakeHarness.Model(BoundedAction),
        MakeHarness.PlantedSut(BoundedAction),
        BoundedAction,
        alloc,
        .{
            .name = "bounded_fuzz",
            .planted_seeds = 4,
            .clean_seeds = 4,
            .steps_per_seed = 32,
            .emit_report = false,
        },
    );
    defer bounded_res.deinit(alloc);
    try bounded_res.expectSurvived();
    try std.testing.expect(bounded_res.action_has_fuzz_bounds);
    try std.testing.expectEqual(@as(u16, 0), bounded_res.rejection_rate_bps);
}

test "verifyHarness attaches actionable TraceStep.fault_plan hint on sut_clock_mutation" {
    const alloc = std.testing.allocator;
    const Action = enum { noop };
    const Model = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const MutatingStepSut = struct {
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), e: *env.Env, _: Action) void {
            e.clock.mono_ns += 10;
        }
        pub fn projectToModel(_: *const @This()) Model.State {
            return .{};
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.noop);
        }
    };
    var res = try shadow_harness.verifyHarness(Model, MutatingStepSut, Model, MutatingStepSut, Action, alloc, .{
        .name = "clock_mut",
        .planted_seeds = 2,
        .clean_seeds = 2,
        .steps_per_seed = 4,
        .emit_report = false,
    }, {}, Gen.next);
    defer res.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.killed, res.verdict);
    try std.testing.expectEqualStrings("sut_clock_mutation", res.clean_failure.?.signature.failed_invariant_id);
    try std.testing.expect(std.mem.indexOf(u8, res.hint, "TraceStep.fault_plan") != null);
}

test "verifyHarness supports state-as-model types without nested State declaration" {
    const alloc = std.testing.allocator;
    const Action = enum { bump };
    const StateAsModel = struct {
        count: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.count +|= 1;
        }
    };
    const CleanSut = struct {
        count: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.count +|= 1;
        }
        pub fn projectToModel(self: *const @This()) StateAsModel {
            return .{ .count = self.count };
        }
    };
    const PlantedSut = struct {
        count: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.count +|= 2;
        }
        pub fn projectToModel(self: *const @This()) StateAsModel {
            return .{ .count = self.count };
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.bump);
        }
    };

    var res = try shadow_harness.verifyHarness(StateAsModel, CleanSut, StateAsModel, PlantedSut, Action, alloc, .{
        .name = "state_as_model",
        .planted_seeds = 2,
        .clean_seeds = 2,
        .steps_per_seed = 4,
        .emit_report = false,
    }, {}, Gen.next);
    defer res.deinit(alloc);
    try res.expectSurvived();
    try std.testing.expect(res.sensitivity != null and res.sensitivity.?.all_detected);
}

test "verifyHarness fails closed when clean_seeds or steps_per_seed is zero" {
    const alloc = std.testing.allocator;
    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { n: u16 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.n +|= 1;
        }
    };
    const BrokenCleanSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 5;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };
    const InitFailingPlantedSut = struct {
        n: u16 = 7,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 1;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.inc);
        }
    };

    var zero_seeds = try shadow_harness.verifyHarness(Model, BrokenCleanSut, Model, BrokenCleanSut, Action, alloc, .{
        .name = "zero_clean_seeds",
        .planted_seeds = 2,
        .clean_seeds = 0,
        .steps_per_seed = 8,
        .emit_report = false,
    }, {}, Gen.next);
    defer zero_seeds.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, zero_seeds.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.insufficient_clean_budget, zero_seeds.inconclusive_reason);
    try std.testing.expectEqual(@as(usize, 0), zero_seeds.clean_seeds_run);
    try std.testing.expectEqual(@as(usize, 0), zero_seeds.clean_steps_executed);
    try std.testing.expectError(error.HarnessInconclusive, zero_seeds.expectSurvived());

    var zero_steps = try shadow_harness.verifyHarness(Model, BrokenCleanSut, Model, InitFailingPlantedSut, Action, alloc, .{
        .name = "zero_steps_per_seed",
        .planted_seeds = 2,
        .clean_seeds = 2,
        .steps_per_seed = 0,
        .emit_report = false,
    }, {}, Gen.next);
    defer zero_steps.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, zero_steps.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.insufficient_clean_budget, zero_steps.inconclusive_reason);
    try std.testing.expectEqual(@as(usize, 0), zero_steps.clean_steps_executed);
    try std.testing.expectError(error.HarnessInconclusive, zero_steps.expectSurvived());
}

test "verifyHarness propagates report_writer errors without leaking" {
    const alloc = std.testing.allocator;
    const Action = enum { bump };
    const Model = struct {
        pub const State = struct { n: u16 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.n +|= 1;
        }
    };
    const CleanSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 1;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };
    const PlantedSut = struct {
        n: u16 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.n +|= 2;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.bump);
        }
    };

    var tiny_json: [16]u8 = undefined;
    var json_writer: std.Io.Writer = .fixed(&tiny_json);
    try std.testing.expectError(
        error.WriteFailed,
        shadow_harness.verifyHarness(Model, CleanSut, Model, PlantedSut, Action, alloc, .{
            .name = "writer_err_json",
            .planted_seeds = 2,
            .clean_seeds = 2,
            .steps_per_seed = 4,
            .report_format_override = .json,
            .report_writer = &json_writer,
        }, {}, Gen.next),
    );

    var tiny_text: [16]u8 = undefined;
    var text_writer: std.Io.Writer = .fixed(&tiny_text);
    try std.testing.expectError(
        error.WriteFailed,
        shadow_harness.verifyHarness(Model, CleanSut, Model, PlantedSut, Action, alloc, .{
            .name = "writer_err_text",
            .planted_seeds = 2,
            .clean_seeds = 2,
            .steps_per_seed = 4,
            .report_format_override = .text,
            .report_writer = &text_writer,
        }, {}, Gen.next),
    );
}

const FaultCounterHarness = struct {
    const Action = union(enum) {
        add: u32,
        hold,
    };
    const Model = struct {
        pub const State = struct { total: u32 = 0, now: u64 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, clock: *const env.VirtualClock, a: Action) void {
            switch (a) {
                .add => |v| s.total +|= v,
                .hold => {},
            }
            s.now = clock.mono_ns;
        }
    };
    const Sut = struct {
        total: u32 = 0,
        now: u64 = 0,
        base: u64,
        pub fn init(e: *env.Env) @This() {
            return .{ .base = e.clock.mono_ns };
        }
        pub fn step(self: *@This(), e: *env.Env, a: Action) void {
            switch (a) {
                .add => |v| self.total +|= v,
                .hold => {},
            }
            self.now = e.clock.mono_ns;
            if (self.now - self.base >= 100 and self.total >= 10) self.total += 1;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .total = self.total, .now = self.now };
        }
    };
    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            const action: Action = if (prng.next() % 3 == 0) .hold else .{ .add = @intCast(prng.next() % 5) };
            return .withFault(action, env.StepFaultPlan.withClock(prng.next() % 40, 0));
        }
    };

    fn runJson(alloc: std.mem.Allocator, out: *std.Io.Writer, shadow_cfg: shadow.ShadowConfig) !shadow_harness.HarnessResult(Model, Action) {
        return shadow_harness.verifyHarness(Model, Sut, Model, Sut, Action, alloc, .{
            .name = "repro_payload",
            .planted_seeds = 4,
            .clean_seeds = 4,
            .steps_per_seed = 32,
            .shadow_config = shadow_cfg,
            .report_format_override = .json,
            .report_writer = out,
        }, {}, Gen.next);
    }
};

test "verdict JSON v2 alone replays both shrunk failures to the recorded FailureSignature" {
    const alloc = std.testing.allocator;
    const H = FaultCounterHarness;
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var res = try H.runJson(alloc, &out.writer, .{ .seed = 77, .check_initial_state = false, .initial_mono_ns = 5_000 });
    defer res.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.killed, res.verdict);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    const repro = root.get("clean_repro").?.object;
    try std.testing.expect(repro.get("shrunk").?.bool);
    const trace_obj = repro.get("trace").?.object;
    const json_steps = trace_obj.get("steps").?.array.items;
    try std.testing.expectEqual(res.clean_shrunk_len, json_steps.len);
    try std.testing.expect(json_steps.len > 0);
    var fault_steps: usize = 0;
    for (json_steps) |step| {
        if (step.object.get("fault_plan").? == .object) fault_steps += 1;
    }
    try std.testing.expect(fault_steps > 0);
    var hash_buf: [18]u8 = undefined;
    const expected_hash = try std.fmt.bufPrint(&hash_buf, "0x{x:0>16}", .{trace.actionSchemaHash(H.Action)});
    try std.testing.expectEqualStrings(expected_hash, trace_obj.get("action_schema_hash").?.string);

    const decoded = try trace.decodeTraceBase64(H.Action, alloc, trace_obj.get("sbtr_base64").?.string);
    defer alloc.free(decoded);
    const Runner = shadow.ShadowRunner(H.Model, H.Sut, H.Action);
    const config = try shadow.applyShadowConfigJson(.{}, repro.get("shadow_config").?);
    try std.testing.expectEqual(@as(u64, 77), config.seed);
    try std.testing.expectEqual(@as(u64, 5_000), config.initial_mono_ns);
    const direct = Runner.runTrace(decoded, config);
    try std.testing.expect(direct.signature().?.eql(res.clean_failure.?.signature));

    for ([_]shadow_harness.VerdictSide{ .planted, .clean }) |side| {
        const replay = try shadow_harness.replayVerdictJson(H.Model, H.Sut, H.Action, alloc, out.written(), side, .{});
        try std.testing.expect(replay.reproduced);
        const want = switch (side) {
            .planted => res.planted_signature.?,
            .clean => res.clean_failure.?.signature,
        };
        try std.testing.expect(replay.summary.signature().?.eql(want));
    }
}

test "replayVerdictJson rejects older schemas, missing repros and mismatched failures" {
    const alloc = std.testing.allocator;
    const H = FaultCounterHarness;
    const FixedSut = struct {
        inner: H.Model.State = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), e: *env.Env, a: H.Action) void {
            H.Model.step(&self.inner, &e.clock, a);
        }
        pub fn projectToModel(self: *const @This()) H.Model.State {
            return self.inner;
        }
    };
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var res = try H.runJson(alloc, &out.writer, .{});
    defer res.deinit(alloc);

    const fixed = try shadow_harness.replayVerdictJson(H.Model, FixedSut, H.Action, alloc, out.written(), .clean, .{});
    try std.testing.expect(fixed.summary.passed);
    try std.testing.expect(!fixed.reproduced);

    const OtherAction = union(enum) { add: u16, hold };
    const OtherModel = struct {
        pub const State = struct { n: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: OtherAction) void {}
    };
    const OtherSut = struct {
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: OtherAction) void {}
        pub fn projectToModel(_: *const @This()) OtherModel.State {
            return .{};
        }
    };
    try std.testing.expectError(
        error.ActionSchemaMismatch,
        shadow_harness.replayVerdictJson(OtherModel, OtherSut, OtherAction, alloc, out.written(), .clean, .{}),
    );
    var diag: trace.DecodeDiagnostic = undefined;
    try std.testing.expectError(
        error.ActionSchemaMismatch,
        shadow_harness.replayVerdictJsonWithDiag(OtherModel, OtherSut, OtherAction, alloc, out.written(), .clean, .{}, &diag),
    );
    try std.testing.expectEqual(@as(?u64, trace.actionSchemaHash(OtherAction)), diag.expected_schema_hash);
    try std.testing.expectEqual(@as(?u64, trace.actionSchemaHash(H.Action)), diag.actual_schema_hash);
    try std.testing.expectError(
        error.UnsupportedVerdictSchema,
        shadow_harness.replayVerdictJson(H.Model, H.Sut, H.Action, alloc, "{\"schema\":\"sinebar.harness_verdict.v1\"}", .clean, .{}),
    );
    try std.testing.expectError(
        error.VerdictHasNoRepro,
        shadow_harness.replayVerdictJson(H.Model, H.Sut, H.Action, alloc, "{\"schema\":\"sinebar.harness_verdict.v2\",\"clean_repro\":null}", .clean, .{}),
    );
    try std.testing.expectError(
        error.InvalidVerdictJson,
        shadow_harness.replayVerdictJson(H.Model, H.Sut, H.Action, alloc, "{", .clean, .{}),
    );
}

test "a clean failure that shrinking cannot reproduce still embeds its unshrunk prefix" {
    const alloc = std.testing.allocator;
    const H = FaultCounterHarness;
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    const PlantedSut = struct {
        inner: H.Model.State = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), e: *env.Env, a: H.Action) void {
            H.Model.step(&self.inner, &e.clock, a);
            self.inner.total += 1;
        }
        pub fn projectToModel(self: *const @This()) H.Model.State {
            return self.inner;
        }
    };
    const FlakySut = struct {
        inner: H.Model.State = .{},
        var failures: usize = 0;
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), e: *env.Env, a: H.Action) void {
            H.Model.step(&self.inner, &e.clock, a);
            if (failures == 0) {
                failures = 1;
                self.inner.total += 1;
            }
        }
        pub fn projectToModel(self: *const @This()) H.Model.State {
            return self.inner;
        }
    };
    FlakySut.failures = 0;
    var res = try shadow_harness.verifyHarness(H.Model, FlakySut, H.Model, PlantedSut, H.Action, alloc, .{
        .planted_seeds = 1,
        .clean_seeds = 1,
        .steps_per_seed = 8,
        .report_format_override = .json,
        .report_writer = &out.writer,
    }, {}, H.Gen.next);
    defer res.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.killed, res.verdict);
    try std.testing.expect(!res.clean_repro.?.shrunk);
    try std.testing.expectEqualStrings("FailureNotReproduced", res.clean_repro.?.shrink_error);
    try std.testing.expectEqual(res.clean_original_len, res.clean_shrunk_steps.len);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"shrink_error\":\"FailureNotReproduced\"") != null);
}

const StartupPlantedHarness = struct {
    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { n: u16 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.n +|= 1;
        }
    };
    fn SutWith(comptime mode: enum { clean, init_error, bad_initial_projection }) type {
        return struct {
            n: u16 = if (mode == .bad_initial_projection) 7 else 0,
            pub fn init() error{PortInUse}!@This() {
                if (mode == .init_error) return error.PortInUse;
                return .{};
            }
            pub fn step(self: *@This(), _: Action) void {
                self.n +|= 1;
            }
            pub fn projectToModel(self: *const @This()) Model.State {
                return .{ .n = self.n };
            }
        };
    }
    fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
        return .init(.inc);
    }
    fn verify(comptime Planted: type, config: shadow_harness.HarnessConfig) !shadow_harness.HarnessResult(Model, Action) {
        return shadow_harness.verifyHarness(Model, SutWith(.clean), Model, Planted, Action, std.testing.allocator, config, {}, next);
    }
};

test "a PlantedSut.init error or bad initial projection is inconclusive, not a planted kill" {
    const alloc = std.testing.allocator;
    const H = StartupPlantedHarness;
    const base: shadow_harness.HarnessConfig = .{
        .planted_seeds = 3,
        .clean_seeds = 2,
        .steps_per_seed = 4,
        .emit_report = false,
    };

    var init_error = try H.verify(H.SutWith(.init_error), base);
    defer init_error.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessVerdict.inconclusive, init_error.verdict);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.planted_startup_failure, init_error.inconclusive_reason);
    try std.testing.expect(!init_error.planted_bug_killed);
    try std.testing.expectEqualStrings("PortInUse", init_error.planted_signature.?.error_code);

    var bad_projection = try H.verify(H.SutWith(.bad_initial_projection), base);
    defer bad_projection.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.planted_startup_failure, bad_projection.inconclusive_reason);

    var loose = base;
    loose.planted_expected_kind = .state_mismatch;
    var by_kind_only = try H.verify(H.SutWith(.bad_initial_projection), loose);
    defer by_kind_only.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.planted_startup_failure, by_kind_only.inconclusive_reason);

    var expected_kind = base;
    expected_kind.planted_expected_kind = .startup_error;
    var explicit_kind = try H.verify(H.SutWith(.init_error), expected_kind);
    defer explicit_kind.deinit(alloc);
    try explicit_kind.expectSurvived();

    var expected_flag = base;
    expected_flag.planted_expect_startup_failure = true;
    var explicit_flag = try H.verify(H.SutWith(.bad_initial_projection), expected_flag);
    defer explicit_flag.deinit(alloc);
    try explicit_flag.expectSurvived();
}

test "text failure reports name the seed, signature, steps and replayable trace" {
    const alloc = std.testing.allocator;
    const H = FaultCounterHarness;
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var res = try shadow_harness.verifyHarness(H.Model, H.Sut, H.Model, H.Sut, H.Action, alloc, .{
        .name = "text_report",
        .planted_seeds = 4,
        .clean_seeds = 4,
        .steps_per_seed = 32,
        .report_format_override = .text,
        .report_writer = &out.writer,
    }, {}, H.Gen.next);
    defer res.deinit(alloc);
    const text = out.written();
    const seed_line = try std.fmt.allocPrint(alloc, "clean seed={d}\n", .{res.clean_failure_seed.?});
    defer alloc.free(seed_line);
    try std.testing.expect(std.mem.find(u8, text, seed_line) != null);
    const sig_line = try std.fmt.allocPrint(alloc, "clean signature: {f}\n", .{res.clean_failure.?.signature});
    defer alloc.free(sig_line);
    try std.testing.expect(std.mem.find(u8, text, sig_line) != null);
    try std.testing.expect(std.mem.find(u8, text, "[0] {\"action\":") != null);

    const marker = "clean sbtr_base64: ";
    const start = std.mem.find(u8, text, marker).? + marker.len;
    const end = std.mem.findScalarPos(u8, text, start, '\n').?;
    const Runner = shadow.ShadowRunner(H.Model, H.Sut, H.Action);
    const replay = try Runner.replaySbtrBase64(alloc, text[start..end], .{});
    try std.testing.expect(replay.signature().?.eql(res.clean_failure.?.signature));
}

test "verdict reports warn when shrinking changes the trigger and replay to the shrunk trigger" {
    const alloc = std.testing.allocator;
    const Action = enum { arm_short, arm_long, fire };
    const Model = struct {
        pub const State = struct { broken: bool = false, fires: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) void {
            if (a == .fire) s.fires +|= 1;
        }
    };
    const Sut = struct {
        state: Model.State = .{},
        short: u8 = 0,
        long: u8 = 0,
        trigger: []const u8 = "",
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: Action) void {
            Model.step(&self.state, a);
            switch (a) {
                .arm_short => self.short += 1,
                .arm_long => self.long += 1,
                .fire => {
                    self.trigger = if (self.long >= 2) "long_path" else if (self.short >= 1) "short_path" else return;
                    self.state.broken = true;
                },
            }
        }
        pub fn failureTriggerId(self: *const @This()) []const u8 {
            return self.trigger;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return self.state;
        }
    };
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, idx: usize) trace.TraceStep(Action) {
            const script = [_]Action{ .arm_long, .arm_long, .arm_short, .fire };
            return .init(script[idx % script.len]);
        }
    };
    const Runner = shadow.ShadowRunner(Model, Sut, Action);
    for ([_]shadow_harness.ReportFormat{ .text, .json }) |fmt| {
        var out: std.Io.Writer.Allocating = .init(alloc);
        defer out.deinit();
        var res = try shadow_harness.verifyHarness(Model, Sut, Model, Sut, Action, alloc, .{
            .planted_seeds = 1,
            .clean_seeds = 1,
            .steps_per_seed = 4,
            .report_format_override = fmt,
            .report_writer = &out.writer,
        }, {}, Gen.next);
        defer res.deinit(alloc);
        try std.testing.expectEqualStrings("long_path", res.clean_failure.?.signature.trigger_id);
        try std.testing.expect(res.clean_repro.?.trigger_changed);
        try std.testing.expectEqualStrings("short_path", res.clean_repro.?.signature.trigger_id);
        try std.testing.expect(std.mem.find(u8, res.hint, "require_same_trigger") != null);
        try std.testing.expect(Runner.runTrace(res.clean_shrunk_steps, .{}).signature().?.eql(res.clean_repro.?.signature));
        switch (fmt) {
            .text => try std.testing.expect(std.mem.find(u8, out.written(), "warning: shrinking changed the clean trigger to \"short_path\"") != null),
            .json => {
                try std.testing.expect(std.mem.find(u8, out.written(), "\"trigger_changed\":true") != null);
                const replay = try shadow_harness.replayVerdictJson(Model, Sut, Action, alloc, out.written(), .clean, .{});
                try std.testing.expect(replay.reproduced);
            },
        }
    }

    var locked = try shadow_harness.verifyHarness(Model, Sut, Model, Sut, Action, alloc, .{
        .planted_seeds = 1,
        .clean_seeds = 1,
        .steps_per_seed = 4,
        .shrink_config = .{ .require_same_trigger = true },
        .emit_report = false,
    }, {}, Gen.next);
    defer locked.deinit(alloc);
    try std.testing.expect(!locked.clean_repro.?.trigger_changed);
    try std.testing.expectEqual(@as(usize, 3), locked.clean_shrunk_len);

    const tagged = Runner.runTrace(locked.clean_shrunk_steps, .{ .failing_action_trigger = true });
    try std.testing.expectEqualStrings("long_path", tagged.signature().?.trigger_id);
}

test "a hardcoded projection field is reported as never varied and can fail the verdict" {
    const alloc = std.testing.allocator;
    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { n: u16 = 0, epoch: u8 = 1 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.n +|= 1;
        }
    };
    const Suts = struct {
        fn With(comptime planted: bool) type {
            return struct {
                n: u16 = 0,
                epoch: u8 = 1,
                pub fn init() @This() {
                    return .{};
                }
                pub fn step(self: *@This(), _: Action) void {
                    self.n +|= if (planted) 2 else 1;
                    self.epoch = 9;
                }
                pub fn projectToModel(self: *const @This()) Model.State {
                    return .{ .n = self.n, .epoch = 1 };
                }
            };
        }
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return .init(.inc);
        }
    };
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    const base: shadow_harness.HarnessConfig = .{
        .planted_seeds = 1,
        .clean_seeds = 3,
        .steps_per_seed = 5,
        .report_format_override = .json,
        .report_writer = &out.writer,
    };
    var res = try shadow_harness.verifyHarness(Model, Suts.With(false), Model, Suts.With(true), Action, alloc, base, {}, Suts.next);
    defer res.deinit(alloc);
    try res.expectSurvived();
    try std.testing.expect(std.mem.find(u8, res.hint, "hardcoded projection") != null);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
    defer parsed.deinit();
    const sens = parsed.value.object.get("sensitivity").?.object;
    try std.testing.expectEqualStrings("comparator_coverage", sens.get("audit").?.string);
    try std.testing.expectEqual(@as(i64, 18), sens.get("observed_states").?.integer);
    try std.testing.expectEqual(@as(i64, 1), sens.get("never_varied_fields").?.integer);
    const fields = sens.get("fields").?.array.items;
    try std.testing.expect(fields[0].object.get("varied").?.bool);
    try std.testing.expectEqualStrings("epoch", fields[1].object.get("name").?.string);
    try std.testing.expect(!fields[1].object.get("varied").?.bool);
    try std.testing.expectEqualStrings("detected", fields[1].object.get("status").?.string);

    out.clearRetainingCapacity();
    var strict_cfg = base;
    strict_cfg.require_varying_fields = true;
    strict_cfg.report_format_override = .text;
    var strict = try shadow_harness.verifyHarness(Model, Suts.With(false), Model, Suts.With(true), Action, alloc, strict_cfg, {}, Suts.next);
    defer strict.deinit(alloc);
    try std.testing.expectEqual(shadow_harness.HarnessInconclusiveReason.never_varied_fields, strict.inconclusive_reason);
    try std.testing.expect(std.mem.find(u8, out.written(), "never_varied=[epoch]") != null);
}
