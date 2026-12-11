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
    try std.testing.expectEqualStrings("sinebar.harness_verdict.v1", obj.get("schema").?.string);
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
