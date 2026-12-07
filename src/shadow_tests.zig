const std = @import("std");
const env = @import("env.zig");
const hash = @import("hash.zig");
const trace = @import("trace.zig");
const shrink = @import("shrink.zig");
const shadow = @import("shadow.zig");

const ShadowRunner = shadow.ShadowRunner;
const ShadowConfig = shadow.ShadowConfig;
const FailureInfo = shadow.FailureInfo;
const FaultCoverage = shadow.FaultCoverage;
const RunSummary = shadow.RunSummary;
const SeededRunResult = shadow.SeededRunResult;
const FailureKind = shrink.FailureKind;
const FailureOrigin = shrink.FailureOrigin;
const FailureSignature = shrink.FailureSignature;

test "ShadowRunner verifies paired initNearLimit, rejection projections, and OOM atomicity" {
    const Action = union(enum) {
        insert: struct { slot: u8, val: u32 },
        remove: u8,
        bump_id,
    };

    const StoreModel = struct {
        pub const max_slots = 4;
        pub const State = struct {
            present: [max_slots]bool = @splat(false),
            values: [max_slots]u32 = @splat(0),
            next_id: u32 = 0,
            rejections: u32 = 0,
            oom_rollbacks: u32 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn initNearLimit(cfg: env.NearLimitConfig) State {
            var s: State = .{ .next_id = cfg.u32_id_start };
            const fill = cfg.initialFillForCapacity(max_slots);
            for (0..fill) |i| {
                s.present[i] = true;
                s.values[i] = @intCast(i + 1);
            }
            return s;
        }

        pub fn step(s: *State, action: Action) error{ InvalidSlot, SlotEmpty }!void {
            switch (action) {
                .insert => |ins| {
                    if (ins.slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    s.present[ins.slot] = true;
                    s.values[ins.slot] = ins.val;
                },
                .remove => |slot| {
                    if (slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    if (!s.present[slot]) {
                        s.rejections +|= 1;
                        return error.SlotEmpty;
                    }
                    s.present[slot] = false;
                    s.values[slot] = 0;
                },
                .bump_id => {
                    s.next_id +%= 1;
                },
            }
        }

        pub fn onOom(s: *State, _: Action) void {
            s.oom_rollbacks +|= 1;
        }

        pub fn inv_empty_slots_zeroed(s: *const State) bool {
            for (0..max_slots) |i| {
                if (!s.present[i] and s.values[i] != 0) return false;
            }
            return true;
        }
    };

    const HeapSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        slots: [StoreModel.max_slots]?*u32 = @splat(null),
        next_id: u32 = 0,
        rejections: u32 = 0,
        oom_rollbacks: u32 = 0,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn initNearLimit(allocator: std.mem.Allocator, cfg: env.NearLimitConfig) error{OutOfMemory}!Self {
            var self = Self{
                .allocator = allocator,
                .next_id = cfg.u32_id_start,
            };
            errdefer self.deinit();
            const fill = cfg.initialFillForCapacity(StoreModel.max_slots);
            for (0..fill) |i| {
                const ptr = try allocator.create(u32);
                ptr.* = @intCast(i + 1);
                self.slots[i] = ptr;
            }
            return self;
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.*) |ptr| {
                    self.allocator.destroy(ptr);
                    slot.* = null;
                }
            }
        }

        pub fn step(self: *Self, _: *env.Env, action: Action) error{ InvalidSlot, SlotEmpty, OutOfMemory }!void {
            switch (action) {
                .insert => |ins| {
                    if (ins.slot >= StoreModel.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    // Allocate replacement before freeing old slot so OOM leaves
                    // the existing slot untouched and leaks zero bytes.
                    const fresh = self.allocator.create(u32) catch |err| {
                        self.oom_rollbacks +|= 1;
                        return err;
                    };
                    fresh.* = ins.val;
                    if (self.slots[ins.slot]) |old| {
                        self.allocator.destroy(old);
                    }
                    self.slots[ins.slot] = fresh;
                },
                .remove => |slot| {
                    if (slot >= StoreModel.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    const old = self.slots[slot] orelse {
                        self.rejections +|= 1;
                        return error.SlotEmpty;
                    };
                    self.allocator.destroy(old);
                    self.slots[slot] = null;
                },
                .bump_id => {
                    self.next_id +%= 1;
                },
            }
        }

        pub fn projectToModel(self: *const Self) StoreModel.State {
            var out: StoreModel.State = .{
                .next_id = self.next_id,
                .rejections = self.rejections,
                .oom_rollbacks = self.oom_rollbacks,
            };
            for (0..StoreModel.max_slots) |i| {
                if (self.slots[i]) |ptr| {
                    out.present[i] = true;
                    out.values[i] = ptr.*;
                }
            }
            return out;
        }
    };

    const Runner = ShadowRunner(StoreModel, HeapSut, Action);
    const steps = [_]Runner.Step{
        // Wrap u32_id_start (maxInt - 2) across maxInt -> 0.
        .{ .action = .bump_id },
        .{ .action = .bump_id },
        .{ .action = .bump_id },
        // Invalid slot rejection must match both error and rejection counter.
        .{ .action = .{ .insert = .{ .slot = 99, .val = 42 } } },
        // Removing empty slot 3 (near-limit filled 0..3) returns SlotEmpty.
        .{ .action = .{ .remove = 3 } },
        // Inject OOM on first allocation during insert: must roll back cleanly with zero leaks.
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .{ .insert = .{ .slot = 0, .val = 777 } } },
        // Subsequent unarmed insert succeeds and matches model.
        .{ .action = .{ .insert = .{ .slot = 3, .val = 55 } } },
        .{ .action = .{ .remove = 0 } },
    };

    const summary = Runner.runTrace(&steps, .{
        .near_limit = .{},
    });
    try std.testing.expect(summary.passed);
    try std.testing.expectEqual(steps.len, summary.steps_executed);
    try std.testing.expectEqual(@as(usize, 1), summary.oom_injections);
    try std.testing.expectEqual(@as(usize, 2), summary.expected_rejections);
}

test "ShadowRunner detects OOM domain corruption, OOM allocation leaks, clock drift, and distinct signatures" {
    const Action = union(enum) {
        two_allocs: u32,
        fallback_alloc: u32,
        record_time,
        reject_a,
        reject_b,
        corrupt_a,
        corrupt_b,
    };

    const Model = struct {
        pub const State = struct {
            a: u32 = 0,
            b: u32 = 0,
            ts: u64 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, clock: *const env.VirtualClock, action: Action) error{ ErrA, ErrB }!void {
            switch (action) {
                .two_allocs => |v| s.a = v,
                .fallback_alloc => |v| s.b = v,
                .record_time => s.ts = clock.nowMonoNs(),
                .reject_a => return error.ErrA,
                .reject_b => return error.ErrB,
                .corrupt_a => s.a = 1,
                .corrupt_b => s.b = 1,
            }
        }
    };

    const Sut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        a: u32 = 0,
        b: u32 = 0,
        ts: u64 = 0,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }
        pub fn step(self: *Self, env_inst: *env.Env, action: Action) error{ WrongErr, OutOfMemory }!void {
            switch (action) {
                .two_allocs => |v| {
                    // Intentional leak bug: alloc 0 succeeds, alloc 1 fails with OOM,
                    // and alloc 0 is never freed even though projected state stays unchanged.
                    const first = try self.allocator.create(u64);
                    first.* = v;
                    const second = try self.allocator.create(u64);
                    self.allocator.destroy(second);
                    self.allocator.destroy(first);
                    self.a = v;
                },
                .fallback_alloc => |v| {
                    // Gracefully recovers from injected OOM via allocation-free path.
                    if (self.allocator.create(u32)) |tmp| {
                        self.allocator.destroy(tmp);
                    } else |_| {}
                    self.b = v;
                },
                .record_time => {
                    // Intentional bug: SUT illegally advances env_inst.clock by +1ns.
                    env_inst.clock.advance(1, 0);
                    self.ts = env_inst.clock.nowMonoNs();
                },
                .reject_a, .reject_b => return error.WrongErr,
                .corrupt_a => self.a = 99,
                .corrupt_b => self.b = 99,
            }
        }
        pub fn projectToModel(self: *const Self) Model.State {
            return .{ .a = self.a, .b = self.b, .ts = self.ts };
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    // 1. Partial-allocation OOM leak caught directly in RunSummary despite unchanged projection.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const leak_steps = [_]Runner.Step{
        .{ .fault_plan = env.StepFaultPlan.withOom(1), .action = .{ .two_allocs = 7 } },
    };
    const leak_res = Runner.runTrace(&leak_steps, .{ .backing_allocator = arena.allocator() });
    try std.testing.expect(!leak_res.passed);
    try std.testing.expectEqual(FailureKind.oom_corruption, leak_res.signature().?.failure_kind);
    try std.testing.expectEqualStrings("oom_allocation_leak", leak_res.signature().?.failed_invariant_id);

    // 2. OOM injection counted even when SUT recovers via allocation-free fallback.
    const fb_steps = [_]Runner.Step{
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .{ .fallback_alloc = 5 } },
    };
    const fb_res = Runner.runTrace(&fb_steps, .{});
    try std.testing.expect(fb_res.passed);
    try std.testing.expectEqual(@as(usize, 1), fb_res.oom_injections);

    // 3. Runner catches illegal SUT clock mutation directly as a SUT-origin violation.
    const clk_steps = [_]Runner.Step{
        .{ .fault_plan = .{ .mono_delta_ns = 10 }, .action = .record_time },
    };
    const clk_res = Runner.runTrace(&clk_steps, .{});
    try std.testing.expect(!clk_res.passed);
    try std.testing.expectEqual(FailureKind.invariant_violation, clk_res.signature().?.failure_kind);
    try std.testing.expectEqual(FailureOrigin.sut, clk_res.signature().?.origin);
    try std.testing.expectEqualStrings("sut_clock_mutation", clk_res.signature().?.failed_invariant_id);

    // 4. Error-mismatch signatures distinguish expected model errors (ErrA vs ErrB).
    const err_a = Runner.runTrace(&.{.{ .action = .reject_a }}, .{}).signature().?;
    const err_b = Runner.runTrace(&.{.{ .action = .reject_b }}, .{}).signature().?;
    try std.testing.expect(!err_a.eql(err_b));
    try std.testing.expectEqualStrings("ErrA", err_a.expected_error_code);
    try std.testing.expectEqualStrings("ErrB", err_b.expected_error_code);

    // 5. Projection-mismatch signatures distinguish differing struct fields (a vs b).
    const mis_a = Runner.runTrace(&.{.{ .action = .corrupt_a }}, .{}).signature().?;
    const mis_b = Runner.runTrace(&.{.{ .action = .corrupt_b }}, .{}).signature().?;
    try std.testing.expect(!mis_a.eql(mis_b));
    try std.testing.expectEqualStrings("a", mis_a.failed_invariant_id);
    try std.testing.expectEqualStrings("b", mis_b.failed_invariant_id);
}

test "ShadowRunner std.testing.fuzz bridge and runSeeded" {
    const Action = union(enum) {
        add: u8,
        sub: u8,
    };

    const CounterModel = struct {
        pub const State = struct { count: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) void {
            switch (a) {
                .add => |v| s.count +|= v,
                .sub => |v| s.count -|= v,
            }
        }
    };

    const CounterSut = struct {
        count: u32 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: Action) void {
            switch (a) {
                .add => |v| self.count +|= v,
                .sub => |v| self.count -|= v,
            }
        }
        pub fn projectToModel(self: *const @This()) CounterModel.State {
            return .{ .count = self.count };
        }
    };

    const Runner = ShadowRunner(CounterModel, CounterSut, Action);

    // 1. Direct std.testing.fuzz bridge with corpus input.
    try std.testing.fuzz(
        Runner.FuzzContext{
            .allocator = std.testing.allocator,
            .config = .{ .max_fuzz_steps = 16, .max_fuzz_bytes = 256 },
        },
        Runner.fuzzTestOne,
        .{ .corpus = &.{&.{ 4, 0, 0, 0, 0x00, 0x05, 0x01, 0x03 }} },
    );

    // 2. Seeded SplitMix64 generator run.
    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) Runner.Step {
            const raw = prng.next();
            const val: u8 = @truncate(raw >> 8);
            return .{
                .action = if ((raw & 1) == 0) .{ .add = val } else .{ .sub = val },
            };
        }
    };

    var seeded = try Runner.runSeeded(std.testing.allocator, 0x1234_5678, 32, .{}, {}, Gen.next);
    defer seeded.deinit(std.testing.allocator);
    try std.testing.expect(seeded.summary.passed);
    try std.testing.expectEqual(@as(usize, 32), seeded.summary.steps_executed);
}

test "self-dogfood: std.testing.fuzz verifies SBTR encodeTrace/decodeTrace round-trip parity" {
    const Mode = enum(u8) { idle = 0, active = 1, drain = 2 };
    const FuzzAction = union(enum) {
        set_u32: u32,
        set_i16: i16,
        set_f32: f32,
        toggle: bool,
        opt_mode: ?Mode,
        bytes: [4]u8,
        pair: struct { tag: u8, payload: u16 },
        nop,
    };

    const CodecFuzz = struct {
        fn testOne(_: void, smith: *std.testing.Smith) anyerror!void {
            var raw: [256]u8 = undefined;
            const len = smith.sliceWithHash(&raw, 0x517e_c0de);
            var step_buf: [16]trace.TraceStep(FuzzAction) = undefined;
            const steps = trace.decodeFuzzBytes(FuzzAction, raw[0..len], &step_buf);

            const encoded = try trace.encodeTrace(FuzzAction, std.testing.allocator, steps);
            defer std.testing.allocator.free(encoded);

            const decoded = try trace.decodeTrace(FuzzAction, std.testing.allocator, encoded);
            defer std.testing.allocator.free(decoded);

            try std.testing.expectEqual(steps.len, decoded.len);
            for (steps, decoded) |expected, actual| {
                try std.testing.expect(hash.canonicalEql(expected.fault_plan, actual.fault_plan));
                try std.testing.expect(hash.canonicalEql(expected.action, actual.action));
                try std.testing.expectEqual(
                    hash.canonicalHash(expected.action),
                    hash.canonicalHash(actual.action),
                );
            }
        }
    };

    try std.testing.fuzz({}, CodecFuzz.testOne, .{
        .corpus = &.{
            &.{ 8, 0, 0, 0, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 },
            &.{ 12, 0, 0, 0, 0xff, 0x80, 0x7f, 0x00, 0x03, 0x09, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 },
        },
    });
}

test "ShadowRunner preserves oom_injected and model/SUT origin in FailureSignature, discovers SUT inv_*, and isolates deinit leaks" {
    const Action = union(enum) {
        trigger_model_inv,
        trigger_sut_inv,
        recovered_oom,
        oom_or_plain_error,
        leak_on_deinit,
    };

    const Model = struct {
        pub const State = struct {
            model_broken: bool = false,
            sut_broken: bool = false,
            leaked: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) void {
            switch (a) {
                .trigger_model_inv => s.model_broken = true,
                .trigger_sut_inv => s.sut_broken = true,
                .recovered_oom, .oom_or_plain_error => {},
                .leak_on_deinit => s.leaked = true,
            }
        }
        pub fn inv_shared(s: *const State) bool {
            return !s.model_broken;
        }
    };

    const Sut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        model_broken: bool = false,
        sut_broken: bool = false,
        leaked: bool = false,
        leaked_ptr: ?*u64 = null,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }
        pub fn deinit(_: *Self) void {
            // Intentionally does not free `leaked_ptr` to exercise post-deinit leak detection.
        }
        pub fn step(self: *Self, _: *env.Env, a: Action) error{Boom}!void {
            switch (a) {
                .trigger_model_inv => self.model_broken = true,
                .trigger_sut_inv => self.sut_broken = true,
                .recovered_oom => {
                    if (self.allocator.create(u32)) |tmp| {
                        self.allocator.destroy(tmp);
                    } else |_| {}
                },
                .oom_or_plain_error => {
                    // Attempts an allocation (triggering OOM when armed) and returns Boom either way.
                    if (self.allocator.create(u32)) |tmp| {
                        self.allocator.destroy(tmp);
                    } else |_| {}
                    return error.Boom;
                },
                .leak_on_deinit => {
                    self.leaked = true;
                    if (self.leaked_ptr == null) {
                        self.leaked_ptr = self.allocator.create(u64) catch null;
                    }
                },
            }
        }
        pub fn projectToModel(self: *const Self) Model.State {
            return .{
                .model_broken = self.model_broken,
                .sut_broken = self.sut_broken,
                .leaked = self.leaked,
            };
        }
        // Non-function inv_* constant must be ignored by inv_* predicate discovery.
        pub const inv_ignored_const: u32 = 42;

        pub fn inv_shared(self: *const Self) bool {
            return !self.sut_broken;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    // 1. SUT-side inv_* is discovered and distinguished from identically-named Model inv_* via origin.
    const model_res = Runner.runTrace(&.{.{ .action = .trigger_model_inv }}, .{});
    const sut_res = Runner.runTrace(&.{.{ .action = .trigger_sut_inv }}, .{});
    try std.testing.expect(!model_res.passed);
    try std.testing.expect(!sut_res.passed);
    const model_sig = model_res.signature().?;
    const sut_sig = sut_res.signature().?;
    try std.testing.expectEqual(FailureOrigin.model, model_sig.origin);
    try std.testing.expectEqual(FailureOrigin.sut, sut_sig.origin);
    try std.testing.expectEqualStrings("inv_shared", model_sig.failed_invariant_id);
    try std.testing.expectEqualStrings("inv_shared", sut_sig.failed_invariant_id);
    try std.testing.expect(!model_sig.eql(sut_sig));

    // 2. Shrinking locks on oom_injected so Pass 4 cannot strip the OOM fault plan
    //    when a non-OOM run produces the same error name.
    const oom_steps = [_]Runner.Step{
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .oom_or_plain_error },
    };
    const oom_res = Runner.runTrace(&oom_steps, .{});
    try std.testing.expect(!oom_res.passed);
    const oom_sig = oom_res.signature().?;
    try std.testing.expect(oom_sig.oom_injected);
    try std.testing.expectEqual(FailureKind.unexpected_sut_error, oom_sig.failure_kind);

    var shrunk_oom = try Runner.shrinkFailure(std.testing.allocator, &oom_steps, oom_sig, .{}, .{});
    defer shrunk_oom.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk_oom.shrunk_len);
    try std.testing.expectEqual(@as(u16, 0), shrunk_oom.steps[0].fault_plan.oom_on_nth_alloc);
    try std.testing.expect(shrunk_oom.signature.oom_injected);

    // 3. Earlier cleanly recovered OOM does not mislabel an unrelated post-deinit leak,
    //    allowing shrinking to drop the irrelevant OOM step.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const leak_steps = [_]Runner.Step{
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .recovered_oom },
        .{ .action = .leak_on_deinit },
    };
    const leak_cfg: ShadowConfig = .{ .backing_allocator = arena.allocator() };
    const leak_res = Runner.runTrace(&leak_steps, leak_cfg);
    try std.testing.expect(!leak_res.passed);
    try std.testing.expectEqual(@as(usize, 1), leak_res.oom_injections);
    try std.testing.expect(!leak_res.failure.?.oom_injected);
    const leak_sig = leak_res.signature().?;
    try std.testing.expectEqual(FailureKind.invariant_violation, leak_sig.failure_kind);
    try std.testing.expectEqual(FailureOrigin.sut, leak_sig.origin);
    try std.testing.expect(!leak_sig.oom_injected);
    try std.testing.expectEqualStrings("allocation_leak_on_deinit", leak_sig.failed_invariant_id);

    var shrunk_leak = try Runner.shrinkFailure(std.testing.allocator, &leak_steps, leak_sig, leak_cfg, .{});
    defer shrunk_leak.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk_leak.shrunk_len);
    try std.testing.expectEqual(Action.leak_on_deinit, shrunk_leak.steps[0].action);
}

test "ShadowRunner detects silent SUT clock mutations and distinguishes nested struct mismatch paths" {
    const Action = enum(u8) {
        silent_clock_mutate,
        noop,
        corrupt_nested_a,
        corrupt_nested_b,
    };

    const Model = struct {
        pub const Nested = struct {
            a: u32 = 0,
            b: u32 = 0,
        };
        pub const State = struct {
            nested: Nested = .{},
        };

        pub fn init() State {
            return .{};
        }

        pub fn step(_: *State, _: Action) void {}
    };

    const Sut = struct {
        const Self = @This();
        nested: Model.Nested = .{},

        pub fn init() Self {
            return .{};
        }

        pub fn step(self: *Self, env_inst: *env.Env, action: Action) void {
            switch (action) {
                .silent_clock_mutate => {
                    // Mutates env_inst.clock without writing it to projected state.
                    env_inst.clock.advance(1000, -500);
                },
                .noop => {},
                .corrupt_nested_a => self.nested.a = 1,
                .corrupt_nested_b => self.nested.b = 2,
            }
        }

        pub fn projectToModel(self: *const Self) Model.State {
            return .{ .nested = self.nested };
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    // 1. Silent SUT clock mutation is caught on step 0 even when projection is unchanged.
    const clk_steps = [_]Runner.Step{
        .{ .action = .silent_clock_mutate },
        .{ .action = .noop },
    };
    const clk_res = Runner.runTrace(&clk_steps, .{});
    try std.testing.expect(!clk_res.passed);
    try std.testing.expectEqual(@as(usize, 0), clk_res.failure.?.step_index);
    const clk_sig = clk_res.signature().?;
    try std.testing.expectEqual(FailureKind.invariant_violation, clk_sig.failure_kind);
    try std.testing.expectEqual(FailureOrigin.sut, clk_sig.origin);
    try std.testing.expectEqualStrings("sut_clock_mutation", clk_sig.failed_invariant_id);

    // 2. Nested struct subfields emit distinct dotted mismatch IDs and do not collapse during shrinking.
    const sig_a = Runner.runTrace(&.{.{ .action = .corrupt_nested_a }}, .{}).signature().?;
    const sig_b = Runner.runTrace(&.{.{ .action = .corrupt_nested_b }}, .{}).signature().?;
    try std.testing.expectEqualStrings("nested.a", sig_a.failed_invariant_id);
    try std.testing.expectEqualStrings("nested.b", sig_b.failed_invariant_id);
    try std.testing.expect(!sig_a.eql(sig_b));

    const mixed_steps = [_]Runner.Step{
        .{ .action = .noop },
        .{ .action = .corrupt_nested_b },
        .{ .action = .corrupt_nested_a },
    };
    var shrunk = try Runner.shrinkFailure(std.testing.allocator, &mixed_steps, sig_b, .{}, .{});
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk.shrunk_len);
    try std.testing.expectEqual(Action.corrupt_nested_b, shrunk.steps[0].action);
    try std.testing.expectEqualStrings("nested.b", shrunk.signature.failed_invariant_id);
}

test "ShadowRunner detects SUT clock mutations during init and initNearLimit" {
    const Action = enum(u8) { noop };

    const Model = struct {
        pub const State = struct {};
        pub fn init() State {
            return .{};
        }
        pub fn initNearLimit(_: env.NearLimitConfig) State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };

    const InitClockMutatingSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        slot: *u64,

        pub fn init(env_inst: *env.Env) !Self {
            env_inst.clock.advance(500, 0);
            const slot = try env_inst.allocator().create(u64);
            slot.* = 1;
            return .{ .allocator = env_inst.allocator(), .slot = slot };
        }

        pub fn initNearLimit(env_inst: *env.Env, _: env.NearLimitConfig) !Self {
            env_inst.clock.advance(0, -250);
            const slot = try env_inst.allocator().create(u64);
            slot.* = 2;
            return .{ .allocator = env_inst.allocator(), .slot = slot };
        }

        pub fn deinit(self: *Self) void {
            self.allocator.destroy(self.slot);
        }

        pub fn step(_: *Self, _: Action) void {}

        pub fn projectToModel(_: *const Self) Model.State {
            return .{};
        }
    };

    const Runner = ShadowRunner(Model, InitClockMutatingSut, Action);

    // 1. Default init(*Env) mutating mono_ns is caught even on an empty trace
    //    and with check_initial_state = false, while deinit cleans up allocations.
    const init_res = Runner.runTrace(&.{}, .{
        .backing_allocator = std.testing.allocator,
        .check_initial_state = false,
    });
    try std.testing.expect(!init_res.passed);
    try std.testing.expectEqual(@as(usize, 0), init_res.steps_executed);
    const init_fail = init_res.failure.?;
    try std.testing.expect(init_fail.initial_state_failure);
    try std.testing.expectEqual(@as(usize, 0), init_fail.step_index);
    try std.testing.expectEqual(FailureKind.invariant_violation, init_fail.signature.failure_kind);
    try std.testing.expectEqual(FailureOrigin.sut, init_fail.signature.origin);
    try std.testing.expectEqualStrings("sut_clock_mutation", init_fail.signature.failed_invariant_id);

    // 2. initNearLimit(*Env, NearLimitConfig) mutating wall_ns is also caught.
    const near_res = Runner.runTrace(&.{}, .{
        .backing_allocator = std.testing.allocator,
        .near_limit = .{},
        .check_initial_state = false,
    });
    try std.testing.expect(!near_res.passed);
    const near_fail = near_res.failure.?;
    try std.testing.expect(near_fail.initial_state_failure);
    try std.testing.expectEqual(FailureKind.invariant_violation, near_fail.signature.failure_kind);
    try std.testing.expectEqual(FailureOrigin.sut, near_fail.signature.origin);
    try std.testing.expectEqualStrings("sut_clock_mutation", near_fail.signature.failed_invariant_id);
}

test "ShadowRunner.runGuided observes live model state across OOMs, trims failing prefixes, and replays under runTrace and shrinkFailure" {
    const Action = union(enum) {
        open: u16,
        use: u16,
        close: u16,
    };

    const HandleModel = struct {
        pub const max_handles = 4;
        pub const State = struct {
            live: [max_handles]bool = @splat(false),
            ids: [max_handles]u16 = @splat(0),
            uses: u32 = 0,
            ooms: u32 = 0,
            rejections: u32 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn step(s: *State, action: Action) error{ Full, UnknownHandle }!void {
            switch (action) {
                .open => |id| {
                    for (0..max_handles) |i| {
                        if (!s.live[i]) {
                            s.live[i] = true;
                            s.ids[i] = id;
                            return;
                        }
                    }
                    s.rejections +|= 1;
                    return error.Full;
                },
                .use => |id| {
                    for (0..max_handles) |i| {
                        if (s.live[i] and s.ids[i] == id) {
                            s.uses +|= 1;
                            return;
                        }
                    }
                    s.rejections +|= 1;
                    return error.UnknownHandle;
                },
                .close => |id| {
                    for (0..max_handles) |i| {
                        if (s.live[i] and s.ids[i] == id) {
                            s.live[i] = false;
                            s.ids[i] = 0;
                            return;
                        }
                    }
                    s.rejections +|= 1;
                    return error.UnknownHandle;
                },
            }
        }

        pub fn onOom(s: *State, _: Action) void {
            s.ooms +|= 1;
        }
    };

    const BuggyHandleSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        slots: [HandleModel.max_handles]?*u16 = @splat(null),
        uses: u32 = 0,
        ooms: u32 = 0,
        rejections: u32 = 0,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.*) |ptr| {
                    self.allocator.destroy(ptr);
                    slot.* = null;
                }
            }
        }

        pub fn step(self: *Self, _: *env.Env, action: Action) error{ Full, UnknownHandle, OutOfMemory }!void {
            switch (action) {
                .open => |id| {
                    for (&self.slots) |*slot| {
                        if (slot.* == null) {
                            const ptr = self.allocator.create(u16) catch |err| {
                                self.ooms +|= 1;
                                return err;
                            };
                            ptr.* = id;
                            slot.* = ptr;
                            return;
                        }
                    }
                    self.rejections +|= 1;
                    return error.Full;
                },
                .use => |id| {
                    for (self.slots) |slot| {
                        if (slot) |ptr| {
                            if (ptr.* == id) {
                                // Intentional deep bug: on the 3rd valid use, miscount by +2.
                                self.uses +|= if (self.uses == 2) 2 else 1;
                                return;
                            }
                        }
                    }
                    self.rejections +|= 1;
                    return error.UnknownHandle;
                },
                .close => |id| {
                    for (&self.slots) |*slot| {
                        if (slot.*) |ptr| {
                            if (ptr.* == id) {
                                self.allocator.destroy(ptr);
                                slot.* = null;
                                return;
                            }
                        }
                    }
                    self.rejections +|= 1;
                    return error.UnknownHandle;
                },
            }
        }

        pub fn projectToModel(self: *const Self) HandleModel.State {
            var out: HandleModel.State = .{
                .uses = self.uses,
                .ooms = self.ooms,
                .rejections = self.rejections,
            };
            for (0..HandleModel.max_handles) |i| {
                if (self.slots[i]) |ptr| {
                    out.live[i] = true;
                    out.ids[i] = ptr.*;
                }
            }
            return out;
        }
    };

    const Runner = ShadowRunner(HandleModel, BuggyHandleSut, Action);
    const GenCtx = struct {
        inject_oom_step: usize,
        observed_oom_in_state: bool = false,
    };

    const nextGuidedStep = struct {
        fn call(
            ctx: *GenCtx,
            prng: *std.Random.SplitMix64,
            model_state: *const HandleModel.State,
            step_idx: usize,
        ) Runner.Step {
            if (model_state.ooms > 0) {
                ctx.observed_oom_in_state = true;
            }
            // Pick an existing live handle from the live model state when present.
            for (0..HandleModel.max_handles) |i| {
                if (model_state.live[i]) {
                    return .{ .action = .{ .use = model_state.ids[i] } };
                }
            }
            const id: u16 = @intCast((prng.next() % 1000) + 100);
            if (step_idx == ctx.inject_oom_step) {
                return .{
                    .fault_plan = env.StepFaultPlan.withOom(0),
                    .action = .{ .open = id },
                };
            }
            return .{ .action = .{ .open = id } };
        }
    }.call;

    var gen_ctx: GenCtx = .{ .inject_oom_step = 0 };
    var guided = try Runner.runGuided(
        std.testing.allocator,
        0x1234_5678,
        16,
        .{},
        &gen_ctx,
        nextGuidedStep,
    );
    defer guided.deinit(std.testing.allocator);

    // Step 0: open with OOM (rolled back, ooms becomes 1).
    // Step 1: observes ooms == 1 and opens a live handle.
    // Steps 2, 3, 4: uses that exact live handle; step 4 triggers the bug (uses=2 -> +2).
    try std.testing.expect(gen_ctx.observed_oom_in_state);
    try std.testing.expect(!guided.summary.passed);
    try std.testing.expectEqual(@as(usize, 1), guided.summary.oom_injections);
    try std.testing.expectEqual(@as(usize, 5), guided.summary.steps_executed);
    try std.testing.expectEqual(@as(usize, 5), guided.steps.len);
    const orig_sig = guided.summary.signature().?;
    try std.testing.expectEqual(FailureKind.state_mismatch, orig_sig.failure_kind);
    try std.testing.expectEqualStrings("uses", orig_sig.failed_invariant_id);

    // Exact replay parity under runTrace.
    const replay = Runner.runTrace(guided.steps, .{});
    try std.testing.expect(!replay.passed);
    try std.testing.expectEqual(guided.summary.steps_executed, replay.steps_executed);
    try std.testing.expect(orig_sig.eql(replay.signature().?));

    // Shrinks cleanly: drops the initial OOM open step, leaving 1 open + 3 uses = 4 steps.
    var shrunk = try Runner.shrinkFailure(std.testing.allocator, guided.steps, orig_sig, .{}, .{});
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 4), shrunk.shrunk_len);
    try std.testing.expect(orig_sig.eql(shrunk.signature));
}

test "ShadowRunner.runGuided trims steps to 0 on init failure" {
    const Action = enum(u8) { noop };
    const Model = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const FailingInitSut = struct {
        pub fn init() error{InitBoom}!@This() {
            return error.InitBoom;
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(_: *const @This()) Model.State {
            return .{};
        }
    };

    const Runner = ShadowRunner(Model, FailingInitSut, Action);
    const nextStep = struct {
        fn call(_: void, _: *std.Random.SplitMix64, _: *const Model.State, _: usize) Runner.Step {
            return .{ .action = .noop };
        }
    }.call;

    var res = try Runner.runGuided(std.testing.allocator, 1, 8, .{}, {}, nextStep);
    defer res.deinit(std.testing.allocator);
    try std.testing.expect(!res.summary.passed);
    try std.testing.expectEqual(@as(usize, 0), res.steps.len);
    try std.testing.expectEqual(FailureKind.startup_error, res.summary.signature().?.failure_kind);
    try std.testing.expectEqualStrings("InitBoom", res.summary.signature().?.error_code);
}

test "ShadowRunner.fuzzTestOne invokes on_failure with exact failing prefix and formats actionable diagnostics" {
    const Action = enum(u8) { ok, trigger_bug };

    const Model = struct {
        pub const State = struct { count: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, action: Action) void {
            switch (action) {
                .ok, .trigger_bug => s.count +|= 1,
            }
        }
    };

    const BuggySut = struct {
        count: u32 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), action: Action) void {
            switch (action) {
                .ok => self.count +|= 1,
                .trigger_bug => self.count +|= 2,
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .count = self.count };
        }
    };

    const Runner = ShadowRunner(Model, BuggySut, Action);

    const Capture = struct {
        called: bool = false,
        summary: ?RunSummary = null,
        prefix_len: usize = 0,
        last_action: ?Action = null,
        report: ?[]u8 = null,

        fn onFailure(raw_ctx: ?*anyopaque, summary: RunSummary, failing_prefix: []const Runner.Step) void {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            self.called = true;
            self.summary = summary;
            self.prefix_len = failing_prefix.len;
            if (failing_prefix.len > 0) {
                self.last_action = failing_prefix[failing_prefix.len - 1].action;
            }
            self.report = Runner.formatFailureAlloc(std.testing.allocator, summary, failing_prefix) catch null;
        }
    };

    var capture: Capture = .{};
    defer if (capture.report) |buf| std.testing.allocator.free(buf);

    // Deterministic fuzz bytes that decode at least one `.trigger_bug` step.
    const fuzz_seed: [64]u8 = @splat(0x01);
    var smith: std.testing.Smith = .{ .in = &fuzz_seed };

    const err_res = Runner.fuzzTestOne(.{
        .allocator = std.testing.allocator,
        .config = .{ .max_fuzz_steps = 8 },
        .log_failures = false,
        .on_failure = Capture.onFailure,
        .on_failure_ctx = &capture,
    }, &smith);

    try std.testing.expectError(error.ShadowVerificationFailed, err_res);
    try std.testing.expect(capture.called);
    const summary = capture.summary.?;
    try std.testing.expect(!summary.passed);
    try std.testing.expectEqual(summary.steps_executed, capture.prefix_len);
    try std.testing.expectEqual(@as(?Action, .trigger_bug), capture.last_action);
    try std.testing.expectEqual(FailureKind.state_mismatch, summary.signature().?.failure_kind);
    try std.testing.expectEqualStrings("count", summary.signature().?.failed_invariant_id);

    const report = capture.report.?;
    try std.testing.expect(std.mem.indexOf(u8, report, "kind=state_mismatch") != null);
    try std.testing.expect(std.mem.indexOf(u8, report, "invariant='count'") != null);
    try std.testing.expect(std.mem.indexOf(u8, report, "SBTR v") != null);
    try std.testing.expect(std.mem.indexOf(u8, report, "trigger_bug") != null);
}

test "ShadowRunner.runGuided trims failing prefix in place under a tight FixedBufferAllocator and formats missing_expected_error accurately" {
    const Action = enum(u8) { ok, expect_reject };

    const Model = struct {
        pub const State = struct { v: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, action: Action) error{MustReject}!void {
            switch (action) {
                .ok => s.v +|= 1,
                .expect_reject => return error.MustReject,
            }
        }
    };

    const MissingErrSut = struct {
        v: u32 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), action: Action) void {
            switch (action) {
                .ok => self.v +|= 1,
                // Bug: succeeds instead of returning error.MustReject.
                .expect_reject => {},
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .v = self.v };
        }
    };

    const Runner = ShadowRunner(Model, MissingErrSut, Action);
    const nextStep = struct {
        fn call(_: void, _: *std.Random.SplitMix64, _: *const Model.State, step_idx: usize) Runner.Step {
            return .{ .action = if (step_idx == 1) .expect_reject else .ok };
        }
    }.call;

    // Buffer sized to hold only the initial 4-step slice (no room for a second prefix copy).
    var buf: [4 * @sizeOf(Runner.Step) + 64]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);

    var guided = try Runner.runGuided(fba.allocator(), 7, 4, .{}, {}, nextStep);
    defer guided.deinit(fba.allocator());

    try std.testing.expect(!guided.summary.passed);
    try std.testing.expectEqual(@as(usize, 2), guided.summary.steps_executed);
    try std.testing.expectEqual(@as(usize, 2), guided.steps.len);
    const sig = guided.summary.signature().?;
    try std.testing.expectEqual(FailureKind.missing_expected_error, sig.failure_kind);
    try std.testing.expectEqualStrings("MustReject", sig.expected_error_code);

    const report = try Runner.formatFailureAlloc(std.testing.allocator, guided.summary, guided.steps);
    defer std.testing.allocator.free(report);
    try std.testing.expect(std.mem.indexOf(u8, report, "kind=missing_expected_error") != null);
    try std.testing.expect(std.mem.indexOf(u8, report, "error='' expected_error='MustReject'") != null);
}

test "ShadowRunner supports Model.init(allocator), Model.initNearLimit(allocator, cfg), and Model.deinit without interfering with SUT OOM" {
    const Action = union(enum) {
        push: u32,
        pop,
    };

    const GrowableModel = struct {
        pub const State = struct {
            allocator: std.mem.Allocator,
            items: std.ArrayList(u32) = .empty,
            owns_items: bool = true,
            digest_override: ?u64 = null,
            len_override: ?usize = null,

            pub const View = struct {
                len: usize,
                digest: u64,
            };

            pub fn canonicalView(self: State) View {
                if (self.digest_override) |d| {
                    return .{ .len = self.len_override.?, .digest = d };
                }
                var h = std.hash.Wyhash.init(0x517e_1234);
                for (self.items.items) |v| {
                    var b: [4]u8 = undefined;
                    std.mem.writeInt(u32, &b, v, .little);
                    h.update(&b);
                }
                return .{ .len = self.items.items.len, .digest = h.final() };
            }
        };

        pub fn init(allocator: std.mem.Allocator) State {
            return .{ .allocator = allocator };
        }

        pub fn initNearLimit(allocator: std.mem.Allocator, cfg: env.NearLimitConfig) error{OutOfMemory}!State {
            var st: State = .{ .allocator = allocator };
            errdefer st.items.deinit(allocator);
            const seed_count = @min(cfg.capacity_slack + 2, 4);
            for (0..seed_count) |i| {
                try st.items.append(allocator, @intCast(i + 1));
            }
            return st;
        }

        pub fn deinit(state: *State) void {
            if (state.owns_items) {
                state.items.deinit(state.allocator);
            }
        }

        pub fn step(state: *State, action: Action) error{Empty}!void {
            switch (action) {
                .push => |v| state.items.append(state.allocator, v) catch @panic("model backing OOM"),
                .pop => {
                    if (state.items.items.len == 0) return error.Empty;
                    _ = state.items.pop();
                },
            }
        }
    };

    const GrowableSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        items: std.ArrayList(u32) = .empty,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn initNearLimit(allocator: std.mem.Allocator, cfg: env.NearLimitConfig) error{OutOfMemory}!Self {
            var self: Self = .{ .allocator = allocator };
            errdefer self.items.deinit(allocator);
            const seed_count = @min(cfg.capacity_slack + 2, 4);
            for (0..seed_count) |i| {
                try self.items.append(allocator, @intCast(i + 1));
            }
            return self;
        }

        pub fn deinit(self: *Self) void {
            self.items.deinit(self.allocator);
        }

        pub fn step(self: *Self, action: Action) error{ Empty, OutOfMemory }!void {
            switch (action) {
                .push => |v| try self.items.append(self.allocator, v),
                .pop => {
                    if (self.items.items.len == 0) return error.Empty;
                    _ = self.items.pop();
                },
            }
        }

        pub fn projectToModel(self: *const Self) GrowableModel.State {
            var h = std.hash.Wyhash.init(0x517e_1234);
            for (self.items.items) |v| {
                var b: [4]u8 = undefined;
                std.mem.writeInt(u32, &b, v, .little);
                h.update(&b);
            }
            return .{
                .allocator = self.allocator,
                .owns_items = false,
                .digest_override = h.final(),
                .len_override = self.items.items.len,
            };
        }
    };

    const Runner = ShadowRunner(GrowableModel, GrowableSut, Action);

    // 1. runTrace with step-scoped OOM: Model uses unarmed backing allocator while SUT sees OOM,
    //    and std.testing.allocator verifies zero leaks on Model.deinit.
    const trace_steps = [_]Runner.Step{
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .{ .push = 10 } },
        .{ .action = .{ .push = 20 } },
        .{ .action = .{ .push = 30 } },
        .{ .action = .pop },
        .{ .action = .pop },
        .{ .action = .pop }, // expected Empty rejection
    };
    const res1 = Runner.runTrace(&trace_steps, .{});
    try std.testing.expect(res1.passed);
    try std.testing.expectEqual(@as(usize, 1), res1.oom_injections);
    try std.testing.expectEqual(@as(usize, 1), res1.expected_rejections);

    // 2. Paired initNearLimit(allocator, cfg) + runGuided cleans up Model without leaking.
    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, model_state: *const GrowableModel.State, idx: usize) Runner.Step {
            if (model_state.items.items.len > 0 and (prng.next() & 1) == 0) {
                return .{ .action = .pop };
            }
            return .{ .action = .{ .push = @intCast(idx + 100) } };
        }
    };
    var guided = try Runner.runGuided(
        std.testing.allocator,
        0x4242,
        16,
        .{ .near_limit = .{ .capacity_slack = 1 } },
        {},
        Gen.next,
    );
    defer guided.deinit(std.testing.allocator);
    try std.testing.expect(guided.summary.passed);
    try std.testing.expectEqual(@as(usize, 16), guided.steps.len);
}

test "ShadowRunner supports State.deinit(allocator) and reports Model.init errors with origin .model" {
    const Action = enum(u8) { nop };

    // 1. State.deinit(*State, std.mem.Allocator) 2-arg teardown hook.
    const TwoArgDeinitModel = struct {
        pub const State = struct {
            buf: []u8,

            pub fn canonicalView(self: State) usize {
                return self.buf.len;
            }

            pub fn deinit(self: *State, allocator: std.mem.Allocator) void {
                allocator.free(self.buf);
            }
        };

        pub fn init(allocator: std.mem.Allocator) error{OutOfMemory}!State {
            return .{ .buf = try allocator.alloc(u8, 8) };
        }

        pub fn step(_: *State, _: Action) void {}
    };

    const DummySut = struct {
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(_: *const @This()) TwoArgDeinitModel.State {
            const Storage = struct {
                var dummy: [8]u8 = @splat(0);
            };
            return .{ .buf = &Storage.dummy };
        }
    };

    const Runner2 = ShadowRunner(TwoArgDeinitModel, DummySut, Action);
    const steps = [_]Runner2.Step{.{ .action = .nop }};
    const r2 = Runner2.runTrace(&steps, .{});
    try std.testing.expect(r2.passed);

    // 2. Failing Model.init reports startup_error with origin == .model.
    const FailingModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init(_: std.mem.Allocator) error{ModelInitBoom}!State {
            return error.ModelInitBoom;
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const FailingModelSut = struct {
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(_: *const @This()) FailingModel.State {
            return .{};
        }
    };

    const RunnerFail = ShadowRunner(FailingModel, FailingModelSut, Action);
    const r_fail = RunnerFail.runTrace(&[_]RunnerFail.Step{.{ .action = .nop }}, .{});
    try std.testing.expect(!r_fail.passed);
    const f = r_fail.failure.?;
    try std.testing.expect(f.initial_state_failure);
    try std.testing.expectEqual(shrink.FailureKind.startup_error, f.signature.failure_kind);
    try std.testing.expectEqual(shrink.FailureOrigin.model, f.signature.origin);
    try std.testing.expectEqualStrings("ModelInitBoom", f.signature.error_code);

    const GenFail = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: *const FailingModel.State, _: usize) RunnerFail.Step {
            return .{ .action = .nop };
        }
    };
    var guided_fail = try RunnerFail.runGuided(std.testing.allocator, 1, 4, .{}, {}, GenFail.next);
    defer guided_fail.deinit(std.testing.allocator);
    try std.testing.expect(!guided_fail.summary.passed);
    try std.testing.expectEqual(@as(usize, 0), guided_fail.steps.len);
    try std.testing.expectEqual(shrink.FailureOrigin.model, guided_fail.summary.failure.?.signature.origin);
}

test "ShadowRunner: independent model_allocator preserves bounded FixedBufferAllocator replay and shrinking" {
    const Action = union(enum) { push: u8, bug_trigger: u8 };

    const HeapModel = struct {
        pub const State = struct {
            items: std.ArrayList(u8),
            allocator: std.mem.Allocator,

            pub fn canonicalView(self: *const State) u64 {
                var h = std.hash.Wyhash.init(0x1111_2222);
                for (self.items.items) |v| h.update(&[_]u8{v});
                return h.final();
            }
        };

        pub fn init(allocator: std.mem.Allocator) !State {
            var items: std.ArrayList(u8) = .empty;
            try items.ensureTotalCapacity(allocator, 8);
            return .{ .items = items, .allocator = allocator };
        }

        pub fn deinit(state: *State) void {
            state.items.deinit(state.allocator);
        }

        pub fn step(state: *State, action: Action) !void {
            switch (action) {
                .push => |v| try state.items.append(state.allocator, v),
                .bug_trigger => |v| try state.items.append(state.allocator, v),
            }
        }
    };

    const BoundedSut = struct {
        buf: []u8,
        len: usize,
        allocator: std.mem.Allocator,

        pub fn init(env_ptr: *env.Env) !@This() {
            const a = env_ptr.allocator();
            const buf = try a.alloc(u8, 16);
            return .{ .buf = buf, .len = 0, .allocator = a };
        }

        pub fn deinit(self: *@This()) void {
            self.allocator.free(self.buf);
        }

        pub fn step(self: *@This(), _: *env.Env, action: Action) !void {
            switch (action) {
                .push => |v| {
                    if (self.len < self.buf.len) {
                        self.buf[self.len] = v;
                        self.len += 1;
                    }
                },
                .bug_trigger => |v| {
                    // Intentional divergence on bug_trigger with value >= 10
                    if (self.len < self.buf.len) {
                        self.buf[self.len] = if (v >= 10) v ^ 0xff else v;
                        self.len += 1;
                    }
                },
            }
        }

        pub fn projectToModel(self: *const @This()) HeapModel.State {
            var items: std.ArrayList(u8) = .empty;
            items.items = self.buf[0..self.len];
            items.capacity = self.buf.len;
            return .{ .items = items, .allocator = self.allocator };
        }
    };

    const Runner = ShadowRunner(HeapModel, BoundedSut, Action);
    const Step = Runner.Step;

    // Tight FixedBufferAllocator that fits exactly one 16-byte SUT buffer.
    // With an independent model_allocator, repeated runs and shrinkFailure
    // reclaim the SUT buffer cleanly every time without stranding bytes.
    var sut_storage: [16]u8 = undefined;
    var sut_fba = std.heap.FixedBufferAllocator.init(&sut_storage);
    var model_storage: [256]u8 = undefined;
    var model_fba = std.heap.FixedBufferAllocator.init(&model_storage);

    const cfg: ShadowConfig = .{
        .backing_allocator = sut_fba.allocator(),
        .model_allocator = model_fba.allocator(),
    };

    const pass_trace = [_]Step{
        .{ .action = .{ .push = 1 } },
        .{ .action = .{ .push = 2 } },
    };
    try std.testing.expect(Runner.runTrace(&pass_trace, cfg).passed);
    try std.testing.expect(Runner.runTrace(&pass_trace, cfg).passed);

    const fail_trace = [_]Step{
        .{ .action = .{ .push = 1 } },
        .{ .action = .{ .bug_trigger = 42 } },
        .{ .action = .{ .push = 3 } },
    };
    const fail_sum = Runner.runTrace(&fail_trace, cfg);
    try std.testing.expect(!fail_sum.passed);

    var shrunk = try Runner.shrinkFailure(
        std.testing.allocator,
        &fail_trace,
        fail_sum.failure.?.signature,
        cfg,
        .{ .max_evals = 64 },
    );
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk.steps.len);
    try std.testing.expectEqual(Action{ .bug_trigger = 10 }, shrunk.steps[0].action);
}

test "ShadowRunner: legacy non-allocator models with unrelated deinit and generic initNearLimit still compile" {
    const Action = union(enum) { inc: void };

    const LegacyModel = struct {
        pub const State = struct {
            count: u32,

            // By-value deinit that must NOT be implicitly dispatched for legacy 0-arg models.
            pub fn deinit(_: State) void {}
        };

        pub fn init() State {
            return .{ .count = 0 };
        }

        // Generic anytype initNearLimit must compile cleanly.
        pub fn initNearLimit(cfg: anytype) State {
            return .{ .count = cfg.u32_id_start };
        }

        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .inc => state.count +|= 1,
            }
        }
    };

    const LegacySut = struct {
        count: u32,
        pub fn init(_: *env.Env) @This() {
            return .{ .count = 0 };
        }
        pub fn initNearLimit(_: *env.Env, cfg: env.NearLimitConfig) @This() {
            return .{ .count = cfg.u32_id_start };
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .inc => self.count +|= 1,
            }
        }
        pub fn projectToModel(self: *const @This()) LegacyModel.State {
            return .{ .count = self.count };
        }
    };

    const Runner = ShadowRunner(LegacyModel, LegacySut, Action);
    const steps = [_]Runner.Step{.{ .action = .inc }};
    try std.testing.expect(Runner.runTrace(&steps, .{}).passed);
    try std.testing.expect(Runner.runTrace(&steps, .{ .near_limit = .{} }).passed);

    // Explicit opt-in managed_model_deinit = true dispatches 1-arg Model.deinit(*State).
    const OptInTracker = struct {
        var deinit_count: usize = 0;
    };
    const OptInModel = struct {
        pub const managed_model_deinit = true;
        pub const State = struct { count: u32 };
        pub fn init() State {
            return .{ .count = 0 };
        }
        pub fn deinit(_: *State) void {
            OptInTracker.deinit_count += 1;
        }
        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .inc => state.count +|= 1,
            }
        }
    };
    const OptInSut = struct {
        count: u32,
        pub fn init(_: *env.Env) @This() {
            return .{ .count = 0 };
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .inc => self.count +|= 1,
            }
        }
        pub fn projectToModel(self: *const @This()) OptInModel.State {
            return .{ .count = self.count };
        }
    };

    OptInTracker.deinit_count = 0;
    const OptInRunner = ShadowRunner(OptInModel, OptInSut, Action);
    try std.testing.expect(OptInRunner.runTrace(&.{.{ .action = .inc }}, .{}).passed);
    try std.testing.expectEqual(@as(usize, 1), OptInTracker.deinit_count);
}

test "ShadowRunner: runGuided releases model before trimGeneratedSteps on failure" {
    const Action = union(enum) { fail_now: void };

    const Model = struct {
        pub const State = struct {
            buf: []u8,
            allocator: std.mem.Allocator,
            pub fn canonicalView(self: *const State) usize {
                return self.buf.len;
            }
        };
        pub fn init(allocator: std.mem.Allocator) !State {
            return .{ .buf = try allocator.alloc(u8, 64), .allocator = allocator };
        }
        pub fn deinit(state: *State) void {
            state.allocator.free(state.buf);
        }
        pub fn step(_: *State, _: Action) void {}
    };

    const FailingSut = struct {
        pub fn init(_: *env.Env) !@This() {
            return error.SutInitBoom;
        }
        pub fn step(_: *@This(), _: *env.Env, _: Action) void {}
        pub fn projectToModel(_: *const @This()) Model.State {
            unreachable;
        }
    };

    const Runner = ShadowRunner(Model, FailingSut, Action);
    const Step = Runner.Step;
    const genFn = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: *const Model.State, _: usize) Step {
            return .{ .action = .fail_now };
        }
    }.next;

    // Shared FixedBufferAllocator for generated trace and model_allocator:
    // because model is released before trimGeneratedSteps, freeing the 0-step
    // trace reclaims the full FBA back to end_index == 0.
    var shared_buf: [512]u8 align(@alignOf(Step)) = undefined;
    var shared_fba = std.heap.FixedBufferAllocator.init(&shared_buf);
    var res = try Runner.runGuided(
        shared_fba.allocator(),
        1,
        4,
        .{
            .backing_allocator = std.testing.allocator,
            .model_allocator = shared_fba.allocator(),
        },
        {},
        genFn,
    );
    defer res.deinit(shared_fba.allocator());

    try std.testing.expect(!res.summary.passed);
    try std.testing.expectEqual(@as(usize, 0), res.steps.len);
    try std.testing.expectEqual(@as(usize, 0), shared_fba.end_index);
}
