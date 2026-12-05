const std = @import("std");
const env = @import("env.zig");
const trace = @import("trace.zig");

/// High-level classification of a verification failure used to lock shrinking
/// onto the original root cause.
pub const FailureKind = enum(u8) {
    invariant_violation = 0,
    state_mismatch = 1,
    error_mismatch = 2,
    unexpected_sut_error = 3,
    missing_expected_error = 4,
    oom_corruption = 5,
    crash = 6,
    timeout = 7,
    digest_mismatch = 8,
    startup_error = 9,
    custom = 10,
};

/// Origin of a verification failure, preventing model-side and SUT-side
/// failures that share an invariant name from collapsing into the same
/// `FailureSignature` during shrinking.
pub const FailureOrigin = enum(u8) {
    unspecified = 0,
    model = 1,
    sut = 2,
    runner = 3,
};

/// Signature identifying a specific failure mode.
///
/// Shrinking accepts a reduced candidate trace only when its resulting
/// `FailureSignature` matches the original trace's signature exactly,
/// preventing a deep multi-step bug from collapsing into an unrelated trivial
/// failure.
pub const FailureSignature = struct {
    failure_kind: FailureKind,
    origin: FailureOrigin = .unspecified,
    oom_injected: bool = false,
    failed_invariant_id: []const u8 = "",
    error_code: []const u8 = "",
    expected_error_code: []const u8 = "",
    exit_code: ?u32 = null,

    pub fn eql(a: FailureSignature, b: FailureSignature) bool {
        return a.failure_kind == b.failure_kind and
            a.origin == b.origin and
            a.oom_injected == b.oom_injected and
            a.exit_code == b.exit_code and
            std.mem.eql(u8, a.failed_invariant_id, b.failed_invariant_id) and
            std.mem.eql(u8, a.error_code, b.error_code) and
            std.mem.eql(u8, a.expected_error_code, b.expected_error_code);
    }

    pub fn dupe(self: FailureSignature, allocator: std.mem.Allocator) error{OutOfMemory}!FailureSignature {
        const inv = if (self.failed_invariant_id.len > 0)
            try allocator.dupe(u8, self.failed_invariant_id)
        else
            "";
        errdefer if (inv.len > 0) allocator.free(inv);

        const err_code = if (self.error_code.len > 0)
            try allocator.dupe(u8, self.error_code)
        else
            "";
        errdefer if (err_code.len > 0) allocator.free(err_code);

        const exp_code = if (self.expected_error_code.len > 0)
            try allocator.dupe(u8, self.expected_error_code)
        else
            "";

        return .{
            .failure_kind = self.failure_kind,
            .origin = self.origin,
            .oom_injected = self.oom_injected,
            .failed_invariant_id = inv,
            .error_code = err_code,
            .expected_error_code = exp_code,
            .exit_code = self.exit_code,
        };
    }

    pub fn deinitOwned(self: *FailureSignature, allocator: std.mem.Allocator) void {
        if (self.failed_invariant_id.len > 0) allocator.free(self.failed_invariant_id);
        if (self.error_code.len > 0) allocator.free(self.error_code);
        if (self.expected_error_code.len > 0) allocator.free(self.expected_error_code);
        self.failed_invariant_id = "";
        self.error_code = "";
        self.expected_error_code = "";
    }
};

pub const ShrinkConfig = struct {
    /// Maximum number of oracle evaluations (including the initial verification
    /// run; must be `>= 1`) before stopping and returning the best reduced trace
    /// found so far.
    max_evals: usize = 4096,
    /// Simplify clock deltas and step-scoped fault plans after step removal.
    shrink_fault_plans: bool = true,
    /// Simplify action payload scalars, structs, unions, optionals, and arrays
    /// after step removal.
    shrink_payloads: bool = true,
    /// Upper bound on array elements visited per array field during payload shrinking.
    max_array_shrink_elems: usize = 16,
    /// Upper bound on binary-search iterations per scalar field during payload shrinking.
    max_scalar_shrink_steps: usize = 64,
};

pub const ShrinkError = error{
    OutOfMemory,
    ZeroEvalBudget,
    FailureNotReproduced,
    SignatureMismatch,
};

pub fn ShrinkResult(comptime Action: type) type {
    return struct {
        const Self = @This();

        steps: []trace.TraceStep(Action),
        /// Owned copy of the locked failure signature; freed by `deinit`.
        signature: FailureSignature,
        original_len: usize,
        shrunk_len: usize,
        evaluations: usize,
        hit_eval_budget: bool,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            self.steps = &.{};
            self.signature.deinitOwned(allocator);
        }
    };
}

fn invokeOracle(
    comptime Action: type,
    context: anytype,
    comptime oracle: anytype,
    steps: []const trace.TraceStep(Action),
) anyerror!?FailureSignature {
    const fn_info = @typeInfo(@TypeOf(oracle)).@"fn";
    const RetT = fn_info.return_type orelse @compileError("shrink: oracle must have a concrete return type");
    const ret_info = @typeInfo(RetT);
    if (ret_info == .error_union) {
        return try oracle(context, steps);
    }
    return oracle(context, steps);
}

fn chunkBound(index: usize, len: usize, n: usize) usize {
    return @intCast((@as(u64, index) * @as(u64, len)) / @as(u64, n));
}

fn ShrinkSession(comptime Action: type, comptime Context: type, comptime oracle: anytype) type {
    return struct {
        const Self = @This();
        const Step = trace.TraceStep(Action);

        context: Context,
        target: FailureSignature,
        config: ShrinkConfig,
        evaluations: usize = 0,
        hit_eval_budget: bool = false,

        fn matches(self: *Self, steps: []const Step) anyerror!bool {
            if (self.evaluations >= self.config.max_evals) {
                self.hit_eval_budget = true;
                return false;
            }
            self.evaluations += 1;
            const sig_opt = try invokeOracle(Action, self.context, oracle, steps);
            if (sig_opt) |sig| {
                return sig.eql(self.target);
            }
            return false;
        }

        fn shrinkUnsignedInPlace(self: *Self, comptime T: type, ptr: *T, trace_steps: []Step) anyerror!void {
            if (self.hit_eval_budget) return;
            const orig = ptr.*;
            if (orig == 0) return;

            ptr.* = 0;
            if (try self.matches(trace_steps)) return;
            ptr.* = orig;
            if (self.hit_eval_budget) return;
            if (comptime @typeInfo(T).int.bits < 2) return;

            var lo: T = 0;
            var hi: T = orig;
            var iter: usize = 0;
            while (hi - lo > 1 and iter < self.config.max_scalar_shrink_steps and !self.hit_eval_budget) : (iter += 1) {
                const mid: T = lo + (hi - lo) / 2;
                ptr.* = mid;
                if (try self.matches(trace_steps)) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            ptr.* = hi;
        }

        fn shrinkSignedInPlace(self: *Self, comptime T: type, ptr: *T, trace_steps: []Step) anyerror!void {
            if (self.hit_eval_budget) return;
            const orig = ptr.*;
            if (orig == 0) return;

            ptr.* = 0;
            if (try self.matches(trace_steps)) return;
            ptr.* = orig;
            if (self.hit_eval_budget) return;
            if (comptime @typeInfo(T).int.bits < 2) return;

            // If negative, prefer flipping to positive magnitude when representable.
            var cur = orig;
            if (cur < 0 and cur != std.math.minInt(T)) {
                const pos = -cur;
                ptr.* = pos;
                if (try self.matches(trace_steps)) {
                    cur = pos;
                } else {
                    ptr.* = cur;
                }
            }
            if (self.hit_eval_budget) return;

            const U = @Int(.unsigned, @typeInfo(T).int.bits);
            var lo: T = 0;
            var hi: T = cur;
            var iter: usize = 0;
            while (iter < self.config.max_scalar_shrink_steps and !self.hit_eval_budget) : (iter += 1) {
                if (hi > 0) {
                    const dist: U = @bitCast(hi -% lo);
                    if (dist <= 1) break;
                    const half: T = @bitCast(dist / 2);
                    const mid: T = lo +% half;
                    if (mid == lo or mid == hi) break;
                    ptr.* = mid;
                    if (try self.matches(trace_steps)) {
                        hi = mid;
                    } else {
                        lo = mid;
                    }
                } else {
                    // Unsigned wrapping distance safely handles hi == std.math.minInt(T).
                    const dist: U = @bitCast(lo -% hi);
                    if (dist <= 1) break;
                    const half: T = @bitCast(dist / 2);
                    const mid: T = hi +% half;
                    if (mid == lo or mid == hi) break;
                    ptr.* = mid;
                    if (try self.matches(trace_steps)) {
                        hi = mid;
                    } else {
                        lo = mid;
                    }
                }
            }
            ptr.* = hi;
        }

        fn shrinkFloatInPlace(self: *Self, comptime T: type, ptr: *T, trace_steps: []Step) anyerror!void {
            if (self.hit_eval_budget) return;
            const orig = ptr.*;
            if (orig == 0.0 and !std.math.signbit(orig)) return;

            const simple_candidates = [_]T{ 0.0, 1.0, -1.0 };
            for (simple_candidates) |cand| {
                if (self.hit_eval_budget) break;
                if (std.math.isFinite(orig) and orig == cand and std.math.signbit(orig) == std.math.signbit(cand)) continue;
                ptr.* = cand;
                if (try self.matches(trace_steps)) return;
            }
            ptr.* = orig;
            if (!std.math.isFinite(orig) or self.hit_eval_budget) return;

            var cur = orig;
            var iter: usize = 0;
            while (iter < self.config.max_scalar_shrink_steps and !self.hit_eval_budget) : (iter += 1) {
                const half = cur / 2.0;
                if (half == cur or half == 0.0) break;
                ptr.* = half;
                if (try self.matches(trace_steps)) {
                    cur = half;
                } else {
                    ptr.* = cur;
                    break;
                }
            }
        }

        fn shrinkUnalignedValue(
            self: *Self,
            comptime FieldT: type,
            comptime Accessor: type,
            container_ctx: anytype,
            trace_steps: []Step,
        ) anyerror!void {
            if (self.hit_eval_budget) return;
            switch (@typeInfo(FieldT)) {
                .void, .@"enum" => {},
                .bool => {
                    if (Accessor.read(container_ctx)) {
                        Accessor.write(container_ctx, false);
                        if (!(try self.matches(trace_steps))) {
                            Accessor.write(container_ctx, true);
                        }
                    }
                },
                .int => |info| {
                    if (info.bits == 0) return;
                    const orig = Accessor.read(container_ctx);
                    if (orig == 0) return;

                    Accessor.write(container_ctx, 0);
                    if (try self.matches(trace_steps)) return;
                    Accessor.write(container_ctx, orig);
                    if (self.hit_eval_budget) return;
                    if (comptime info.bits < 2) return;

                    const U = @Int(.unsigned, info.bits);
                    var lo: FieldT = 0;
                    var hi: FieldT = orig;
                    if (info.signedness == .signed and hi < 0 and hi != std.math.minInt(FieldT)) {
                        const pos = -hi;
                        Accessor.write(container_ctx, pos);
                        if (try self.matches(trace_steps)) {
                            hi = pos;
                        } else {
                            Accessor.write(container_ctx, hi);
                        }
                    }
                    var iter: usize = 0;
                    while (iter < self.config.max_scalar_shrink_steps and !self.hit_eval_budget) : (iter += 1) {
                        if (info.signedness == .unsigned or hi > 0) {
                            const dist: U = @bitCast(hi -% lo);
                            if (dist <= 1) break;
                            const mid: FieldT = lo +% @as(FieldT, @bitCast(dist / 2));
                            if (mid == lo or mid == hi) break;
                            Accessor.write(container_ctx, mid);
                            if (try self.matches(trace_steps)) {
                                hi = mid;
                            } else {
                                lo = mid;
                            }
                        } else {
                            const dist: U = @bitCast(lo -% hi);
                            if (dist <= 1) break;
                            const mid: FieldT = hi +% @as(FieldT, @bitCast(dist / 2));
                            if (mid == lo or mid == hi) break;
                            Accessor.write(container_ctx, mid);
                            if (try self.matches(trace_steps)) {
                                hi = mid;
                            } else {
                                lo = mid;
                            }
                        }
                    }
                    Accessor.write(container_ctx, hi);
                },
                .float => {
                    const orig = Accessor.read(container_ctx);
                    if (orig == 0.0 and !std.math.signbit(orig)) return;
                    const simple_candidates = [_]FieldT{ 0.0, 1.0, -1.0 };
                    for (simple_candidates) |cand| {
                        if (self.hit_eval_budget) break;
                        if (std.math.isFinite(orig) and orig == cand and std.math.signbit(orig) == std.math.signbit(cand)) continue;
                        Accessor.write(container_ctx, cand);
                        if (try self.matches(trace_steps)) return;
                    }
                    Accessor.write(container_ctx, orig);
                    if (!std.math.isFinite(orig) or self.hit_eval_budget) return;
                    var cur = orig;
                    var iter: usize = 0;
                    while (iter < self.config.max_scalar_shrink_steps and !self.hit_eval_budget) : (iter += 1) {
                        const half = cur / 2.0;
                        if (half == cur or half == 0.0) break;
                        Accessor.write(container_ctx, half);
                        if (try self.matches(trace_steps)) {
                            cur = half;
                        } else {
                            Accessor.write(container_ctx, cur);
                            break;
                        }
                    }
                },
                .optional => |opt| {
                    const orig = Accessor.read(container_ctx);
                    if (orig != null) {
                        Accessor.write(container_ctx, null);
                        if (try self.matches(trace_steps)) return;
                        Accessor.write(container_ctx, orig);
                        if (self.hit_eval_budget) return;

                        const InnerAccessor = struct {
                            fn read(ctx: @TypeOf(container_ctx)) opt.child {
                                return Accessor.read(ctx).?;
                            }
                            fn write(ctx: @TypeOf(container_ctx), v: opt.child) void {
                                Accessor.write(ctx, v);
                            }
                        };
                        try self.shrinkUnalignedValue(opt.child, InnerAccessor, container_ctx, trace_steps);
                    }
                },
                .array => |arr| {
                    const limit = @min(arr.len, self.config.max_array_shrink_elems);
                    const ElemCtx = struct {
                        parent: @TypeOf(container_ctx),
                        index: usize,
                    };
                    const ElemAccessor = struct {
                        fn read(ctx: ElemCtx) arr.child {
                            return Accessor.read(ctx.parent)[ctx.index];
                        }
                        fn write(ctx: ElemCtx, v: arr.child) void {
                            var copy = Accessor.read(ctx.parent);
                            copy[ctx.index] = v;
                            Accessor.write(ctx.parent, copy);
                        }
                    };
                    for (0..limit) |i| {
                        if (self.hit_eval_budget) break;
                        try self.shrinkUnalignedValue(arr.child, ElemAccessor, ElemCtx{ .parent = container_ctx, .index = i }, trace_steps);
                    }
                },
                .@"struct" => |s| {
                    inline for (s.field_names, s.field_types) |field_name, SubFieldT| {
                        const SubAccessor = struct {
                            fn read(ctx: @TypeOf(container_ctx)) SubFieldT {
                                return @field(Accessor.read(ctx), field_name);
                            }
                            fn write(ctx: @TypeOf(container_ctx), v: SubFieldT) void {
                                var copy = Accessor.read(ctx);
                                @field(copy, field_name) = v;
                                Accessor.write(ctx, copy);
                            }
                        };
                        try self.shrinkUnalignedValue(SubFieldT, SubAccessor, container_ctx, trace_steps);
                    }
                },
                .@"union" => |u| {
                    if (u.tag_type == null) return;
                    const current = Accessor.read(container_ctx);
                    switch (current) {
                        inline else => |payload, tag| {
                            const PayloadT = @TypeOf(payload);
                            if (PayloadT != void) {
                                const SubAccessor = struct {
                                    fn read(ctx: @TypeOf(container_ctx)) PayloadT {
                                        return @field(Accessor.read(ctx), @tagName(tag));
                                    }
                                    fn write(ctx: @TypeOf(container_ctx), v: PayloadT) void {
                                        Accessor.write(ctx, @unionInit(FieldT, @tagName(tag), v));
                                    }
                                };
                                try self.shrinkUnalignedValue(PayloadT, SubAccessor, container_ctx, trace_steps);
                            }
                        },
                    }
                },
                else => {},
            }
        }

        fn shrinkValueInPlace(self: *Self, comptime T: type, ptr: *T, trace_steps: []Step) anyerror!void {
            if (self.hit_eval_budget) return;
            switch (@typeInfo(T)) {
                .void, .@"enum" => {},
                .bool => {
                    if (ptr.*) {
                        ptr.* = false;
                        if (!(try self.matches(trace_steps))) {
                            ptr.* = true;
                        }
                    }
                },
                .int => |info| {
                    if (info.bits == 0) return;
                    if (info.signedness == .unsigned) {
                        try self.shrinkUnsignedInPlace(T, ptr, trace_steps);
                    } else {
                        try self.shrinkSignedInPlace(T, ptr, trace_steps);
                    }
                },
                .float => {
                    try self.shrinkFloatInPlace(T, ptr, trace_steps);
                },
                .optional => |opt| {
                    if (ptr.* != null) {
                        const saved = ptr.*;
                        ptr.* = null;
                        if (try self.matches(trace_steps)) return;
                        ptr.* = saved;
                        if (ptr.*) |*restored| {
                            try self.shrinkValueInPlace(opt.child, restored, trace_steps);
                        }
                    }
                },
                .array => |arr| {
                    const limit = @min(arr.len, self.config.max_array_shrink_elems);
                    for (0..limit) |i| {
                        if (self.hit_eval_budget) break;
                        try self.shrinkValueInPlace(arr.child, &ptr.*[i], trace_steps);
                    }
                },
                .@"struct" => |s| {
                    inline for (s.field_names, s.field_types) |field_name, FieldT| {
                        if (s.layout == .@"packed") {
                            const Accessor = struct {
                                fn read(p: *T) FieldT {
                                    return @field(p.*, field_name);
                                }
                                fn write(p: *T, v: FieldT) void {
                                    @field(p.*, field_name) = v;
                                }
                            };
                            try self.shrinkUnalignedValue(FieldT, Accessor, ptr, trace_steps);
                        } else {
                            const field_ptr = &@field(ptr.*, field_name);
                            if (comptime @TypeOf(field_ptr) == *FieldT) {
                                try self.shrinkValueInPlace(FieldT, @alignCast(field_ptr), trace_steps);
                            } else {
                                const Accessor = struct {
                                    fn read(p: *T) FieldT {
                                        return @field(p.*, field_name);
                                    }
                                    fn write(p: *T, v: FieldT) void {
                                        @field(p.*, field_name) = v;
                                    }
                                };
                                try self.shrinkUnalignedValue(FieldT, Accessor, ptr, trace_steps);
                            }
                        }
                    }
                },
                .@"union" => |u| {
                    if (u.tag_type == null) return;
                    switch (ptr.*) {
                        inline else => |*payload, tag| {
                            const PayloadT = @TypeOf(payload.*);
                            if (PayloadT != void) {
                                if (comptime @TypeOf(payload) == *PayloadT) {
                                    try self.shrinkValueInPlace(PayloadT, @alignCast(payload), trace_steps);
                                } else {
                                    const Accessor = struct {
                                        fn read(p: *T) PayloadT {
                                            return @field(p.*, @tagName(tag));
                                        }
                                        fn write(p: *T, v: PayloadT) void {
                                            @field(p.*, @tagName(tag)) = v;
                                        }
                                    };
                                    try self.shrinkUnalignedValue(PayloadT, Accessor, ptr, trace_steps);
                                }
                            }
                        },
                    }
                },
                else => {},
            }
        }

        fn shrinkFaultPlanAt(self: *Self, trace_steps: []Step, idx: usize) anyerror!void {
            if (self.hit_eval_budget) return;

            // 1. Monotonic clock delta -> shrink toward 0.
            try self.shrinkUnsignedInPlace(u64, &trace_steps[idx].fault_plan.mono_delta_ns, trace_steps);
            if (self.hit_eval_budget) return;

            // 2. Wall clock delta -> shrink toward 0.
            try self.shrinkSignedInPlace(i64, &trace_steps[idx].fault_plan.wall_delta_ns, trace_steps);
            if (self.hit_eval_budget) return;

            // 3. Step-scoped OOM fault -> try clearing.
            if (trace_steps[idx].fault_plan.oomIndex() != null) {
                const saved = trace_steps[idx].fault_plan.oom_on_nth_alloc;
                trace_steps[idx].fault_plan.oom_on_nth_alloc = env.StepFaultPlan.no_oom;
                if (!(try self.matches(trace_steps))) {
                    trace_steps[idx].fault_plan.oom_on_nth_alloc = saved;
                }
            }
            if (self.hit_eval_budget) return;

            // 4. Stream fault -> try clearing (matches StepFaultPlan.none / stripUnreached).
            if (trace_steps[idx].fault_plan.streamKind() != .none) {
                const saved_kind = trace_steps[idx].fault_plan.stream_fault_kind;
                const saved_op = trace_steps[idx].fault_plan.stream_target_op;
                const saved_max = trace_steps[idx].fault_plan.stream_max_bytes;
                trace_steps[idx].fault_plan.stream_fault_kind = @backingInt(env.StreamFaultKind.none);
                trace_steps[idx].fault_plan.stream_target_op = 0;
                trace_steps[idx].fault_plan.stream_max_bytes = std.math.maxInt(u32);
                if (!(try self.matches(trace_steps))) {
                    trace_steps[idx].fault_plan.stream_fault_kind = saved_kind;
                    trace_steps[idx].fault_plan.stream_target_op = saved_op;
                    trace_steps[idx].fault_plan.stream_max_bytes = saved_max;
                }
            }
            if (self.hit_eval_budget) return;

            // 5. Disk fault -> try clearing (matches StepFaultPlan.none / stripUnreached).
            if (trace_steps[idx].fault_plan.diskKind() != .none) {
                const saved_kind = trace_steps[idx].fault_plan.disk_fault_kind;
                const saved_op = trace_steps[idx].fault_plan.disk_target_op;
                const saved_max = trace_steps[idx].fault_plan.disk_max_bytes;
                trace_steps[idx].fault_plan.disk_fault_kind = @backingInt(env.DiskFaultKind.none);
                trace_steps[idx].fault_plan.disk_target_op = 0;
                trace_steps[idx].fault_plan.disk_max_bytes = std.math.maxInt(u16);
                if (!(try self.matches(trace_steps))) {
                    trace_steps[idx].fault_plan.disk_fault_kind = saved_kind;
                    trace_steps[idx].fault_plan.disk_target_op = saved_op;
                    trace_steps[idx].fault_plan.disk_max_bytes = saved_max;
                }
            }
        }
    };
}

/// Shrinks `original_steps` deterministically while preserving the exact
/// `FailureSignature` reported by `oracle`.
///
/// Shrinking runs five bounded passes:
/// 1. Binary prefix truncation heuristic (quickly trims trailing irrelevant steps).
/// 2. Delta debugging (`ddmin` chunk & complement removal).
/// 3. Fixed-point single-step and adjacent-pair removal sweep.
/// 4. Step-scoped clock-delta and fault-plan simplification.
/// 5. Generic comptime action-payload shrinking.
///
/// `config.max_evals` must be `>= 1` (initial verification consumes 1 evaluation);
/// passing `0` returns `error.ZeroEvalBudget` without invoking `oracle`.
pub fn shrinkTrace(
    comptime Action: type,
    allocator: std.mem.Allocator,
    original_steps: []const trace.TraceStep(Action),
    expected_signature: ?FailureSignature,
    config: ShrinkConfig,
    context: anytype,
    comptime oracle: anytype,
) anyerror!ShrinkResult(Action) {
    comptime {
        if (!trace.isSerializableActionType(Action)) {
            @compileError("shrink: Action must be a serializable value type: " ++ @typeName(Action));
        }
    }

    if (config.max_evals == 0) return error.ZeroEvalBudget;

    // Snapshot any caller-supplied expected_signature before invoking `oracle`
    // so an oracle reusing a mutable scratch buffer cannot overwrite it on replay.
    var expected_owned: ?FailureSignature = if (expected_signature) |exp|
        try exp.dupe(allocator)
    else
        null;
    defer if (expected_owned) |*exp| exp.deinitOwned(allocator);

    const Step = trace.TraceStep(Action);
    const initial_sig_opt = try invokeOracle(Action, context, oracle, original_steps);
    const raw_target_sig = initial_sig_opt orelse return error.FailureNotReproduced;
    if (expected_owned) |exp| {
        if (!raw_target_sig.eql(exp)) return error.SignatureMismatch;
    }

    // Copy signature slices so an oracle reusing a mutable scratch buffer cannot
    // alias or overwrite `target_sig` on subsequent candidate evaluations.
    var target_sig = try raw_target_sig.dupe(allocator);
    errdefer target_sig.deinitOwned(allocator);

    var session = ShrinkSession(Action, @TypeOf(context), oracle){
        .context = context,
        .target = target_sig,
        .config = config,
        .evaluations = 1,
        .hit_eval_budget = false,
    };

    var best: std.ArrayList(Step) = .empty;
    defer best.deinit(allocator);
    try best.appendSlice(allocator, original_steps);

    var candidate: std.ArrayList(Step) = .empty;
    defer candidate.deinit(allocator);
    try candidate.ensureTotalCapacity(allocator, original_steps.len);

    // Pass 1: Binary prefix truncation heuristic.
    if (best.items.len > 0 and !session.hit_eval_budget) {
        if (try session.matches(&.{})) {
            best.shrinkRetainingCapacity(0);
        } else if (best.items.len > 1 and !session.hit_eval_budget) {
            var lo: usize = 0;
            var hi: usize = best.items.len;
            while (hi - lo > 1 and !session.hit_eval_budget) {
                const mid = lo + (hi - lo) / 2;
                if (try session.matches(best.items[0..mid])) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            best.shrinkRetainingCapacity(hi);
        }
    }

    // Pass 2: Delta debugging (ddmin).
    if (best.items.len > 1 and !session.hit_eval_budget) {
        var n: usize = 2;
        while (best.items.len > 1 and !session.hit_eval_budget) {
            const len = best.items.len;
            if (n > len) n = len;
            var reduced = false;

            // 2a: Try keeping a single chunk.
            if (n >= 2) {
                var i: usize = 0;
                while (i < n and !session.hit_eval_budget) : (i += 1) {
                    const start = chunkBound(i, len, n);
                    const end = chunkBound(i + 1, len, n);
                    if (end <= start or end - start >= len) continue;
                    if (try session.matches(best.items[start..end])) {
                        std.mem.copyForwards(Step, best.items[0 .. end - start], best.items[start..end]);
                        best.shrinkRetainingCapacity(end - start);
                        n = 2;
                        reduced = true;
                        break;
                    }
                }
            }
            if (reduced or session.hit_eval_budget) continue;

            // 2b: Try removing a single chunk (complement).
            var i: usize = 0;
            while (i < n and !session.hit_eval_budget) : (i += 1) {
                const start = chunkBound(i, len, n);
                const end = chunkBound(i + 1, len, n);
                if (end <= start) continue;

                candidate.clearRetainingCapacity();
                candidate.appendSliceAssumeCapacity(best.items[0..start]);
                candidate.appendSliceAssumeCapacity(best.items[end..len]);

                if (try session.matches(candidate.items)) {
                    std.mem.swap(std.ArrayList(Step), &best, &candidate);
                    n = @max(n -| 1, 2);
                    reduced = true;
                    break;
                }
            }

            if (!reduced) {
                if (n >= len) break;
                n = @min(n *| 2, len);
            }
        }
    }

    // Pass 3: Fixed-point single-step and adjacent-pair removal sweep.
    while (best.items.len > 1 and !session.hit_eval_budget) {
        var any_removed = false;

        // Single-step removal (back to front).
        var idx: usize = best.items.len;
        while (idx > 0 and !session.hit_eval_budget) {
            idx -= 1;
            candidate.clearRetainingCapacity();
            candidate.appendSliceAssumeCapacity(best.items[0..idx]);
            candidate.appendSliceAssumeCapacity(best.items[idx + 1 .. best.items.len]);
            if (try session.matches(candidate.items)) {
                std.mem.swap(std.ArrayList(Step), &best, &candidate);
                any_removed = true;
                if (idx > best.items.len) idx = best.items.len;
            }
        }

        if (any_removed) continue;

        // Adjacent-pair removal (catches matched acquire/release pairs).
        if (best.items.len >= 3 and !session.hit_eval_budget) {
            var p: usize = best.items.len - 1;
            while (p > 0 and !session.hit_eval_budget) {
                p -= 1;
                if (p + 2 > best.items.len) continue;
                candidate.clearRetainingCapacity();
                candidate.appendSliceAssumeCapacity(best.items[0..p]);
                candidate.appendSliceAssumeCapacity(best.items[p + 2 .. best.items.len]);
                if (try session.matches(candidate.items)) {
                    std.mem.swap(std.ArrayList(Step), &best, &candidate);
                    any_removed = true;
                    break;
                }
            }
        }

        if (!any_removed) break;
    }

    // Pass 4: Fault-plan and clock-delta simplification.
    if (config.shrink_fault_plans and !session.hit_eval_budget) {
        for (0..best.items.len) |idx| {
            if (session.hit_eval_budget) break;
            try session.shrinkFaultPlanAt(best.items, idx);
        }
    }

    // Pass 5: Action payload shrinking.
    if (config.shrink_payloads and !session.hit_eval_budget) {
        for (0..best.items.len) |idx| {
            if (session.hit_eval_budget) break;
            try session.shrinkValueInPlace(Action, &best.items[idx].action, best.items);
        }
    }

    const owned = try best.toOwnedSlice(allocator);
    return .{
        .steps = owned,
        .signature = target_sig,
        .original_len = original_steps.len,
        .shrunk_len = owned.len,
        .evaluations = session.evaluations,
        .hit_eval_budget = session.hit_eval_budget,
    };
}

test "signature-locked shrinker preserves deep bug signature across 400-step two-bug trace" {
    const Action = union(enum) {
        nop: u16,
        arm_easy_bug,
        stage_a: u32,
        stage_b: u32,
        stage_c: u32,
        disarm_easy_bug,
    };

    const TwoBugOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(Action)) ?FailureSignature {
            var easy_armed = false;
            var got_a = false;
            var got_b = false;

            for (steps) |step| {
                switch (step.action) {
                    .nop => {},
                    .arm_easy_bug => {
                        easy_armed = true;
                    },
                    .disarm_easy_bug => {
                        easy_armed = false;
                    },
                    .stage_a => |v| {
                        if (v >= 10) got_a = true;
                    },
                    .stage_b => |v| {
                        if (got_a and v >= 20) got_b = true;
                    },
                    .stage_c => |v| {
                        if (easy_armed) {
                            return .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = "inv_trivial_easy_bug",
                            };
                        }
                        if (got_b and v >= 30) {
                            return .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = "inv_deep_three_stage_bug",
                            };
                        }
                    },
                }
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    var steps = try alloc.alloc(trace.TraceStep(Action), 400);
    defer alloc.free(steps);

    for (steps, 0..) |*s, i| {
        s.* = .{
            .fault_plan = .{ .mono_delta_ns = 1000 + @as(u64, @intCast(i)) },
            .action = .{ .nop = @intCast(i % 97) },
        };
    }

    // Plant an armed-and-disarmed easy bug earlier in the trace; removing
    // disarm_easy_bug alone would trigger inv_trivial_easy_bug instead of the
    // original deep bug, so the shrinker must reject those candidates.
    steps[25] = .{ .action = .arm_easy_bug };
    steps[90] = .{ .action = .{ .stage_a = 9999 } };
    steps[180] = .{ .action = .disarm_easy_bug };
    steps[240] = .{ .action = .{ .stage_b = 8888 } };
    steps[375] = .{ .action = .{ .stage_c = 7777 } };

    const expected_sig: FailureSignature = .{
        .failure_kind = .invariant_violation,
        .failed_invariant_id = "inv_deep_three_stage_bug",
    };

    var shrunk = try shrinkTrace(
        Action,
        alloc,
        steps,
        expected_sig,
        .{},
        {},
        TwoBugOracle.eval,
    );
    defer shrunk.deinit(alloc);

    try std.testing.expect(shrunk.signature.eql(expected_sig));
    try std.testing.expect(shrunk.shrunk_len <= 5);
    try std.testing.expectEqual(@as(usize, 3), shrunk.shrunk_len);
    // Payloads and clock deltas shrunk to minimal reproducing values.
    try std.testing.expectEqual(@as(u64, 0), shrunk.steps[0].fault_plan.mono_delta_ns);
    try std.testing.expectEqual(@as(u32, 10), shrunk.steps[0].action.stage_a);
    try std.testing.expectEqual(@as(u32, 20), shrunk.steps[1].action.stage_b);
    try std.testing.expectEqual(@as(u32, 30), shrunk.steps[2].action.stage_c);
}

test "shrinkTrace handles signed minInt, float budget exhaustion, and under-aligned aggregates safely" {
    const InnerStruct = struct {
        value: u32,
        flag: bool,
    };
    const UnalignedPayload = struct {
        val: u32 align(1),
        inner: InnerStruct align(1),
    };
    const EdgeAction = union(enum) {
        signed_extreme: i64,
        float_val: f64,
        unaligned: UnalignedPayload,
    };

    const EdgeOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(EdgeAction)) ?FailureSignature {
            for (steps) |s| {
                switch (s.action) {
                    .signed_extreme => |v| {
                        if (v <= -100) {
                            return .{ .failure_kind = .custom, .error_code = "neg_extreme" };
                        }
                    },
                    .float_val => |f| {
                        if (f > 5.0) {
                            return .{ .failure_kind = .custom, .error_code = "big_float" };
                        }
                    },
                    .unaligned => |u| {
                        if (u.val >= 7 and u.inner.value >= 13) {
                            return .{ .failure_kind = .custom, .error_code = "unaligned_hit" };
                        }
                    },
                }
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;

    // 1. Signed minInt(i64) + minInt(i64) wall_delta_ns must never overflow.
    const min_steps = [_]trace.TraceStep(EdgeAction){.{
        .fault_plan = .{ .wall_delta_ns = std.math.minInt(i64) },
        .action = .{ .signed_extreme = std.math.minInt(i64) },
    }};
    var shrunk_min = try shrinkTrace(EdgeAction, alloc, &min_steps, null, .{}, {}, EdgeOracle.eval);
    defer shrunk_min.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 0), shrunk_min.steps[0].fault_plan.wall_delta_ns);
    try std.testing.expectEqual(@as(i64, -100), shrunk_min.steps[0].action.signed_extreme);
    try std.testing.expect(EdgeOracle.eval({}, shrunk_min.steps).?.eql(shrunk_min.signature));

    // 2. Float shrinking with tight eval budget must restore orig and still reproduce.
    const float_steps = [_]trace.TraceStep(EdgeAction){.{
        .action = .{ .float_val = 42.5 },
    }};
    var shrunk_float = try shrinkTrace(
        EdgeAction,
        alloc,
        &float_steps,
        null,
        .{ .max_evals = 3, .shrink_fault_plans = false },
        {},
        EdgeOracle.eval,
    );
    defer shrunk_float.deinit(alloc);
    try std.testing.expect(shrunk_float.hit_eval_budget);
    try std.testing.expect(EdgeOracle.eval({}, shrunk_float.steps).?.eql(shrunk_float.signature));

    // 3. Under-aligned scalar and nested aggregate fields shrink cleanly.
    const unaligned_steps = [_]trace.TraceStep(EdgeAction){.{
        .action = .{ .unaligned = .{ .val = 999, .inner = .{ .value = 888, .flag = true } } },
    }};
    var shrunk_unaligned = try shrinkTrace(EdgeAction, alloc, &unaligned_steps, null, .{}, {}, EdgeOracle.eval);
    defer shrunk_unaligned.deinit(alloc);
    try std.testing.expectEqual(@as(u32, 7), shrunk_unaligned.steps[0].action.unaligned.val);
    try std.testing.expectEqual(@as(u32, 13), shrunk_unaligned.steps[0].action.unaligned.inner.value);
    try std.testing.expect(!shrunk_unaligned.steps[0].action.unaligned.inner.flag);
}

test "shrinkTrace rejects zero eval budget and isolates mutable-buffer oracle signatures" {
    const Action = union(enum) { a, b };
    const ScratchCtx = struct {
        buf: [16]u8 = @splat(0),
        calls: usize = 0,
    };
    const MutableOracle = struct {
        fn eval(ctx: *ScratchCtx, steps: []const trace.TraceStep(Action)) ?FailureSignature {
            ctx.calls += 1;
            const label = if (steps.len >= 2) "deep" else "easy";
            @memcpy(ctx.buf[0..label.len], label);
            return .{
                .failure_kind = .custom,
                .failed_invariant_id = ctx.buf[0..label.len],
            };
        }
    };

    const steps = [_]trace.TraceStep(Action){ .{ .action = .a }, .{ .action = .b } };
    var ctx: ScratchCtx = .{};

    // Zero eval budget must fail before calling oracle.
    try std.testing.expectError(
        error.ZeroEvalBudget,
        shrinkTrace(Action, std.testing.allocator, &steps, null, .{ .max_evals = 0 }, &ctx, MutableOracle.eval),
    );
    try std.testing.expectEqual(@as(usize, 0), ctx.calls);

    // Owned signature copy prevents candidate's "easy" overwrite from matching "deep".
    var shrunk = try shrinkTrace(Action, std.testing.allocator, &steps, null, .{}, &ctx, MutableOracle.eval);
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), shrunk.shrunk_len);
    try std.testing.expectEqualStrings("deep", shrunk.signature.failed_invariant_id);

    // Borrowed expected_signature from MutableOracle's scratch buffer is snapshotted
    // before replay: matching 2-step trace passes, 1-step trace returns SignatureMismatch.
    const borrowed_deep_ok = MutableOracle.eval(&ctx, &steps).?;
    var shrunk_expected = try shrinkTrace(
        Action,
        std.testing.allocator,
        &steps,
        borrowed_deep_ok,
        .{},
        &ctx,
        MutableOracle.eval,
    );
    defer shrunk_expected.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("deep", shrunk_expected.signature.failed_invariant_id);

    const borrowed_deep_mismatch = MutableOracle.eval(&ctx, &steps).?;
    try std.testing.expectError(
        error.SignatureMismatch,
        shrinkTrace(
            Action,
            std.testing.allocator,
            steps[0..1],
            borrowed_deep_mismatch,
            .{},
            &ctx,
            MutableOracle.eval,
        ),
    );
}

test "shrinkTrace compiles and shrinks 1-bit integer fields (aligned and packed)" {
    const PackedBits = packed struct {
        u_bit: u1,
        i_bit: i1,
        pad: u6 = 0,
    };
    const BitAction = union(enum) {
        u_one: u1,
        i_one: i1,
        packed_bits: PackedBits,
    };
    const BitOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(BitAction)) ?FailureSignature {
            for (steps) |step| {
                switch (step.action) {
                    .u_one => |v| if (v == 1) return .{ .failure_kind = .custom, .error_code = "u1_hit" },
                    .i_one => |v| if (v == -1) return .{ .failure_kind = .custom, .error_code = "i1_hit" },
                    .packed_bits => |p| if (p.u_bit == 1) return .{ .failure_kind = .custom, .error_code = "packed_u1_hit" },
                }
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const u_steps = [_]trace.TraceStep(BitAction){.{ .action = .{ .u_one = 1 } }};
    var shrunk_u = try shrinkTrace(BitAction, alloc, &u_steps, null, .{}, {}, BitOracle.eval);
    defer shrunk_u.deinit(alloc);
    try std.testing.expectEqual(@as(u1, 1), shrunk_u.steps[0].action.u_one);

    const i_steps = [_]trace.TraceStep(BitAction){.{ .action = .{ .i_one = -1 } }};
    var shrunk_i = try shrinkTrace(BitAction, alloc, &i_steps, null, .{}, {}, BitOracle.eval);
    defer shrunk_i.deinit(alloc);
    try std.testing.expectEqual(@as(i1, -1), shrunk_i.steps[0].action.i_one);

    const p_steps = [_]trace.TraceStep(BitAction){.{
        .action = .{ .packed_bits = .{ .u_bit = 1, .i_bit = -1 } },
    }};
    var shrunk_p = try shrinkTrace(BitAction, alloc, &p_steps, null, .{}, {}, BitOracle.eval);
    defer shrunk_p.deinit(alloc);
    try std.testing.expectEqual(@as(u1, 1), shrunk_p.steps[0].action.packed_bits.u_bit);
    try std.testing.expectEqual(@as(i1, 0), shrunk_p.steps[0].action.packed_bits.i_bit);
}

test "shrinkTrace rejects non-reproducing trace and mismatched expected signature" {
    const Action = union(enum) { ping: u8 };
    const Oracle = struct {
        fn neverFails(_: void, _: []const trace.TraceStep(Action)) ?FailureSignature {
            return null;
        }
        fn alwaysA(_: void, _: []const trace.TraceStep(Action)) ?FailureSignature {
            return .{ .failure_kind = .state_mismatch, .error_code = "bug_a" };
        }
    };

    const steps = [_]trace.TraceStep(Action){.{ .action = .{ .ping = 1 } }};
    try std.testing.expectError(
        error.FailureNotReproduced,
        shrinkTrace(Action, std.testing.allocator, &steps, null, .{}, {}, Oracle.neverFails),
    );
    try std.testing.expectError(
        error.SignatureMismatch,
        shrinkTrace(
            Action,
            std.testing.allocator,
            &steps,
            .{ .failure_kind = .state_mismatch, .error_code = "bug_b" },
            .{},
            {},
            Oracle.alwaysA,
        ),
    );
}
