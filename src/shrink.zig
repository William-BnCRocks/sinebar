const std = @import("std");
const env = @import("env.zig");
const trace = @import("trace.zig");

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

pub const FailureOrigin = enum(u8) {
    unspecified = 0,
    model = 1,
    sut = 2,
    runner = 3,
};

pub const FailureSignature = struct {
    failure_kind: FailureKind,
    origin: FailureOrigin = .unspecified,
    oom_injected: bool = false,
    failed_invariant_id: []const u8 = "",
    error_code: []const u8 = "",
    expected_error_code: []const u8 = "",
    exit_code: ?u32 = null,
    trigger_id: []const u8 = "",

    pub fn eql(a: FailureSignature, b: FailureSignature) bool {
        return a.eqlIgnoringTrigger(b) and std.mem.eql(u8, a.trigger_id, b.trigger_id);
    }

    pub fn eqlIgnoringTrigger(a: FailureSignature, b: FailureSignature) bool {
        return a.failure_kind == b.failure_kind and
            a.origin == b.origin and
            a.oom_injected == b.oom_injected and
            a.exit_code == b.exit_code and
            std.mem.eql(u8, a.failed_invariant_id, b.failed_invariant_id) and
            std.mem.eql(u8, a.error_code, b.error_code) and
            std.mem.eql(u8, a.expected_error_code, b.expected_error_code);
    }

    pub fn hash64(self: FailureSignature) u64 {
        var h = std.hash.Wyhash.init(0x517e_ba70_f1a1_5160);
        const header = [_]u8{
            @backingInt(self.failure_kind),
            @backingInt(self.origin),
            @intFromBool(self.oom_injected),
            @intFromBool(self.exit_code != null),
        };
        h.update(&header);
        if (self.exit_code) |code| {
            const bytes = std.mem.toBytes(std.mem.nativeToLittle(u32, code));
            h.update(&bytes);
        }
        const slices = [_][]const u8{
            self.failed_invariant_id,
            self.error_code,
            self.expected_error_code,
        };
        for (slices) |s| {
            const len_bytes = std.mem.toBytes(std.mem.nativeToLittle(u64, @as(u64, s.len)));
            h.update(&len_bytes);
            h.update(s);
        }
        if (self.trigger_id.len > 0) h.update(self.trigger_id);
        return h.final();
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
        errdefer if (exp_code.len > 0) allocator.free(exp_code);

        const trigger = if (self.trigger_id.len > 0)
            try allocator.dupe(u8, self.trigger_id)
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
            .trigger_id = trigger,
        };
    }

    pub fn deinitOwned(self: *FailureSignature, allocator: std.mem.Allocator) void {
        if (self.failed_invariant_id.len > 0) allocator.free(self.failed_invariant_id);
        if (self.error_code.len > 0) allocator.free(self.error_code);
        if (self.expected_error_code.len > 0) allocator.free(self.expected_error_code);
        if (self.trigger_id.len > 0) allocator.free(self.trigger_id);
        self.trigger_id = "";
        self.failed_invariant_id = "";
        self.error_code = "";
        self.expected_error_code = "";
    }

    pub fn writeSummary(self: FailureSignature, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("kind={s} origin={s} oom={any}", .{
            @tagName(self.failure_kind),
            @tagName(self.origin),
            self.oom_injected,
        });
        if (self.failed_invariant_id.len > 0) {
            try writer.print(" invariant={q}", .{self.failed_invariant_id});
        }
        if (self.failure_kind != .missing_expected_error and self.error_code.len > 0) {
            try writer.print(" error={q}", .{self.error_code});
        }
        if (self.expected_error_code.len > 0) {
            try writer.print(" expected_error={q}", .{self.expected_error_code});
        }
        if (self.exit_code) |code| {
            try writer.print(" exit_code={d}", .{code});
        }
        if (self.trigger_id.len > 0) {
            try writer.print(" trigger={q}", .{self.trigger_id});
        }
    }

    pub fn format(self: FailureSignature, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    pub fn writeJson(self: FailureSignature, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("{\"failure_kind\":");
        try trace.writeJsonString(writer, @tagName(self.failure_kind));
        try writer.writeAll(",\"origin\":");
        try trace.writeJsonString(writer, @tagName(self.origin));
        try writer.print(",\"oom_injected\":{any},\"failed_invariant_id\":", .{self.oom_injected});
        try trace.writeJsonString(writer, self.failed_invariant_id);
        try writer.writeAll(",\"error_code\":");
        try trace.writeJsonString(writer, self.error_code);
        try writer.writeAll(",\"expected_error_code\":");
        try trace.writeJsonString(writer, self.expected_error_code);
        try writer.writeAll(",\"exit_code\":");
        if (self.exit_code) |code| {
            try writer.print("{d}", .{code});
        } else {
            try writer.writeAll("null");
        }
        try writer.writeAll(",\"trigger_id\":");
        if (self.trigger_id.len > 0) {
            try trace.writeJsonString(writer, self.trigger_id);
        } else {
            try writer.writeAll("null");
        }
        try writer.writeByte('}');
    }

    pub fn matchesJson(self: FailureSignature, value: std.json.Value) bool {
        if (value != .object) return false;
        const obj = value.object;
        const strings = [_]struct { []const u8, []const u8 }{
            .{ "failure_kind", @tagName(self.failure_kind) },
            .{ "origin", @tagName(self.origin) },
            .{ "failed_invariant_id", self.failed_invariant_id },
            .{ "error_code", self.error_code },
            .{ "expected_error_code", self.expected_error_code },
        };
        for (strings) |entry| {
            const field = obj.get(entry[0]) orelse return false;
            if (field != .string or !std.mem.eql(u8, field.string, entry[1])) return false;
        }
        const oom = obj.get("oom_injected") orelse return false;
        if (oom != .bool or oom.bool != self.oom_injected) return false;
        const trigger = obj.get("trigger_id") orelse .null;
        const same_trigger = switch (trigger) {
            .null => self.trigger_id.len == 0,
            .string => |s| std.mem.eql(u8, s, self.trigger_id),
            else => false,
        };
        if (!same_trigger) return false;
        const exit = obj.get("exit_code") orelse return false;
        return if (self.exit_code) |code|
            exit == .integer and exit.integer == code
        else
            exit == .null;
    }
};

pub const ShrinkConfig = struct {
    max_evals: usize = 4096,
    shrink_fault_plans: bool = true,
    shrink_payloads: bool = true,
    shrink_enum_tags: bool = false,
    max_array_shrink_elems: usize = 16,
    max_scalar_shrink_steps: usize = 64,
    require_same_trigger: bool = false,
};

pub const ShrinkError = error{
    OutOfMemory,
    ZeroEvalBudget,
    FailureNotReproduced,
    SignatureMismatch,
};

pub const max_tracked_alternate_signatures: usize = 64;

pub fn ShrinkResult(comptime Action: type) type {
    return struct {
        const Self = @This();

        steps: []trace.TraceStep(Action),
        signature: FailureSignature,
        original_len: usize,
        shrunk_len: usize,
        evaluations: usize,
        rejected_other_signature: usize = 0,
        alternate_failures_seen: usize = 0,
        first_alternate_signature: ?FailureSignature = null,
        hit_eval_budget: bool,
        search_truncated: bool = false,
        original_trigger_id: []const u8 = "",
        trigger_changed: bool = false,

        pub fn isMinimal(self: Self) bool {
            return !self.hit_eval_budget and !self.search_truncated;
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            self.steps = &.{};
            self.signature.deinitOwned(allocator);
            if (self.original_trigger_id.len > 0) allocator.free(self.original_trigger_id);
            self.original_trigger_id = "";
            if (self.first_alternate_signature) |*alt| {
                alt.deinitOwned(allocator);
                self.first_alternate_signature = null;
            }
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("original_len={d} shrunk_len={d} evaluations={d} rejected_other_signature={d} alternate_failures_seen={d} hit_eval_budget={any} signature=({f})", .{
                self.original_len,
                self.shrunk_len,
                self.evaluations,
                self.rejected_other_signature,
                self.alternate_failures_seen,
                self.hit_eval_budget,
                self.signature,
            });
            if (self.first_alternate_signature) |alt| {
                try writer.print(" first_alternate=({f})", .{alt});
            }
            if (self.trigger_changed) {
                try writer.print(" warning=trigger_changed original_trigger={q} shrunk_trigger={q}", .{
                    self.original_trigger_id,
                    self.signature.trigger_id,
                });
            }
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "{{\"original_len\":{d},\"shrunk_len\":{d},\"evaluations\":{d},\"rejected_other_signature\":{d},\"alternate_failures_seen\":{d},\"hit_eval_budget\":{any},\"signature\":",
                .{
                    self.original_len,
                    self.shrunk_len,
                    self.evaluations,
                    self.rejected_other_signature,
                    self.alternate_failures_seen,
                    self.hit_eval_budget,
                },
            );
            try self.signature.writeJson(writer);
            try writer.writeAll(",\"first_alternate_signature\":");
            if (self.first_alternate_signature) |alt| {
                try alt.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.print(",\"trigger_changed\":{any},\"original_trigger_id\":", .{self.trigger_changed});
            if (self.original_trigger_id.len > 0) {
                try trace.writeJsonString(writer, self.original_trigger_id);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"trace\":");
            try trace.writeTraceJson(Action, writer, self.steps);
            try writer.writeByte('}');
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

fn defaultMinimalValue(comptime T: type) ?T {
    return switch (@typeInfo(T)) {
        .void => {},
        .bool => false,
        .int => 0,
        .float => 0.0,
        .optional => @as(T, null),
        .@"enum" => |e| blk: {
            if (e.field_names.len == 0) break :blk null;
            break :blk @field(T, e.field_names[0]);
        },
        .array => |arr| blk: {
            if (arr.len == 0) break :blk .{};
            const elem = defaultMinimalValue(arr.child) orelse break :blk null;
            break :blk @as(T, @splat(elem));
        },
        .@"struct" => |st| blk: {
            var out: T = undefined;
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                @field(out, fname) = defaultMinimalValue(FieldT) orelse break :blk null;
            }
            break :blk out;
        },
        .@"union" => |u| blk: {
            if (u.tag_type == null or u.field_names.len == 0) break :blk null;
            inline for (u.field_names, u.field_types) |fname, FieldT| {
                if (defaultMinimalValue(FieldT)) |v| {
                    break :blk @unionInit(T, fname, v);
                }
            }
            break :blk null;
        },
        else => null,
    };
}

fn floatIsStrictlySimpler(comptime T: type, cand: T, orig: T) bool {
    if (!std.math.isFinite(orig)) return true;
    const abs_cand = @abs(cand);
    const abs_orig = @abs(orig);
    if (abs_cand < abs_orig) return true;
    if (abs_cand > abs_orig) return false;
    return !std.math.signbit(cand) and std.math.signbit(orig);
}

fn ShrinkSession(comptime Action: type, comptime Context: type, comptime oracle: anytype) type {
    return struct {
        const Self = @This();
        const Step = trace.TraceStep(Action);

        allocator: std.mem.Allocator,
        context: Context,
        target: FailureSignature,
        config: ShrinkConfig,
        evaluations: usize = 0,
        matched_count: usize = 0,
        rejected_other_signature: usize = 0,
        alternate_failures_seen: usize = 0,
        first_alternate_signature: ?FailureSignature = null,
        seen_alts: [max_tracked_alternate_signatures]FailureSignature = undefined,
        seen_alt_hashes: [max_tracked_alternate_signatures]u64 = undefined,
        seen_alt_len: usize = 0,
        hit_eval_budget: bool = false,
        search_truncated: bool = false,
        accepted_trigger: []const u8 = "",

        fn acceptTrigger(self: *Self, trigger_id: []const u8) error{OutOfMemory}!void {
            if (std.mem.eql(u8, trigger_id, self.accepted_trigger)) return;
            const copy: []const u8 = if (trigger_id.len > 0) try self.allocator.dupe(u8, trigger_id) else "";
            self.deinitAcceptedTrigger();
            self.accepted_trigger = copy;
        }

        fn deinitAcceptedTrigger(self: *Self) void {
            if (self.accepted_trigger.len > 0) self.allocator.free(self.accepted_trigger);
            self.accepted_trigger = "";
        }

        fn deinitTrackedAlternates(self: *Self, keep_first: bool) void {
            const start: usize = if (keep_first and self.seen_alt_len > 0) 1 else 0;
            for (self.seen_alts[start..self.seen_alt_len]) |*alt| {
                alt.deinitOwned(self.allocator);
            }
            if (!keep_first) {
                self.first_alternate_signature = null;
                self.seen_alt_len = 0;
            } else if (self.seen_alt_len > 1) {
                self.seen_alt_len = 1;
            }
        }

        fn recordAlternate(self: *Self, sig: FailureSignature) error{OutOfMemory}!void {
            self.rejected_other_signature += 1;
            const h = sig.hash64();
            for (self.seen_alt_hashes[0..self.seen_alt_len], self.seen_alts[0..self.seen_alt_len]) |seen_hash, seen_sig| {
                if (seen_hash == h and sig.eql(seen_sig)) return;
            }
            if (self.seen_alt_len < self.seen_alts.len) {
                const owned_sig = try sig.dupe(self.allocator);
                self.seen_alts[self.seen_alt_len] = owned_sig;
                self.seen_alt_hashes[self.seen_alt_len] = h;
                if (self.seen_alt_len == 0) {
                    self.first_alternate_signature = owned_sig;
                }
                self.seen_alt_len += 1;
                self.alternate_failures_seen += 1;
            }
        }

        fn isMinimalValue(comptime T: type, a: T, b: T) bool {
            return switch (@typeInfo(T)) {
                .float => a == b and std.math.signbit(a) == std.math.signbit(b),
                .array => |arr| blk: {
                    for (a, b) |ax, bx| {
                        if (!isMinimalValue(arr.child, ax, bx)) break :blk false;
                    }
                    break :blk true;
                },
                .@"struct" => |st| blk: {
                    inline for (st.field_names, st.field_types) |fname, FieldT| {
                        if (!isMinimalValue(FieldT, @field(a, fname), @field(b, fname))) break :blk false;
                    }
                    break :blk true;
                },
                .@"union" => |u| blk: {
                    if (u.tag_type == null) break :blk std.meta.eql(a, b);
                    if (std.meta.activeTag(a) != std.meta.activeTag(b)) break :blk false;
                    break :blk switch (a) {
                        inline else => |payload, tag| isMinimalValue(@TypeOf(payload), payload, @field(b, @tagName(tag))),
                    };
                },
                .optional => |opt| blk: {
                    const av = a orelse break :blk b == null;
                    const bv = b orelse break :blk false;
                    break :blk isMinimalValue(opt.child, av, bv);
                },
                else => std.meta.eql(a, b),
            };
        }

        fn noteUnsearchedElements(self: *Self, comptime Child: type, unsearched: []const Child) void {
            for (unsearched) |elem| {
                if (comptime defaultMinimalValue(Child)) |minimal| {
                    if (isMinimalValue(Child, elem, minimal)) continue;
                }
                self.search_truncated = true;
                return;
            }
        }

        fn noteUnfinishedBisection(self: *Self, comptime T: type, lo: T, hi: T) void {
            const U = @Int(.unsigned, @typeInfo(T).int.bits);
            const gap: U = if (hi > lo) @bitCast(hi -% lo) else @bitCast(lo -% hi);
            if (gap > 1) self.search_truncated = true;
        }

        fn matches(self: *Self, steps: []const Step) anyerror!bool {
            if (self.evaluations >= self.config.max_evals) {
                self.hit_eval_budget = true;
                return false;
            }
            self.evaluations += 1;
            const sig_opt = try invokeOracle(Action, self.context, oracle, steps);
            if (sig_opt) |sig| {
                const same = if (self.config.require_same_trigger)
                    sig.eql(self.target)
                else
                    sig.eqlIgnoringTrigger(self.target);
                if (same) {
                    try self.acceptTrigger(sig.trigger_id);
                    self.matched_count += 1;
                    return true;
                }
                try self.recordAlternate(sig);
                return false;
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
            self.noteUnfinishedBisection(T, lo, hi);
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
            self.noteUnfinishedBisection(T, lo, hi);
            ptr.* = hi;
        }

        fn shrinkFloatInPlace(self: *Self, comptime T: type, ptr: *T, trace_steps: []Step) anyerror!void {
            if (self.hit_eval_budget) return;
            const orig = ptr.*;
            if (orig == 0.0 and !std.math.signbit(orig)) return;

            const simple_candidates = [_]T{ 0.0, 1.0, -1.0 };
            for (simple_candidates) |cand| {
                if (self.hit_eval_budget) break;
                if (!floatIsStrictlySimpler(T, cand, orig)) continue;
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
            if (iter == self.config.max_scalar_shrink_steps) self.search_truncated = true;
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
                .void => {},
                .@"enum" => |e| {
                    if (!self.config.shrink_enum_tags) return;
                    const orig = Accessor.read(container_ctx);
                    inline for (e.field_names) |fname| {
                        if (self.hit_eval_budget) return;
                        const cand: FieldT = @field(FieldT, fname);
                        if (cand == orig) return;
                        Accessor.write(container_ctx, cand);
                        if (try self.matches(trace_steps)) return;
                        Accessor.write(container_ctx, orig);
                    }
                },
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
                    self.noteUnfinishedBisection(FieldT, lo, hi);
                    Accessor.write(container_ctx, hi);
                },
                .float => {
                    const orig = Accessor.read(container_ctx);
                    if (orig == 0.0 and !std.math.signbit(orig)) return;
                    const simple_candidates = [_]FieldT{ 0.0, 1.0, -1.0 };
                    for (simple_candidates) |cand| {
                        if (self.hit_eval_budget) break;
                        if (!floatIsStrictlySimpler(FieldT, cand, orig)) continue;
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
                    if (iter == self.config.max_scalar_shrink_steps) self.search_truncated = true;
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
                    const current = Accessor.read(container_ctx);
                    self.noteUnsearchedElements(arr.child, current[limit..]);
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
                    if (self.config.shrink_enum_tags) {
                        const orig = Accessor.read(container_ctx);
                        const orig_tag = std.meta.activeTag(orig);
                        inline for (u.field_names, u.field_types) |fname, SubT| {
                            if (self.hit_eval_budget) return;
                            const cand_tag = @field(u.tag_type.?, fname);
                            if (cand_tag == orig_tag) break;
                            if (comptime defaultMinimalValue(SubT)) |min_payload| {
                                Accessor.write(container_ctx, @unionInit(FieldT, fname, min_payload));
                                if (try self.matches(trace_steps)) break;
                                Accessor.write(container_ctx, orig);
                            }
                        }
                    }
                    if (self.hit_eval_budget) return;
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
                .void => {},
                .@"enum" => |e| {
                    if (!self.config.shrink_enum_tags) return;
                    const orig = ptr.*;
                    inline for (e.field_names) |fname| {
                        if (self.hit_eval_budget) return;
                        const cand: T = @field(T, fname);
                        if (cand == orig) return;
                        ptr.* = cand;
                        if (try self.matches(trace_steps)) return;
                        ptr.* = orig;
                    }
                },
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
                    self.noteUnsearchedElements(arr.child, ptr.*[limit..]);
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
                    if (self.config.shrink_enum_tags) {
                        const orig = ptr.*;
                        const orig_tag = std.meta.activeTag(orig);
                        inline for (u.field_names, u.field_types) |fname, SubT| {
                            if (self.hit_eval_budget) return;
                            const cand_tag = @field(u.tag_type.?, fname);
                            if (cand_tag == orig_tag) break;
                            if (comptime defaultMinimalValue(SubT)) |min_payload| {
                                ptr.* = @unionInit(T, fname, min_payload);
                                if (try self.matches(trace_steps)) break;
                                ptr.* = orig;
                            }
                        }
                    }
                    if (self.hit_eval_budget) return;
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

            try self.shrinkUnsignedInPlace(u64, &trace_steps[idx].fault_plan.mono_delta_ns, trace_steps);
            if (self.hit_eval_budget) return;

            try self.shrinkSignedInPlace(i64, &trace_steps[idx].fault_plan.wall_delta_ns, trace_steps);
            if (self.hit_eval_budget) return;

            if (trace_steps[idx].fault_plan.oomIndex() != null) {
                const saved = trace_steps[idx].fault_plan.oom_on_nth_alloc;
                trace_steps[idx].fault_plan.oom_on_nth_alloc = env.StepFaultPlan.no_oom;
                if (!(try self.matches(trace_steps))) {
                    trace_steps[idx].fault_plan.oom_on_nth_alloc = saved;
                }
            }
            if (self.hit_eval_budget) return;

            if (trace_steps[idx].fault_plan.streamKind() != .none) {
                const saved_kind = trace_steps[idx].fault_plan.stream_fault_kind;
                const saved_ch = trace_steps[idx].fault_plan.stream_channel;
                const saved_op = trace_steps[idx].fault_plan.stream_target_op;
                const saved_max = trace_steps[idx].fault_plan.stream_max_bytes;
                trace_steps[idx].fault_plan.stream_fault_kind = @backingInt(env.StreamFaultKind.none);
                trace_steps[idx].fault_plan.stream_channel = @backingInt(env.StreamChannel.any);
                trace_steps[idx].fault_plan.stream_target_op = 0;
                trace_steps[idx].fault_plan.stream_max_bytes = std.math.maxInt(u32);
                if (!(try self.matches(trace_steps))) {
                    trace_steps[idx].fault_plan.stream_fault_kind = saved_kind;
                    trace_steps[idx].fault_plan.stream_channel = saved_ch;
                    trace_steps[idx].fault_plan.stream_target_op = saved_op;
                    trace_steps[idx].fault_plan.stream_max_bytes = saved_max;
                }
            }
            if (self.hit_eval_budget) return;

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

    var expected_owned: ?FailureSignature = if (expected_signature) |exp|
        try exp.dupe(allocator)
    else
        null;
    defer if (expected_owned) |*exp| exp.deinitOwned(allocator);

    const Step = trace.TraceStep(Action);
    const initial_sig_opt = try invokeOracle(Action, context, oracle, original_steps);
    const raw_target_sig = initial_sig_opt orelse return error.FailureNotReproduced;
    if (expected_owned) |exp| {
        const same = if (exp.trigger_id.len > 0)
            raw_target_sig.eql(exp)
        else
            raw_target_sig.eqlIgnoringTrigger(exp);
        if (!same) return error.SignatureMismatch;
    }

    var target_sig = try raw_target_sig.dupe(allocator);
    errdefer target_sig.deinitOwned(allocator);

    var session = ShrinkSession(Action, @TypeOf(context), oracle){
        .allocator = allocator,
        .context = context,
        .target = target_sig,
        .config = config,
        .evaluations = 1,
        .hit_eval_budget = false,
    };
    errdefer session.deinitAcceptedTrigger();
    try session.acceptTrigger(target_sig.trigger_id);
    errdefer session.deinitTrackedAlternates(false);
    defer session.deinitTrackedAlternates(true);

    var best: std.ArrayList(Step) = .empty;
    defer best.deinit(allocator);
    try best.appendSlice(allocator, original_steps);

    var candidate: std.ArrayList(Step) = .empty;
    defer candidate.deinit(allocator);
    try candidate.ensureTotalCapacity(allocator, original_steps.len);

    while (!session.hit_eval_budget) {
        const len_before_round = best.items.len;
        session.search_truncated = false;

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

        if (best.items.len > 1 and !session.hit_eval_budget) {
            var n: usize = 2;
            while (best.items.len > 1 and !session.hit_eval_budget) {
                const len = best.items.len;
                if (n > len) n = len;
                var reduced = false;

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

        while (best.items.len > 1 and !session.hit_eval_budget) {
            var any_removed = false;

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

        const matches_before_simplify = session.matched_count;

        if (config.shrink_fault_plans and !session.hit_eval_budget) {
            for (0..best.items.len) |idx| {
                if (session.hit_eval_budget) break;
                try session.shrinkFaultPlanAt(best.items, idx);
            }
        }

        if (config.shrink_payloads and !session.hit_eval_budget) {
            for (0..best.items.len) |idx| {
                if (session.hit_eval_budget) break;
                try session.shrinkValueInPlace(Action, &best.items[idx].action, best.items);
            }
        }

        if (best.items.len == len_before_round and session.matched_count == matches_before_simplify) break;
    }

    const owned = try best.toOwnedSlice(allocator);
    const original_trigger_id = target_sig.trigger_id;
    const trigger_changed = !std.mem.eql(u8, original_trigger_id, session.accepted_trigger);
    target_sig.trigger_id = session.accepted_trigger;
    return .{
        .steps = owned,
        .signature = target_sig,
        .original_len = original_steps.len,
        .shrunk_len = owned.len,
        .evaluations = session.evaluations,
        .rejected_other_signature = session.rejected_other_signature,
        .alternate_failures_seen = session.alternate_failures_seen,
        .first_alternate_signature = session.first_alternate_signature,
        .hit_eval_budget = session.hit_eval_budget,
        .search_truncated = session.search_truncated,
        .original_trigger_id = original_trigger_id,
        .trigger_changed = trigger_changed,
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

    const min_steps = [_]trace.TraceStep(EdgeAction){.{
        .fault_plan = .{ .wall_delta_ns = std.math.minInt(i64) },
        .action = .{ .signed_extreme = std.math.minInt(i64) },
    }};
    var shrunk_min = try shrinkTrace(EdgeAction, alloc, &min_steps, null, .{}, {}, EdgeOracle.eval);
    defer shrunk_min.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 0), shrunk_min.steps[0].fault_plan.wall_delta_ns);
    try std.testing.expectEqual(@as(i64, -100), shrunk_min.steps[0].action.signed_extreme);
    try std.testing.expect(EdgeOracle.eval({}, shrunk_min.steps).?.eql(shrunk_min.signature));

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

    try std.testing.expectError(
        error.ZeroEvalBudget,
        shrinkTrace(Action, std.testing.allocator, &steps, null, .{ .max_evals = 0 }, &ctx, MutableOracle.eval),
    );
    try std.testing.expectEqual(@as(usize, 0), ctx.calls);

    var shrunk = try shrinkTrace(Action, std.testing.allocator, &steps, null, .{}, &ctx, MutableOracle.eval);
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), shrunk.shrunk_len);
    try std.testing.expectEqualStrings("deep", shrunk.signature.failed_invariant_id);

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

test "shrinkTrace iterates step-removal and payload simplification to a fixpoint" {
    const FixpointAction = union(enum) {
        arm: u32,
        guard,
        trigger,
    };
    const FixpointOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(FixpointAction)) ?FailureSignature {
            var armed_val: u32 = 0;
            var guarded = false;
            for (steps) |step| {
                switch (step.action) {
                    .arm => |v| armed_val = v,
                    .guard => guarded = true,
                    .trigger => {
                        if (armed_val == 5 or (armed_val >= 10 and guarded)) {
                            return .{ .failure_kind = .invariant_violation, .failed_invariant_id = "inv_fixpoint" };
                        }
                    },
                }
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const steps = [_]trace.TraceStep(FixpointAction){
        .{ .action = .{ .arm = 10 } },
        .{ .action = .guard },
        .{ .action = .trigger },
    };

    var shrunk = try shrinkTrace(FixpointAction, alloc, &steps, null, .{}, {}, FixpointOracle.eval);
    defer shrunk.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 2), shrunk.shrunk_len);
    try std.testing.expectEqual(FixpointAction{ .arm = 5 }, shrunk.steps[0].action);
    try std.testing.expectEqual(FixpointAction.trigger, shrunk.steps[1].action);
}

test "shrinkTrace counts rejected_other_signature and supports opt-in enum and union tag shrinking" {
    const Kind = enum(u2) { alpha, beta, gamma };
    const PackedEnum = packed struct {
        kind: Kind,
        pad: u6 = 0,
    };
    const TagAction = union(enum) {
        noop,
        other_bug,
        packed_kind: PackedEnum,
        tagged: struct { kind: Kind, value: u16 },
    };

    const TagOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(TagAction)) ?FailureSignature {
            var has_other = false;
            var has_target = false;
            for (steps) |step| {
                switch (step.action) {
                    .noop => {},
                    .other_bug => has_other = true,
                    .packed_kind => |p| {
                        if (p.kind == .beta or p.kind == .gamma) has_target = true;
                    },
                    .tagged => |t| {
                        if (t.kind == .alpha or t.kind == .gamma) has_target = true;
                    },
                }
            }
            if (has_target) {
                return .{ .failure_kind = .invariant_violation, .failed_invariant_id = "inv_target" };
            }
            if (has_other) {
                return .{ .failure_kind = .invariant_violation, .failed_invariant_id = "inv_other" };
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const steps = [_]trace.TraceStep(TagAction){
        .{ .action = .other_bug },
        .{ .action = .{ .tagged = .{ .kind = .gamma, .value = 99 } } },
    };

    var shrunk_default = try shrinkTrace(TagAction, alloc, &steps, null, .{}, {}, TagOracle.eval);
    defer shrunk_default.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), shrunk_default.shrunk_len);
    try std.testing.expect(shrunk_default.rejected_other_signature >= 1);
    try std.testing.expectEqual(Kind.gamma, shrunk_default.steps[0].action.tagged.kind);
    try std.testing.expectEqual(@as(u16, 0), shrunk_default.steps[0].action.tagged.value);

    var shrunk_enum = try shrinkTrace(
        TagAction,
        alloc,
        &steps,
        null,
        .{ .shrink_enum_tags = true },
        {},
        TagOracle.eval,
    );
    defer shrunk_enum.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), shrunk_enum.shrunk_len);
    try std.testing.expectEqual(Kind.alpha, shrunk_enum.steps[0].action.tagged.kind);
    try std.testing.expectEqual(@as(u16, 0), shrunk_enum.steps[0].action.tagged.value);

    const packed_steps = [_]trace.TraceStep(TagAction){
        .{ .action = .{ .packed_kind = .{ .kind = .gamma } } },
    };
    var shrunk_packed = try shrinkTrace(
        TagAction,
        alloc,
        &packed_steps,
        null,
        .{ .shrink_enum_tags = true },
        {},
        TagOracle.eval,
    );
    defer shrunk_packed.deinit(alloc);
    try std.testing.expectEqual(Kind.beta, shrunk_packed.steps[0].action.packed_kind.kind);

    const UnionAction = union(enum) {
        cheap,
        expensive: u32,
    };
    const UnionOracle = struct {
        fn eval(_: void, usteps: []const trace.TraceStep(UnionAction)) ?FailureSignature {
            if (usteps.len > 0) {
                return .{ .failure_kind = .custom, .error_code = "any_step" };
            }
            return null;
        }
    };
    const u_steps = [_]trace.TraceStep(UnionAction){.{ .action = .{ .expensive = 123 } }};
    var shrunk_union = try shrinkTrace(
        UnionAction,
        alloc,
        &u_steps,
        null,
        .{ .shrink_enum_tags = true },
        {},
        UnionOracle.eval,
    );
    defer shrunk_union.deinit(alloc);
    try std.testing.expectEqual(UnionAction.cheap, shrunk_union.steps[0].action);
}

test "shrinkTrace fixpoint terminates without float oscillation" {
    const FloatAction = struct { value: f64 };

    const AbsAtLeastOneOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(FloatAction)) ?FailureSignature {
            for (steps) |step| {
                if (@abs(step.action.value) >= 1.0) {
                    return .{ .failure_kind = .invariant_violation, .failed_invariant_id = "inv_abs_ge_1" };
                }
            }
            return null;
        }
    };

    const ThresholdOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(FloatAction)) ?FailureSignature {
            for (steps) |step| {
                if (step.action.value > 0.2) {
                    return .{ .failure_kind = .invariant_violation, .failed_invariant_id = "inv_gt_02" };
                }
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;

    const neg_steps = [_]trace.TraceStep(FloatAction){.{ .action = .{ .value = -10.0 } }};
    var shrunk_abs = try shrinkTrace(FloatAction, alloc, &neg_steps, null, .{ .max_evals = 200 }, {}, AbsAtLeastOneOracle.eval);
    defer shrunk_abs.deinit(alloc);
    try std.testing.expect(!shrunk_abs.hit_eval_budget);
    try std.testing.expectEqual(@as(f64, 1.0), shrunk_abs.steps[0].action.value);

    const pos_steps = [_]trace.TraceStep(FloatAction){.{ .action = .{ .value = 10.0 } }};
    var shrunk_th = try shrinkTrace(FloatAction, alloc, &pos_steps, null, .{ .max_evals = 200 }, {}, ThresholdOracle.eval);
    defer shrunk_th.deinit(alloc);
    try std.testing.expect(!shrunk_th.hit_eval_budget);
    try std.testing.expectEqual(@as(f64, 0.25), shrunk_th.steps[0].action.value);
}

test "shrinkTrace compiles and shrinks tagged unions with large array variants" {
    const OptStruct = struct {
        label: ?u8,
        arr: [4:null]?u8,
    };
    const BigUnion = union(enum) {
        opt_variant: OptStruct,
        small: u8,
        big: [1024]u8,
    };
    const BigOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(BigUnion)) ?FailureSignature {
            if (steps.len > 0) {
                return .{ .failure_kind = .custom, .error_code = "big_union" };
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const steps = [_]trace.TraceStep(BigUnion){.{ .action = .{ .big = @splat(7) } }};

    var shrunk_default = try shrinkTrace(BigUnion, alloc, &steps, null, .{ .max_evals = 64 }, {}, BigOracle.eval);
    defer shrunk_default.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), shrunk_default.shrunk_len);
    try std.testing.expectEqual(std.meta.Tag(BigUnion).big, std.meta.activeTag(shrunk_default.steps[0].action));

    var shrunk_tags = try shrinkTrace(BigUnion, alloc, &steps, null, .{ .shrink_enum_tags = true, .max_evals = 64 }, {}, BigOracle.eval);
    defer shrunk_tags.deinit(alloc);
    try std.testing.expectEqual(
        BigUnion{ .opt_variant = .{ .label = null, .arr = @as([4:null]?u8, @splat(null)) } },
        shrunk_tags.steps[0].action,
    );
}

test "shrinkTrace fixpoint repeats step removal to convergence" {
    const CharOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(u8)) ?FailureSignature {
            var buf: [6]u8 = undefined;
            if (steps.len > buf.len) return null;
            for (steps, 0..) |step, i| buf[i] = step.action;
            const word = buf[0..steps.len];
            if (std.mem.eql(u8, word, "abcdef") or
                std.mem.eql(u8, word, "abcdf") or
                std.mem.eql(u8, word, "ab"))
            {
                return .{ .failure_kind = .custom, .error_code = "removal_fixpoint" };
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const steps = [_]trace.TraceStep(u8){
        .{ .action = 'a' },
        .{ .action = 'b' },
        .{ .action = 'c' },
        .{ .action = 'd' },
        .{ .action = 'e' },
        .{ .action = 'f' },
    };

    var shrunk = try shrinkTrace(
        u8,
        alloc,
        &steps,
        null,
        .{ .shrink_fault_plans = false, .shrink_payloads = false, .max_evals = 256 },
        {},
        CharOracle.eval,
    );
    defer shrunk.deinit(alloc);

    try std.testing.expect(!shrunk.hit_eval_budget);
    try std.testing.expectEqual(@as(usize, 2), shrunk.shrunk_len);
    try std.testing.expectEqual(@as(u8, 'a'), shrunk.steps[0].action);
    try std.testing.expectEqual(@as(u8, 'b'), shrunk.steps[1].action);
}

test "shrinkTrace max_scalar_shrink_steps is per-pass and bounded by max_evals" {
    const NonZeroOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(u8)) ?FailureSignature {
            if (steps.len > 0 and steps[0].action != 0) {
                return .{ .failure_kind = .custom, .error_code = "nonzero" };
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const steps = [_]trace.TraceStep(u8){.{ .action = 255 }};

    var full = try shrinkTrace(
        u8,
        alloc,
        &steps,
        null,
        .{ .shrink_fault_plans = false, .max_scalar_shrink_steps = 1, .max_evals = 200 },
        {},
        NonZeroOracle.eval,
    );
    defer full.deinit(alloc);
    try std.testing.expect(!full.hit_eval_budget);
    try std.testing.expectEqual(@as(u8, 1), full.steps[0].action);

    var capped = try shrinkTrace(
        u8,
        alloc,
        &steps,
        null,
        .{ .shrink_fault_plans = false, .max_scalar_shrink_steps = 1, .max_evals = 10 },
        {},
        NonZeroOracle.eval,
    );
    defer capped.deinit(alloc);
    try std.testing.expect(capped.hit_eval_budget);
    try std.testing.expectEqual(@as(usize, 10), capped.evaluations);
    try std.testing.expect(capped.steps[0].action > 0 and capped.steps[0].action < 255);
}

test "shrinkTrace rolls back rejected and budget-exhausted union tag shrinks (aligned and align(1))" {
    const TagUnion = union(enum) {
        cheap,
        mid: u16,
        expensive: u32,
    };
    const UnalignedWrap = struct {
        pad: u8,
        u: TagUnion align(1),
    };

    const AlignedOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(TagUnion)) ?FailureSignature {
            if (steps.len == 0) return null;
            return switch (steps[0].action) {
                .cheap => .{ .failure_kind = .custom, .error_code = "other_sig" },
                .mid => null,
                .expensive => |v| if (v >= 100)
                    .{ .failure_kind = .custom, .error_code = "target_sig" }
                else
                    null,
            };
        }
    };

    const UnalignedOracle = struct {
        fn eval(_: void, steps: []const trace.TraceStep(UnalignedWrap)) ?FailureSignature {
            if (steps.len == 0) return null;
            return switch (steps[0].action.u) {
                .cheap => .{ .failure_kind = .custom, .error_code = "other_sig" },
                .mid => null,
                .expensive => |v| if (v >= 100)
                    .{ .failure_kind = .custom, .error_code = "target_sig" }
                else
                    null,
            };
        }
    };

    const alloc = std.testing.allocator;

    const a_steps = [_]trace.TraceStep(TagUnion){.{ .action = .{ .expensive = 123 } }};
    var a_shrunk = try shrinkTrace(
        TagUnion,
        alloc,
        &a_steps,
        null,
        .{ .shrink_fault_plans = false, .shrink_enum_tags = true, .max_evals = 128 },
        {},
        AlignedOracle.eval,
    );
    defer a_shrunk.deinit(alloc);
    try std.testing.expectEqual(TagUnion{ .expensive = 100 }, a_shrunk.steps[0].action);
    try std.testing.expect(a_shrunk.rejected_other_signature >= 1);

    var a_capped = try shrinkTrace(
        TagUnion,
        alloc,
        &a_steps,
        null,
        .{ .shrink_fault_plans = false, .shrink_enum_tags = true, .max_evals = 3 },
        {},
        AlignedOracle.eval,
    );
    defer a_capped.deinit(alloc);
    try std.testing.expect(a_capped.hit_eval_budget);
    try std.testing.expectEqual(TagUnion{ .expensive = 123 }, a_capped.steps[0].action);

    const u_steps = [_]trace.TraceStep(UnalignedWrap){.{ .action = .{ .pad = 7, .u = .{ .expensive = 123 } } }};
    var u_shrunk = try shrinkTrace(
        UnalignedWrap,
        alloc,
        &u_steps,
        null,
        .{ .shrink_fault_plans = false, .shrink_enum_tags = true, .max_evals = 128 },
        {},
        UnalignedOracle.eval,
    );
    defer u_shrunk.deinit(alloc);
    try std.testing.expectEqual(@as(u8, 0), u_shrunk.steps[0].action.pad);
    try std.testing.expectEqual(TagUnion{ .expensive = 100 }, u_shrunk.steps[0].action.u);
    try std.testing.expect(u_shrunk.rejected_other_signature >= 1);

    const u_steps_zero_pad = [_]trace.TraceStep(UnalignedWrap){.{ .action = .{ .pad = 0, .u = .{ .expensive = 123 } } }};
    var u_capped = try shrinkTrace(
        UnalignedWrap,
        alloc,
        &u_steps_zero_pad,
        null,
        .{ .shrink_fault_plans = false, .shrink_enum_tags = true, .max_evals = 3 },
        {},
        UnalignedOracle.eval,
    );
    defer u_capped.deinit(alloc);
    try std.testing.expect(u_capped.hit_eval_budget);
    try std.testing.expectEqual(TagUnion{ .expensive = 123 }, u_capped.steps[0].action.u);
}

test "shrinkTrace property audit: randomized multi-bug traces preserve signature, budget, minima, and fixpoint idempotence" {
    const MetaKind = enum(u2) { low = 0, mid = 1, high = 2 };
    const UnalignedPair = struct {
        flag: bool,
        val: u16 align(1),
    };
    const MetaAction = union(enum) {
        arm_decoy: u8,
        disarm_decoy,
        set_u1: u1,
        set_i1: i1,
        set_enum: MetaKind,
        set_unaligned: UnalignedPair,
        set_float: f64,
        trigger_fast,
        trigger,
    };

    const MetaRule = struct {
        req_u1: bool,
        req_enum: MetaKind,
        min_unaligned: u16,
        min_float: f64,
        require_oom: bool,
        require_stream_fault: bool,
        require_disk_fault: bool,
        eval_calls: usize = 0,

        fn eval(rule: *@This(), steps: []const trace.TraceStep(MetaAction)) ?FailureSignature {
            rule.eval_calls += 1;
            var saw_arm = false;
            var decoy_armed = false;
            var got_u1 = false;
            var got_enum = false;
            var got_unaligned = false;
            var got_float = false;
            var saw_oom = false;
            var saw_stream_fault = false;
            var saw_disk_fault = false;

            for (steps) |step| {
                if (step.fault_plan.oomIndex() != null) saw_oom = true;
                if (step.fault_plan.streamKind() != .none) saw_stream_fault = true;
                if (step.fault_plan.diskKind() != .none) saw_disk_fault = true;
                switch (step.action) {
                    .arm_decoy => {
                        saw_arm = true;
                        decoy_armed = true;
                    },
                    .disarm_decoy => decoy_armed = false,
                    .set_u1 => |v| {
                        if (v == 1) got_u1 = true;
                    },
                    .set_i1 => {},
                    .set_enum => |k| {
                        if (@backingInt(k) >= @backingInt(rule.req_enum)) got_enum = true;
                    },
                    .set_unaligned => |pair| {
                        if (pair.val >= rule.min_unaligned) got_unaligned = true;
                    },
                    .set_float => |f| {
                        if (std.math.isFinite(f) and @abs(f) >= rule.min_float) got_float = true;
                    },
                    .trigger_fast, .trigger => {
                        if (decoy_armed) {
                            return .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = "inv_meta_decoy",
                                .error_code = "decoy_detail",
                            };
                        }
                        if (saw_arm and
                            (!rule.req_u1 or got_u1) and
                            got_enum and
                            got_unaligned and
                            got_float and
                            (!rule.require_oom or saw_oom) and
                            (!rule.require_stream_fault or saw_stream_fault) and
                            (!rule.require_disk_fault or saw_disk_fault))
                        {
                            return .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = "inv_meta_target",
                                .error_code = "meta_detail",
                                .expected_error_code = "expected_meta",
                            };
                        }
                    },
                }
            }
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const is_deep = @import("sinebar_audit_options").audit_profile == .deep;
    const num_seeds: usize = if (is_deep) 512 else 64;
    const eval_budgets = [_]usize{ 1, 2, 3, 8, 32, 4096 };
    const scalar_caps = [_]usize{ 1, 4, 64 };
    const float_thresholds = [_]f64{ 1.0, 2.0, 4.0, 8.0, 16.0 };

    var funded_runs: usize = 0;
    var funded_tag_shrink_runs: usize = 0;
    var funded_oom_runs: usize = 0;
    var funded_stream_fault_runs: usize = 0;
    var funded_disk_fault_runs: usize = 0;
    var funded_decoy_rejections: usize = 0;
    var funded_union_downgrades: usize = 0;

    var seed_idx: usize = 0;
    while (seed_idx < num_seeds) : (seed_idx += 1) {
        var prng = std.Random.DefaultPrng.init(0x51a3_b007_0000_0000 ^ @as(u64, @intCast(seed_idx)));
        const rand = prng.random();

        const explicit_funded = seed_idx < 16;
        var rule = MetaRule{
            .req_u1 = rand.boolean(),
            .req_enum = switch (rand.intRangeAtMost(u2, 0, 2)) {
                0 => .low,
                1 => .mid,
                else => .high,
            },
            .min_unaligned = rand.intRangeAtMost(u16, 1, 500),
            .min_float = float_thresholds[rand.intRangeLessThan(u8, 0, float_thresholds.len)],
            .require_oom = if (explicit_funded) ((seed_idx & 1) != 0) else rand.boolean(),
            .require_stream_fault = if (explicit_funded) ((seed_idx & 2) != 0) else rand.boolean(),
            .require_disk_fault = if (explicit_funded) ((seed_idx & 4) != 0) else rand.boolean(),
        };

        const trace_len: usize = rand.intRangeAtMost(u8, 8, 18);
        const steps = try alloc.alloc(trace.TraceStep(MetaAction), trace_len);
        defer alloc.free(steps);

        for (steps) |*s_ptr| {
            const plan: env.StepFaultPlan = .{
                .mono_delta_ns = if (rand.boolean()) rand.intRangeAtMost(u64, 0, 50_000) else 0,
                .wall_delta_ns = if (rand.boolean()) rand.intRangeAtMost(i64, -50_000, 50_000) else 0,
                .oom_on_nth_alloc = if (rand.intRangeLessThan(u8, 0, 4) == 0) 0 else env.StepFaultPlan.no_oom,
                .stream_fault_kind = if (rand.intRangeLessThan(u8, 0, 4) == 0)
                    @backingInt(env.StreamFaultKind.partial)
                else
                    @backingInt(env.StreamFaultKind.none),
                .disk_fault_kind = if (rand.intRangeLessThan(u8, 0, 4) == 0)
                    @backingInt(env.DiskFaultKind.fsync_err)
                else
                    @backingInt(env.DiskFaultKind.none),
            };
            const act: MetaAction = switch (rand.intRangeAtMost(u8, 0, 6)) {
                0 => .{ .arm_decoy = rand.int(u8) },
                1 => .disarm_decoy,
                2 => .{ .set_u1 = rand.int(u1) },
                3 => .{ .set_i1 = if (rand.boolean()) @as(i1, -1) else @as(i1, 0) },
                4 => .{ .set_enum = switch (rand.intRangeAtMost(u2, 0, 2)) {
                    0 => .low,
                    1 => .mid,
                    else => .high,
                } },
                5 => .{ .set_unaligned = .{
                    .flag = rand.boolean(),
                    .val = rand.intRangeAtMost(u16, 0, 2000),
                } },
                else => .{ .set_float = if (rand.boolean()) -32.0 else 32.0 },
            };
            s_ptr.* = .{ .fault_plan = plan, .action = act };
        }

        steps[0] = .{
            .fault_plan = .{
                .mono_delta_ns = 999,
                .oom_on_nth_alloc = 0,
                .stream_fault_kind = @backingInt(env.StreamFaultKind.partial),
                .disk_fault_kind = @backingInt(env.DiskFaultKind.fsync_err),
            },
            .action = .{ .arm_decoy = 7 },
        };
        steps[1] = .{ .fault_plan = .{ .wall_delta_ns = -777 }, .action = .{ .set_u1 = 1 } };
        steps[2] = .{ .fault_plan = .none, .action = .{ .set_enum = .high } };
        steps[3] = .{ .fault_plan = .none, .action = .{ .set_unaligned = .{ .flag = true, .val = 1500 } } };
        steps[4] = .{ .fault_plan = .{ .mono_delta_ns = 1234 }, .action = .{ .set_float = if (rand.boolean()) -64.0 else 64.0 } };
        steps[5] = .{
            .fault_plan = .{
                .mono_delta_ns = 555,
                .stream_fault_kind = @backingInt(env.StreamFaultKind.partial),
                .disk_fault_kind = @backingInt(env.DiskFaultKind.fsync_err),
            },
            .action = .{ .set_i1 = -1 },
        };
        steps[trace_len - 2] = .{ .fault_plan = .none, .action = .disarm_decoy };
        steps[trace_len - 1] = .{ .fault_plan = .none, .action = .trigger };

        const orig_sig = rule.eval(steps).?;
        try std.testing.expectEqual(FailureKind.invariant_violation, orig_sig.failure_kind);
        try std.testing.expectEqualStrings("inv_meta_target", orig_sig.failed_invariant_id);
        try std.testing.expectEqualStrings("meta_detail", orig_sig.error_code);

        const cfg = ShrinkConfig{
            .max_evals = if (explicit_funded) 4096 else eval_budgets[rand.intRangeLessThan(u8, 0, eval_budgets.len)],
            .shrink_fault_plans = if (explicit_funded) true else rand.boolean(),
            .shrink_payloads = true,
            .shrink_enum_tags = if (explicit_funded) ((seed_idx & 8) != 0) else rand.boolean(),
            .max_scalar_shrink_steps = if (explicit_funded) 64 else scalar_caps[rand.intRangeLessThan(u8, 0, scalar_caps.len)],
        };

        rule.eval_calls = 0;
        var shrunk = try shrinkTrace(MetaAction, alloc, steps, orig_sig, cfg, &rule, MetaRule.eval);
        defer shrunk.deinit(alloc);
        const first_pass_evals = rule.eval_calls;

        try std.testing.expect(first_pass_evals <= cfg.max_evals);
        try std.testing.expectEqual(first_pass_evals, shrunk.evaluations);
        try std.testing.expectEqual(shrunk.shrunk_len, shrunk.steps.len);
        try std.testing.expect(shrunk.shrunk_len <= steps.len);

        try std.testing.expectEqual(FailureKind.invariant_violation, shrunk.signature.failure_kind);
        try std.testing.expectEqualStrings("inv_meta_target", shrunk.signature.failed_invariant_id);
        try std.testing.expectEqualStrings("meta_detail", shrunk.signature.error_code);

        const recheck_sig = rule.eval(shrunk.steps) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(FailureKind.invariant_violation, recheck_sig.failure_kind);
        try std.testing.expectEqualStrings("inv_meta_target", recheck_sig.failed_invariant_id);
        try std.testing.expectEqualStrings("meta_detail", recheck_sig.error_code);

        const fully_funded = cfg.max_evals == 4096 and cfg.shrink_fault_plans and cfg.max_scalar_shrink_steps == 64;
        if (fully_funded) {
            funded_runs += 1;
            if (cfg.shrink_enum_tags) funded_tag_shrink_runs += 1;
            if (rule.require_oom) funded_oom_runs += 1;
            if (rule.require_stream_fault) funded_stream_fault_runs += 1;
            if (rule.require_disk_fault) funded_disk_fault_runs += 1;

            try std.testing.expect(!shrunk.hit_eval_budget);
            try std.testing.expect(shrunk.shrunk_len < steps.len);
            try std.testing.expect(shrunk.rejected_other_signature > 0);
            funded_decoy_rejections += shrunk.rejected_other_signature;

            const minus_one = try alloc.alloc(trace.TraceStep(MetaAction), shrunk.steps.len - 1);
            defer alloc.free(minus_one);
            for (0..shrunk.steps.len) |drop_idx| {
                @memcpy(minus_one[0..drop_idx], shrunk.steps[0..drop_idx]);
                @memcpy(minus_one[drop_idx..], shrunk.steps[drop_idx + 1 ..]);
                if (rule.eval(minus_one)) |sig| {
                    try std.testing.expect(!std.mem.eql(u8, sig.failed_invariant_id, "inv_meta_target"));
                }
            }

            var saw_trigger_fast = false;
            for (shrunk.steps) |st| {
                try std.testing.expectEqual(@as(u64, 0), st.fault_plan.mono_delta_ns);
                try std.testing.expectEqual(@as(i64, 0), st.fault_plan.wall_delta_ns);
                if (!rule.require_oom) {
                    try std.testing.expectEqual(@as(?u16, null), st.fault_plan.oomIndex());
                }
                if (!rule.require_stream_fault) {
                    try std.testing.expectEqual(env.StreamFaultKind.none, st.fault_plan.streamKind());
                }
                if (!rule.require_disk_fault) {
                    try std.testing.expectEqual(env.DiskFaultKind.none, st.fault_plan.diskKind());
                }
                switch (st.action) {
                    .arm_decoy => |v| try std.testing.expectEqual(@as(u8, 0), v),
                    .set_unaligned => |pair| {
                        try std.testing.expect(!pair.flag);
                        try std.testing.expectEqual(rule.min_unaligned, pair.val);
                    },
                    .set_float => |f| try std.testing.expectEqual(rule.min_float, @abs(f)),
                    .set_enum => |k| {
                        if (cfg.shrink_enum_tags) {
                            try std.testing.expectEqual(rule.req_enum, k);
                        }
                    },
                    .trigger_fast => saw_trigger_fast = true,
                    .trigger => try std.testing.expect(!cfg.shrink_enum_tags),
                    else => {},
                }
            }
            if (cfg.shrink_enum_tags) {
                try std.testing.expect(saw_trigger_fast);
                funded_union_downgrades += 1;
            }

            rule.eval_calls = 0;
            var second = try shrinkTrace(MetaAction, alloc, shrunk.steps, orig_sig, cfg, &rule, MetaRule.eval);
            defer second.deinit(alloc);
            try std.testing.expect(rule.eval_calls <= cfg.max_evals);
            try std.testing.expectEqual(rule.eval_calls, second.evaluations);
            try std.testing.expect(!second.hit_eval_budget);
            try std.testing.expectEqual(shrunk.shrunk_len, second.shrunk_len);
            for (shrunk.steps, second.steps) |a, b| {
                try std.testing.expect(std.meta.eql(a, b));
            }
        }
    }

    try std.testing.expect(funded_runs >= 16);
    try std.testing.expect(funded_tag_shrink_runs > 0);
    try std.testing.expect(funded_oom_runs > 0);
    try std.testing.expect(funded_stream_fault_runs > 0);
    try std.testing.expect(funded_disk_fault_runs > 0);
    try std.testing.expect(funded_decoy_rejections > 0);
    try std.testing.expect(funded_union_downgrades > 0);

    const OomCase = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var oom_rule = MetaRule{
                .req_u1 = true,
                .req_enum = .mid,
                .min_unaligned = 8,
                .min_float = 4.0,
                .require_oom = true,
                .require_stream_fault = true,
                .require_disk_fault = true,
            };
            const sample = [_]trace.TraceStep(MetaAction){
                .{
                    .fault_plan = .{
                        .mono_delta_ns = 100,
                        .oom_on_nth_alloc = 0,
                        .stream_fault_kind = @backingInt(env.StreamFaultKind.partial),
                        .disk_fault_kind = @backingInt(env.DiskFaultKind.fsync_err),
                    },
                    .action = .{ .arm_decoy = 5 },
                },
                .{ .fault_plan = .none, .action = .{ .set_i1 = -1 } },
                .{ .fault_plan = .none, .action = .{ .set_u1 = 1 } },
                .{ .fault_plan = .none, .action = .{ .set_enum = .high } },
                .{ .fault_plan = .none, .action = .{ .set_unaligned = .{ .flag = true, .val = 32 } } },
                .{ .fault_plan = .none, .action = .{ .set_float = -16.0 } },
                .{ .fault_plan = .none, .action = .disarm_decoy },
                .{ .fault_plan = .none, .action = .trigger },
            };
            const sig = FailureSignature{
                .failure_kind = .invariant_violation,
                .failed_invariant_id = "inv_meta_target",
                .error_code = "meta_detail",
                .expected_error_code = "expected_meta",
            };
            var res = try shrinkTrace(
                MetaAction,
                gpa,
                &sample,
                sig,
                .{ .max_evals = 256, .shrink_enum_tags = true },
                &oom_rule,
                MetaRule.eval,
            );
            defer res.deinit(gpa);
            try std.testing.expectEqualStrings("inv_meta_target", res.signature.failed_invariant_id);
        }
    };
    try std.testing.checkAllAllocationFailures(alloc, OomCase.run, .{});
}

test "FailureSignature.format renders readable strings for optional fields" {
    const alloc = std.testing.allocator;

    const minimal = FailureSignature{
        .failure_kind = .state_mismatch,
    };
    const minimal_str = try std.fmt.allocPrint(alloc, "{f}", .{minimal});
    defer alloc.free(minimal_str);
    try std.testing.expectEqualStrings(
        "kind=state_mismatch origin=unspecified oom=false",
        minimal_str,
    );

    const full = FailureSignature{
        .failure_kind = .error_mismatch,
        .origin = .sut,
        .oom_injected = true,
        .failed_invariant_id = "inv_non_negative",
        .error_code = "OutOfMemory",
        .expected_error_code = "InvalidState",
        .exit_code = 139,
    };
    const full_str = try std.fmt.allocPrint(alloc, "{f}", .{full});
    defer alloc.free(full_str);
    try std.testing.expectEqualStrings(
        "kind=error_mismatch origin=sut oom=true invariant=\"inv_non_negative\" error=\"OutOfMemory\" expected_error=\"InvalidState\" exit_code=139",
        full_str,
    );

    const missing = FailureSignature{
        .failure_kind = .missing_expected_error,
        .origin = .sut,
        .error_code = "MustReject",
        .expected_error_code = "MustReject",
    };
    const missing_str = try std.fmt.allocPrint(alloc, "{f}", .{missing});
    defer alloc.free(missing_str);
    try std.testing.expectEqualStrings(
        "kind=missing_expected_error origin=sut oom=false expected_error=\"MustReject\"",
        missing_str,
    );

    const quoted_a = FailureSignature{
        .failure_kind = .invariant_violation,
        .failed_invariant_id = "a\" expected_error=\"b",
    };
    const quoted_b = FailureSignature{
        .failure_kind = .invariant_violation,
        .failed_invariant_id = "a",
        .expected_error_code = "b",
    };
    try std.testing.expect(!quoted_a.eql(quoted_b));
    const quoted_a_str = try std.fmt.allocPrint(alloc, "{f}", .{quoted_a});
    defer alloc.free(quoted_a_str);
    const quoted_b_str = try std.fmt.allocPrint(alloc, "{f}", .{quoted_b});
    defer alloc.free(quoted_b_str);
    try std.testing.expect(!std.mem.eql(u8, quoted_a_str, quoted_b_str));
    try std.testing.expectEqualStrings(
        "kind=invariant_violation origin=unspecified oom=false invariant=\"a\\\" expected_error=\\\"b\"",
        quoted_a_str,
    );
}

test "shrink: FailureSignature and ShrinkResult writeSummary and writeJson produce valid JSON" {
    const Action = enum(u8) { a };
    const sig = FailureSignature{
        .failure_kind = .invariant_violation,
        .origin = .sut,
        .oom_injected = true,
        .failed_invariant_id = "inv_\"quoted\"",
        .error_code = "OutOfMemory",
        .exit_code = 42,
    };
    const res = ShrinkResult(Action){
        .steps = &.{},
        .signature = sig,
        .original_len = 20,
        .shrunk_len = 3,
        .evaluations = 41,
        .rejected_other_signature = 2,
        .hit_eval_budget = false,
    };

    var sum_buf: [256]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "original_len=20 shrunk_len=3") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "rejected_other_signature=2") != null);

    var json_buf: [2048]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 20), parsed.value.object.get("original_len").?.integer);
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("shrunk_len").?.integer);
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("rejected_other_signature").?.integer);
    const sig_obj = parsed.value.object.get("signature").?.object;
    try std.testing.expectEqualStrings("invariant_violation", sig_obj.get("failure_kind").?.string);
    try std.testing.expectEqualStrings("inv_\"quoted\"", sig_obj.get("failed_invariant_id").?.string);
    try std.testing.expectEqual(@as(i64, 42), sig_obj.get("exit_code").?.integer);
}

test "shrink: alternate-failure telemetry tracks distinct alternates, owns first_alternate_signature, and survives OOM" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { keep_a, keep_b, decoy_one, decoy_two };
    const Step = trace.TraceStep(Action);

    const ScratchOracle = struct {
        scratch: [64]u8 = undefined,

        fn eval(self: *@This(), steps: []const Step) ?FailureSignature {
            var has_a = false;
            var has_b = false;
            var has_d1 = false;
            var has_d2 = false;
            for (steps) |s| {
                switch (s.action) {
                    .keep_a => has_a = true,
                    .keep_b => has_b = true,
                    .decoy_one => has_d1 = true,
                    .decoy_two => has_d2 = true,
                }
            }
            if (has_a and has_b) {
                const label = "inv_target";
                @memcpy(self.scratch[0..label.len], label);
                return .{
                    .failure_kind = .invariant_violation,
                    .origin = .sut,
                    .failed_invariant_id = self.scratch[0..label.len],
                };
            }
            if (has_d1 and !has_d2) {
                const label = "inv_alt_one";
                @memcpy(self.scratch[0..label.len], label);
                return .{
                    .failure_kind = .state_mismatch,
                    .origin = .sut,
                    .failed_invariant_id = self.scratch[0..label.len],
                    .error_code = "AltOne",
                };
            }
            if (has_d2 and !has_d1) {
                const label = "inv_alt_two";
                @memcpy(self.scratch[0..label.len], label);
                return .{
                    .failure_kind = .error_mismatch,
                    .origin = .sut,
                    .failed_invariant_id = self.scratch[0..label.len],
                    .error_code = "AltTwo",
                    .expected_error_code = "Expected",
                };
            }
            return null;
        }
    };

    const original = [_]Step{
        Step.init(.decoy_one),
        Step.init(.keep_a),
        Step.init(.decoy_two),
        Step.init(.keep_b),
    };

    var ctx: ScratchOracle = .{};
    var res = try shrinkTrace(Action, alloc, &original, null, .{}, &ctx, ScratchOracle.eval);
    defer res.deinit(alloc);

    @memset(&ctx.scratch, 'X');

    try std.testing.expectEqual(@as(usize, 2), res.shrunk_len);
    try std.testing.expectEqualStrings("inv_target", res.signature.failed_invariant_id);
    try std.testing.expect(res.rejected_other_signature >= 2);
    try std.testing.expectEqual(@as(usize, 2), res.alternate_failures_seen);
    try std.testing.expect(res.first_alternate_signature != null);
    const first_alt = res.first_alternate_signature.?;
    try std.testing.expect(
        std.mem.eql(u8, first_alt.failed_invariant_id, "inv_alt_one") or
            std.mem.eql(u8, first_alt.failed_invariant_id, "inv_alt_two"),
    );

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "alternate_failures_seen=2") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "first_alternate=(") != null);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("alternate_failures_seen").?.integer);
    const alt_obj = parsed.value.object.get("first_alternate_signature").?.object;
    try std.testing.expectEqualStrings(first_alt.failed_invariant_id, alt_obj.get("failed_invariant_id").?.string);

    const OomAltCase = struct {
        fn run(a: std.mem.Allocator, steps: []const Step) !void {
            var oom_ctx: ScratchOracle = .{};
            var r = try shrinkTrace(Action, a, steps, null, .{}, &oom_ctx, ScratchOracle.eval);
            defer r.deinit(a);
            try std.testing.expectEqual(@as(usize, 2), r.alternate_failures_seen);
        }
    };
    try std.testing.checkAllAllocationFailures(alloc, OomAltCase.run, .{&original});
}

test "shrink: zero-alternate shrink leaves first_alternate_signature null in summary and JSON" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { nop, boom };
    const Step = trace.TraceStep(Action);

    const SimpleOracle = struct {
        fn eval(_: void, steps: []const Step) ?FailureSignature {
            for (steps) |s| {
                if (s.action == .boom) {
                    return .{ .failure_kind = .invariant_violation, .origin = .sut, .failed_invariant_id = "inv_boom" };
                }
            }
            return null;
        }
    };

    const original = [_]Step{ Step.init(.nop), Step.init(.boom), Step.init(.nop) };
    var res = try shrinkTrace(Action, alloc, &original, null, .{}, {}, SimpleOracle.eval);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 0), res.rejected_other_signature);
    try std.testing.expectEqual(@as(usize, 0), res.alternate_failures_seen);
    try std.testing.expect(res.first_alternate_signature == null);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "alternate_failures_seen=0") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "first_alternate=") == null);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 0), parsed.value.object.get("alternate_failures_seen").?.integer);
    try std.testing.expect(parsed.value.object.get("first_alternate_signature").? == .null);
}

test "shrink: alternate-failure deduplication confirms exact equality on hash64 collisions" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { keep_a, keep_b, decoy_one, decoy_two };
    const Step = trace.TraceStep(Action);

    const id_one = "same\xdb\x28\xb4\xa0\xd1\x7e\x03\xe7AAAAAAAA";
    const id_two = "same\xdb\x28\xb4\xa0\xd1\x7e\x03\xe7BBBBBBBB";

    const sig_one = FailureSignature{
        .failure_kind = .invariant_violation,
        .origin = .sut,
        .failed_invariant_id = id_one,
    };
    const sig_two = FailureSignature{
        .failure_kind = .invariant_violation,
        .origin = .sut,
        .failed_invariant_id = id_two,
    };
    try std.testing.expectEqual(sig_one.hash64(), sig_two.hash64());
    try std.testing.expect(!sig_one.eql(sig_two));

    const CollidingOracle = struct {
        fn eval(_: void, steps: []const Step) ?FailureSignature {
            var has_a = false;
            var has_b = false;
            var has_d1 = false;
            var has_d2 = false;
            for (steps) |s| {
                switch (s.action) {
                    .keep_a => has_a = true,
                    .keep_b => has_b = true,
                    .decoy_one => has_d1 = true,
                    .decoy_two => has_d2 = true,
                }
            }
            if (has_a and has_b) {
                return .{
                    .failure_kind = .invariant_violation,
                    .origin = .sut,
                    .failed_invariant_id = "inv_target",
                };
            }
            if (has_d1 and !has_d2) return sig_one;
            if (has_d2 and !has_d1) return sig_two;
            return null;
        }
    };

    const original = [_]Step{
        Step.init(.decoy_one),
        Step.init(.keep_a),
        Step.init(.decoy_two),
        Step.init(.keep_b),
    };

    var res = try shrinkTrace(Action, alloc, &original, null, .{}, {}, CollidingOracle.eval);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 2), res.shrunk_len);
    try std.testing.expectEqual(@as(usize, 2), res.alternate_failures_seen);
    try std.testing.expect(res.first_alternate_signature != null);

    const OomCollisionCase = struct {
        fn run(a: std.mem.Allocator, steps: []const Step) !void {
            var r = try shrinkTrace(Action, a, steps, null, .{}, {}, CollidingOracle.eval);
            defer r.deinit(a);
            try std.testing.expectEqual(@as(usize, 2), r.alternate_failures_seen);
        }
    };
    try std.testing.checkAllAllocationFailures(alloc, OomCollisionCase.run, .{&original});
}

test "shrink: ShrinkResult JSON carries steps that replay to a signature matching the JSON" {
    const alloc = std.testing.allocator;
    const Action = union(enum) { add: u32, noop };
    const Step = trace.TraceStep(Action);
    const Oracle = struct {
        fn run(_: void, steps: []const Step) ?FailureSignature {
            var sum: u64 = 0;
            for (steps) |step| {
                sum += step.monoDeltaNs();
                switch (step.action) {
                    .add => |v| sum += v,
                    .noop => {},
                }
            }
            return if (sum >= 50) .{ .failure_kind = .invariant_violation, .origin = .sut, .failed_invariant_id = "sum_bound" } else null;
        }
    };
    const original = [_]Step{ .init(.noop), .init(.{ .add = 30 }), .withFault(.noop, .withClock(9, 0)), .init(.{ .add = 25 }), .init(.noop) };
    var res = try shrinkTrace(Action, alloc, &original, null, .{}, {}, Oracle.run);
    defer res.deinit(alloc);
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try res.writeJson(&out.writer);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    const decoded = try trace.decodeTraceBase64(Action, alloc, obj.get("trace").?.object.get("sbtr_base64").?.string);
    defer alloc.free(decoded);
    try std.testing.expectEqual(res.shrunk_len, decoded.len);
    const replayed = Oracle.run({}, decoded).?;
    try std.testing.expect(replayed.eql(res.signature));
    try std.testing.expect(replayed.matchesJson(obj.get("signature").?));
    var other = replayed;
    other.exit_code = 1;
    try std.testing.expect(!other.matchesJson(obj.get("signature").?));
}

const TwoTriggerFixture = struct {
    const Action = enum { arm_short, arm_long, fire };
    const Step = trace.TraceStep(Action);
    const steps = [_]Step{ .init(.arm_long), .init(.arm_long), .init(.arm_short), .init(.fire) };

    fn oracle(_: void, candidate: []const Step) ?FailureSignature {
        var short: usize = 0;
        var long: usize = 0;
        for (candidate) |step| switch (step.action) {
            .arm_short => short += 1,
            .arm_long => long += 1,
            .fire => {
                const trigger = if (long >= 2) "long_path" else if (short >= 1) "short_path" else continue;
                return .{ .failure_kind = .state_mismatch, .origin = .sut, .failed_invariant_id = "total", .trigger_id = trigger };
            },
        };
        return null;
    }
};

test "shrink: a shrink that lands on another trigger reports trigger_changed in every format" {
    const alloc = std.testing.allocator;
    const F = TwoTriggerFixture;
    var res = try shrinkTrace(F.Action, alloc, &F.steps, null, .{}, {}, F.oracle);
    defer res.deinit(alloc);
    try std.testing.expect(res.trigger_changed);
    try std.testing.expectEqual(@as(usize, 2), res.shrunk_len);
    try std.testing.expectEqualStrings("long_path", res.original_trigger_id);
    try std.testing.expectEqualStrings("short_path", res.signature.trigger_id);
    try std.testing.expect(F.oracle({}, res.steps).?.eql(res.signature));

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try res.writeSummary(&out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "warning=trigger_changed original_trigger=\"long_path\" shrunk_trigger=\"short_path\"") != null);
    out.clearRetainingCapacity();
    try res.writeJson(&out.writer);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("trigger_changed").?.bool);
    try std.testing.expectEqualStrings("long_path", parsed.value.object.get("original_trigger_id").?.string);
    try std.testing.expectEqualStrings("short_path", parsed.value.object.get("signature").?.object.get("trigger_id").?.string);
}

test "shrink: require_same_trigger keeps the original trigger and records the other as an alternate" {
    const alloc = std.testing.allocator;
    const F = TwoTriggerFixture;
    var res = try shrinkTrace(F.Action, alloc, &F.steps, null, .{ .require_same_trigger = true }, {}, F.oracle);
    defer res.deinit(alloc);
    try std.testing.expect(!res.trigger_changed);
    try std.testing.expectEqual(@as(usize, 3), res.shrunk_len);
    try std.testing.expectEqualStrings("long_path", res.signature.trigger_id);
    try std.testing.expectEqualStrings("short_path", res.first_alternate_signature.?.trigger_id);
}

test "shrink: trigger_id is part of signature equality but absent triggers keep the earlier hash" {
    const plain = FailureSignature{ .failure_kind = .custom, .failed_invariant_id = "x" };
    var tagged = plain;
    tagged.trigger_id = "t";
    try std.testing.expect(!plain.eql(tagged));
    try std.testing.expect(plain.eqlIgnoringTrigger(tagged));
    try std.testing.expect(plain.hash64() != tagged.hash64());
    var expected = plain;
    expected.trigger_id = "wrong";
    try std.testing.expectError(
        error.SignatureMismatch,
        shrinkTrace(TwoTriggerFixture.Action, std.testing.allocator, &TwoTriggerFixture.steps, expected, .{}, {}, TwoTriggerFixture.oracle),
    );
}

test "shrink: an untagged failure that shrinks to a tagged one reports the change" {
    const alloc = std.testing.allocator;
    const F = TwoTriggerFixture;
    const Untagged = struct {
        fn oracle(_: void, candidate: []const F.Step) ?FailureSignature {
            var sig = F.oracle({}, candidate) orelse return null;
            if (std.mem.eql(u8, sig.trigger_id, "long_path")) sig.trigger_id = "";
            return sig;
        }
    };
    var res = try shrinkTrace(F.Action, alloc, &F.steps, null, .{}, {}, Untagged.oracle);
    defer res.deinit(alloc);
    try std.testing.expect(res.trigger_changed);
    try std.testing.expectEqualStrings("", res.original_trigger_id);
    try std.testing.expectEqualStrings("short_path", res.signature.trigger_id);
    try std.testing.expect(Untagged.oracle({}, res.steps).?.eql(res.signature));
}

test "shrink: triggers never push the evaluation count past max_evals" {
    const alloc = std.testing.allocator;
    const F = TwoTriggerFixture;
    for ([_]bool{ false, true }) |strict| {
        var max_evals: usize = 1;
        while (max_evals <= 24) : (max_evals += 1) {
            var calls: usize = 0;
            const Counting = struct {
                fn oracle(count: *usize, candidate: []const F.Step) ?FailureSignature {
                    count.* += 1;
                    return F.oracle({}, candidate);
                }
            };
            var res = try shrinkTrace(F.Action, alloc, &F.steps, null, .{
                .max_evals = max_evals,
                .require_same_trigger = strict,
            }, &calls, Counting.oracle);
            defer res.deinit(alloc);
            try std.testing.expect(calls <= max_evals);
            try std.testing.expectEqual(calls, res.evaluations);
            try std.testing.expect(F.oracle({}, res.steps).?.eql(res.signature));
            try std.testing.expectEqual(!std.mem.eql(u8, "long_path", res.signature.trigger_id), res.trigger_changed);
            if (strict) try std.testing.expect(!res.trigger_changed);
        }
    }
}

test "shrink: strict trigger matching holds when the oracle later reports another trigger" {
    const alloc = std.testing.allocator;
    const F = TwoTriggerFixture;
    const Drifting = struct {
        fn oracle(count: *usize, candidate: []const F.Step) ?FailureSignature {
            count.* += 1;
            var sig = F.oracle({}, candidate) orelse return null;
            if (count.* > 4) sig.trigger_id = "drifted";
            return sig;
        }
    };
    var strict_calls: usize = 0;
    var strict = try shrinkTrace(F.Action, alloc, &F.steps, null, .{ .require_same_trigger = true }, &strict_calls, Drifting.oracle);
    defer strict.deinit(alloc);
    try std.testing.expect(!strict.trigger_changed);
    try std.testing.expectEqualStrings("long_path", strict.signature.trigger_id);
    try std.testing.expect(F.oracle({}, strict.steps).?.eql(strict.signature));
}

test "shrink: trigger bookkeeping does not leak when an allocation fails" {
    const F = TwoTriggerFixture;
    const Probe = struct {
        fn run(alloc: std.mem.Allocator) !void {
            var res = try shrinkTrace(F.Action, alloc, &F.steps, null, .{}, {}, F.oracle);
            res.deinit(alloc);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Probe.run, .{});
}
