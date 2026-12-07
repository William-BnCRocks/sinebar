const std = @import("std");
const builtin = @import("builtin");
const env = @import("env.zig");
const hash = @import("hash.zig");
const trace = @import("trace.zig");
const shrink = @import("shrink.zig");

pub const FailureKind = shrink.FailureKind;
pub const FailureOrigin = shrink.FailureOrigin;
pub const FailureSignature = shrink.FailureSignature;

/// Configuration for `ShadowRunner` executions.
pub const ShadowConfig = struct {
    seed: u64 = 0x517e_ba70_54ad_0001,
    initial_mono_ns: u64 = 0,
    initial_wall_ns: i64 = 0,
    /// When set, invokes paired `Model.initNearLimit(cfg)` and
    /// `Sut.initNearLimit(&env, cfg)` (or `Sut.initNearLimit(allocator, cfg)`)
    /// to test counter wraparound and fixed-capacity boundaries immediately.
    near_limit: ?env.NearLimitConfig = null,
    /// Optional backing allocator for `Env` (SUT allocations). Defaults to
    /// `std.testing.allocator` inside `zig test` binaries.
    backing_allocator: ?std.mem.Allocator = null,
    /// Optional unarmed allocator for allocator-aware `Model.init(allocator)` /
    /// `Model.initNearLimit(allocator, cfg)` and model teardown. When `null`,
    /// falls back to `backing_allocator` (or `std.testing.allocator` in tests).
    /// Supply an independent `model_allocator` when `backing_allocator` is a
    /// bounded/bump allocator (such as `FixedBufferAllocator`) so model
    /// allocations do not consume or strand SUT replay/shrink storage.
    model_allocator: ?std.mem.Allocator = null,
    /// Upper bound on steps decoded by `runFuzzBytes` / `runFuzzSmith`.
    max_fuzz_steps: usize = 64,
    /// Upper bound on raw bytes pulled from `*std.testing.Smith` per fuzz iteration.
    max_fuzz_bytes: u32 = 4096,
    /// Verify initial `SUT.projectToModel() == Model` and all `inv_*` predicates
    /// before executing step 0.
    check_initial_state: bool = true,
    /// Optional caller-owned scratch buffer passed to buffer-backed
    /// `Model.checkInvariants(state, buf)`, `Sut.checkInvariants(sut, buf)`,
    /// and `Model.mismatchId(expected, actual, buf)` hooks. When `null`,
    /// `ShadowRunner` supplies a thread-local `default_id_buffer_len`-byte
    /// buffer valid until the next `ShadowRunner` run on the same thread
    /// (call `FailureSignature.dupe` to retain across runs).
    id_buffer: ?[]u8 = null,
    /// Optional caller-owned scratch buffer for formatting human-readable
    /// expected vs. projected field value diffs into `FailureInfo.mismatch_detail`
    /// on projection mismatches. Must be disjoint from `id_buffer` (if a
    /// non-empty `detail_buffer` overlaps `id_buffer`, `ShadowRunner` falls
    /// back to `default_detail_buffer` so `failed_invariant_id` is never
    /// overwritten). Pass a zero-length slice (`&.{}`) to
    /// disable detail formatting. When `null`, `ShadowRunner` supplies a
    /// thread-local `default_detail_buffer_len`-byte buffer valid until the
    /// next `ShadowRunner` run on the same thread.
    detail_buffer: ?[]u8 = null,
};

/// Default byte capacity of the thread-local scratch buffer supplied to
/// buffer-backed `checkInvariants(..., buf)` and `mismatchId(..., buf)` hooks
/// when `ShadowConfig.id_buffer` is `null`.
pub const default_id_buffer_len: usize = 256;

/// Default byte capacity of the thread-local scratch buffer used to format
/// `FailureInfo.mismatch_detail` when `ShadowConfig.detail_buffer` is `null`.
pub const default_detail_buffer_len: usize = 512;

threadlocal var default_id_buffer: [default_id_buffer_len]u8 = undefined;
threadlocal var default_detail_buffer: [default_detail_buffer_len]u8 = undefined;

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const a_end = a_start + a.len;
    const b_start = @intFromPtr(b.ptr);
    const b_end = b_start + b.len;
    return a_start < b_end and b_start < a_end;
}

fn resolveIdBuffer(config: ShadowConfig) []u8 {
    return config.id_buffer orelse &default_id_buffer;
}

fn resolveDetailBuffer(config: ShadowConfig, id_buf: []const u8) []u8 {
    const chosen = config.detail_buffer orelse &default_detail_buffer;
    if (chosen.len == 0) return chosen;
    if (slicesOverlap(chosen, id_buf)) {
        return &default_detail_buffer;
    }
    return chosen;
}

pub const FailureInfo = struct {
    step_index: usize,
    initial_state_failure: bool = false,
    signature: FailureSignature,
    oom_injected: bool = false,
    /// Concise human-readable diff of the first differing field's expected
    /// (Model) vs. projected (SUT) value on projection mismatches (e.g.,
    /// `"shots[3].tombstoned: expected=false projected=true"`).
    ///
    /// Backed by `ShadowConfig.detail_buffer` or a thread-local scratch buffer
    /// valid until the next `ShadowRunner` run on the same thread. Excluded
    /// from `FailureSignature` so signature-locked shrinking remains
    /// independent of concrete field values and element indices.
    mismatch_detail: []const u8 = "",

    /// Formats a human-readable summary of this failure for `{f}`.
    pub fn format(self: FailureInfo, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("step={d} initial={any} oom_injected={any} signature=({f})", .{
            self.step_index,
            self.initial_state_failure,
            self.oom_injected,
            self.signature,
        });
        if (self.mismatch_detail.len > 0) {
            try writer.print(" detail=({s})", .{self.mismatch_detail});
        }
    }
};

/// Cumulative scheduled vs. reached fault counts across a `ShadowRunner` run.
///
/// Counts steps whose `StepFaultPlan` armed an OOM, stream, or disk fault
/// alongside how many of those scheduled faults were actually reached by the
/// SUT and (when `Model.step` accepts `*env.StepFaultReader`) by the Model.
pub const FaultCoverage = struct {
    oom_scheduled: usize = 0,
    oom_reached: usize = 0,
    stream_scheduled: usize = 0,
    sut_stream_reached: usize = 0,
    model_stream_reached: usize = 0,
    disk_scheduled: usize = 0,
    sut_disk_reached: usize = 0,
    model_disk_reached: usize = 0,

    /// Formats a human-readable summary of scheduled vs. reached faults for `{f}`.
    pub fn format(self: FaultCoverage, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("oom={d}/{d} stream=(sut={d}/{d} model={d}/{d}) disk=(sut={d}/{d} model={d}/{d})", .{
            self.oom_reached,
            self.oom_scheduled,
            self.sut_stream_reached,
            self.stream_scheduled,
            self.model_stream_reached,
            self.stream_scheduled,
            self.sut_disk_reached,
            self.disk_scheduled,
            self.model_disk_reached,
            self.disk_scheduled,
        });
    }
};

pub const RunSummary = struct {
    passed: bool,
    steps_executed: usize,
    oom_injections: usize,
    expected_rejections: usize,
    faults: FaultCoverage = .{},
    failure: ?FailureInfo = null,

    pub fn signature(self: RunSummary) ?FailureSignature {
        if (self.failure) |f| return f.signature;
        return null;
    }

    /// Formats a human-readable summary of this run for `{f}`.
    pub fn format(self: RunSummary, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("passed={any} steps_executed={d} oom_injections={d} expected_rejections={d}", .{
            self.passed,
            self.steps_executed,
            self.oom_injections,
            self.expected_rejections,
        });
        if (self.failure) |f| {
            try writer.print(" failure=({f})", .{f});
        }
    }
};

pub fn SeededRunResult(comptime Action: type) type {
    return struct {
        const Self = @This();

        summary: RunSummary,
        steps: []trace.TraceStep(Action),

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            self.steps = &.{};
        }
    };
}

fn ModelStateType(comptime Model: type) type {
    if (@hasDecl(Model, "State")) return Model.State;
    return Model;
}

fn callStatePredicate(
    comptime ReturnT: type,
    comptime Container: type,
    comptime StateT: type,
    comptime decl_name: []const u8,
    state_ptr: *const StateT,
) ReturnT {
    const func = @field(Container, decl_name);
    const fn_info = @typeInfo(@TypeOf(func)).@"fn";
    if (fn_info.param_types.len != 1) {
        @compileError("shadow: " ++ @typeName(Container) ++ "." ++ decl_name ++ " must take exactly 1 parameter");
    }
    const ParamT = fn_info.param_types[0] orelse return func(state_ptr);
    if (ParamT == *const StateT) return func(state_ptr);
    if (ParamT == StateT) return func(state_ptr.*);
    @compileError("shadow: " ++ @typeName(Container) ++ "." ++ decl_name ++ " parameter must be *const State or State");
}

fn callCheckInvariants(
    comptime Container: type,
    comptime StateT: type,
    state_ptr: *const StateT,
    id_buf: []u8,
) ?[]const u8 {
    const func = Container.checkInvariants;
    const fn_info = @typeInfo(@TypeOf(func)).@"fn";
    if (fn_info.param_types.len == 1) {
        const ParamT = fn_info.param_types[0] orelse return func(state_ptr);
        if (ParamT == *const StateT) return func(state_ptr);
        if (ParamT == StateT) return func(state_ptr.*);
        @compileError("shadow: " ++ @typeName(Container) ++ ".checkInvariants parameter must be *const State or State");
    }
    if (fn_info.param_types.len == 2) {
        const P0 = fn_info.param_types[0] orelse @compileError("shadow: " ++ @typeName(Container) ++ ".checkInvariants parameters must have concrete types");
        const P1 = fn_info.param_types[1] orelse @compileError("shadow: " ++ @typeName(Container) ++ ".checkInvariants parameters must have concrete types");
        if (P1 != []u8) {
            @compileError("shadow: " ++ @typeName(Container) ++ ".checkInvariants second parameter must be []u8");
        }
        if (P0 == *const StateT) return func(state_ptr, id_buf);
        if (P0 == StateT) return func(state_ptr.*, id_buf);
        @compileError("shadow: " ++ @typeName(Container) ++ ".checkInvariants first parameter must be *const State or State");
    }
    @compileError("shadow: " ++ @typeName(Container) ++ ".checkInvariants must take (*const State), (State), (*const State, []u8), or (State, []u8)");
}

fn checkModelInvariants(
    comptime Model: type,
    comptime StateT: type,
    state_ptr: *const StateT,
    id_buf: []u8,
) ?[]const u8 {
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") {
        @compileError("shadow: Model must be a struct container: " ++ @typeName(Model));
    }
    inline for (model_info.@"struct".decl_names) |decl_name| {
        if (comptime std.mem.startsWith(u8, decl_name, "inv_") and
            @typeInfo(@TypeOf(@field(Model, decl_name))) == .@"fn")
        {
            const ok = callStatePredicate(bool, Model, StateT, decl_name, state_ptr);
            if (!ok) return decl_name;
        }
    }
    if (@hasDecl(Model, "checkInvariants")) {
        return callCheckInvariants(Model, StateT, state_ptr, id_buf);
    }
    return null;
}

fn checkSutInvariants(comptime Sut: type, sut_ptr: *const Sut, id_buf: []u8) ?[]const u8 {
    const decl_names: []const []const u8 = switch (@typeInfo(Sut)) {
        .@"struct" => |info| info.decl_names,
        .@"union" => |info| info.decl_names,
        .@"enum" => |info| info.decl_names,
        .@"opaque" => |info| info.decl_names,
        else => &.{},
    };
    inline for (decl_names) |decl_name| {
        if (comptime std.mem.startsWith(u8, decl_name, "inv_") and
            @typeInfo(@TypeOf(@field(Sut, decl_name))) == .@"fn")
        {
            const ok = callStatePredicate(bool, Sut, Sut, decl_name, sut_ptr);
            if (!ok) return decl_name;
        }
    }
    if (comptime switch (@typeInfo(Sut)) {
        .@"struct", .@"union", .@"enum", .@"opaque" => @hasDecl(Sut, "checkInvariants"),
        else => false,
    }) {
        return callCheckInvariants(Sut, Sut, sut_ptr, id_buf);
    }
    return null;
}

fn findStructMismatchPath(
    comptime T: type,
    comptime prefix: []const u8,
    expected: T,
    actual: T,
) ?[]const u8 {
    const info = @typeInfo(T);
    switch (info) {
        .@"struct" => |st| {
            if (comptime @hasDecl(T, "canonicalView")) return null;
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                const exp_val: FieldT = @field(expected, field_name);
                const act_val: FieldT = @field(actual, field_name);
                if (!hash.canonicalEql(exp_val, act_val)) {
                    const path = if (prefix.len == 0) field_name else prefix ++ "." ++ field_name;
                    if (findStructMismatchPath(FieldT, path, exp_val, act_val)) |nested| {
                        return nested;
                    }
                    return path;
                }
            }
            return null;
        },
        .array => |arr| {
            for (expected, actual) |exp_elem, act_elem| {
                if (!hash.canonicalEql(exp_elem, act_elem)) {
                    if (findStructMismatchPath(arr.child, prefix, exp_elem, act_elem)) |nested| {
                        return nested;
                    }
                    return if (prefix.len > 0) prefix else null;
                }
            }
            return null;
        },
        .optional => |opt| {
            if (expected != null and actual != null) {
                if (findStructMismatchPath(opt.child, prefix, expected.?, actual.?)) |nested| {
                    return nested;
                }
            }
            return if (prefix.len > 0) prefix else null;
        },
        else => return null,
    }
}

/// Computes a stable, step-index-independent discriminator for a projection
/// mismatch between `expected` (Model) and `actual` (SUT projection).
///
/// Uses `Model.mismatchId(expected, actual)` or
/// `Model.mismatchId(expected, actual, buf)` when declared; otherwise, for
/// canonical struct states without a custom `canonicalView`, recurses at
/// comptime through nested structs, fixed-size arrays (omitting element
/// indices), and non-null optionals to return the static dotted path of the
/// first differing field (e.g., `"nested.b"` or `"slots.tombstoned"`).
fn projectionMismatchId(
    comptime Model: type,
    comptime StateT: type,
    expected: *const StateT,
    actual: *const StateT,
    id_buf: []u8,
) []const u8 {
    if (comptime @hasDecl(Model, "mismatchId")) {
        const fn_info = @typeInfo(@TypeOf(Model.mismatchId)).@"fn";
        if (fn_info.param_types.len == 2) {
            const P0 = fn_info.param_types[0] orelse @compileError("shadow: Model.mismatchId parameters must have concrete types");
            const P1 = fn_info.param_types[1] orelse @compileError("shadow: Model.mismatchId parameters must have concrete types");
            if (P1 != P0) {
                @compileError("shadow: Model.mismatchId parameters must share the same type");
            }
            if (P0 == *const StateT) {
                return Model.mismatchId(expected, actual);
            }
            if (P0 == StateT) {
                return Model.mismatchId(expected.*, actual.*);
            }
            @compileError("shadow: Model.mismatchId parameters must be *const State or State");
        }
        if (fn_info.param_types.len == 3) {
            const P0 = fn_info.param_types[0] orelse @compileError("shadow: Model.mismatchId parameters must have concrete types");
            const P1 = fn_info.param_types[1] orelse @compileError("shadow: Model.mismatchId parameters must have concrete types");
            const P2 = fn_info.param_types[2] orelse @compileError("shadow: Model.mismatchId parameters must have concrete types");
            if (P1 != P0) {
                @compileError("shadow: Model.mismatchId state parameters must share the same type");
            }
            if (P2 != []u8) {
                @compileError("shadow: Model.mismatchId third parameter must be []u8");
            }
            if (P0 == *const StateT) {
                return Model.mismatchId(expected, actual, id_buf);
            }
            if (P0 == StateT) {
                return Model.mismatchId(expected.*, actual.*, id_buf);
            }
            @compileError("shadow: Model.mismatchId state parameters must be *const State or State");
        }
        @compileError("shadow: Model.mismatchId must take (*const State, *const State), (State, State), (*const State, *const State, []u8), or (State, State, []u8)");
    }

    return findStructMismatchPath(StateT, "", expected.*, actual.*) orelse "";
}

const DetailBuf = struct {
    buf: []u8,
    pos: usize = 0,
    truncated: bool = false,

    fn appendSlice(self: *DetailBuf, s: []const u8) void {
        if (self.truncated) return;
        const rem = self.buf.len - self.pos;
        if (s.len <= rem) {
            @memcpy(self.buf[self.pos .. self.pos + s.len], s);
            self.pos += s.len;
        } else {
            if (rem > 0) {
                @memcpy(self.buf[self.pos .. self.pos + rem], s[0..rem]);
                self.pos += rem;
            }
            self.truncated = true;
        }
    }

    fn print(self: *DetailBuf, comptime fmt: []const u8, args: anytype) void {
        if (self.truncated) return;
        var w = std.Io.Writer.fixed(self.buf[self.pos..]);
        w.print(fmt, args) catch {
            self.pos += w.end;
            self.truncated = true;
            return;
        };
        self.pos += w.end;
    }

    fn finish(self: *DetailBuf) []const u8 {
        if (self.truncated and self.buf.len >= 3) {
            const end = @min(self.pos, self.buf.len - 3);
            @memcpy(self.buf[end .. end + 3], "...");
            return self.buf[0 .. end + 3];
        }
        return self.buf[0..self.pos];
    }
};

fn formatLeafValue(comptime T: type, out: *DetailBuf, value: T) void {
    const info = @typeInfo(T);
    switch (info) {
        .@"struct", .@"enum", .@"union" => {
            if (comptime @hasDecl(T, "canonicalView")) {
                const view = value.canonicalView();
                formatLeafValue(@TypeOf(view), out, view);
                return;
            }
        },
        else => {},
    }

    switch (info) {
        .void => out.appendSlice("void"),
        .bool => out.appendSlice(if (value) "true" else "false"),
        .int => out.print("{d}", .{value}),
        .float => |fl| {
            if (std.math.isNan(value)) {
                const Bits = @Int(.unsigned, fl.bits);
                out.print("nan(0x{x})", .{@as(Bits, @bitCast(value))});
            } else if (value == 0 and std.math.signbit(value)) {
                out.appendSlice("-0.0");
            } else if (fl.bits > 64) {
                out.print("{e}", .{value});
            } else {
                out.print("{d}", .{value});
            }
        },
        .@"enum" => {
            if (std.enums.tagName(T, value)) |name| {
                out.print(".{s}", .{name});
            } else {
                out.print("{d}", .{@backingInt(value)});
            }
        },
        .error_set => out.print("error.{s}", .{@errorName(value)}),
        .optional => |opt| {
            if (value) |v| {
                if (@typeInfo(opt.child) == .optional) {
                    out.appendSlice("some(");
                    formatLeafValue(opt.child, out, v);
                    out.appendSlice(")");
                } else {
                    formatLeafValue(opt.child, out, v);
                }
            } else {
                out.appendSlice("null");
            }
        },
        .error_union => |eu| {
            if (value) |v| {
                formatLeafValue(eu.payload, out, v);
            } else |err| {
                out.print("error.{s}", .{@errorName(err)});
            }
        },
        .@"struct" => |st| {
            out.appendSlice(".{");
            inline for (st.field_names, st.field_types, 0..) |field_name, FieldT, i| {
                if (i > 0) out.appendSlice(",");
                out.appendSlice(" .");
                out.appendSlice(field_name);
                out.appendSlice(" = ");
                formatLeafValue(FieldT, out, @field(value, field_name));
            }
            if (st.field_names.len > 0) out.appendSlice(" ");
            out.appendSlice("}");
        },
        .array => |arr| {
            const max_preview = 8;
            out.appendSlice("{ ");
            const limit = @min(arr.len, max_preview);
            for (0..limit) |i| {
                if (i > 0) out.appendSlice(", ");
                formatLeafValue(arr.child, out, value[i]);
            }
            if (arr.len > max_preview) out.appendSlice(", ...");
            out.appendSlice(" }");
        },
        .pointer => |ptr| {
            if (ptr.size == .slice) {
                const max_preview = 8;
                out.appendSlice("{ ");
                const limit = @min(value.len, max_preview);
                for (0..limit) |i| {
                    if (i > 0) out.appendSlice(", ");
                    formatLeafValue(ptr.child, out, value[i]);
                }
                if (value.len > max_preview) out.appendSlice(", ...");
                out.appendSlice(" }");
            } else {
                out.appendSlice("<ptr>");
            }
        },
        .vector => |vec| {
            const max_preview = 8;
            out.appendSlice("{ ");
            const limit = @min(vec.len, max_preview);
            for (0..limit) |i| {
                if (i > 0) out.appendSlice(", ");
                formatLeafValue(vec.child, out, value[i]);
            }
            if (vec.len > max_preview) out.appendSlice(", ...");
            out.appendSlice(" }");
        },
        .@"union" => |un| {
            if (un.tag_type != null) {
                switch (value) {
                    inline else => |payload, tag| {
                        if (@TypeOf(payload) == void) {
                            out.print(".{s}", .{@tagName(tag)});
                        } else {
                            out.print(".{{ .{s} = ", .{@tagName(tag)});
                            formatLeafValue(@TypeOf(payload), out, payload);
                            out.appendSlice(" }");
                        }
                    },
                }
            } else {
                out.appendSlice("<union>");
            }
        },
        else => out.appendSlice("<value>"),
    }
}

fn emitLeafDiff(comptime T: type, out: *DetailBuf, path: []const u8, expected: T, actual: T) void {
    if (path.len > 0) {
        out.appendSlice(path);
        out.appendSlice(": ");
    }
    out.appendSlice("expected=");
    formatLeafValue(T, out, expected);
    out.appendSlice(" projected=");
    formatLeafValue(T, out, actual);
}

fn appendFieldPath(buf: *[128]u8, prefix: []const u8, field_name: []const u8) []const u8 {
    var d: DetailBuf = .{ .buf = buf };
    if (prefix.len > 0) {
        d.appendSlice(prefix);
        d.appendSlice(".");
    }
    d.appendSlice(field_name);
    return d.finish();
}

fn appendIndexPath(buf: *[128]u8, prefix: []const u8, index: usize) []const u8 {
    var d: DetailBuf = .{ .buf = buf };
    d.appendSlice(prefix);
    d.print("[{d}]", .{index});
    return d.finish();
}

fn findAndFormatMismatchDetail(
    comptime T: type,
    out: *DetailBuf,
    path: []const u8,
    expected: T,
    actual: T,
) bool {
    const info = @typeInfo(T);
    switch (info) {
        .@"struct", .@"enum", .@"union" => {
            if (comptime @hasDecl(T, "canonicalView")) {
                const exp_view = expected.canonicalView();
                const act_view = actual.canonicalView();
                return findAndFormatMismatchDetail(@TypeOf(exp_view), out, path, exp_view, act_view);
            }
        },
        else => {},
    }

    switch (info) {
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendFieldPath(&next_path_buf, path, field_name);
                if (findAndFormatMismatchDetail(
                    FieldT,
                    out,
                    next_path,
                    @field(expected, field_name),
                    @field(actual, field_name),
                )) {
                    return true;
                }
            }
            return false;
        },
        .array => |arr| {
            if (arr.child == u8) {
                if (std.mem.indexOfDiff(u8, &expected, &actual)) |idx| {
                    var next_path_buf: [128]u8 = undefined;
                    const next_path = appendIndexPath(&next_path_buf, path, idx);
                    emitLeafDiff(u8, out, next_path, expected[idx], actual[idx]);
                    return true;
                }
                return false;
            }
            for (expected, actual, 0..) |exp_elem, act_elem, idx| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendIndexPath(&next_path_buf, path, idx);
                if (findAndFormatMismatchDetail(arr.child, out, next_path, exp_elem, act_elem)) {
                    return true;
                }
            }
            return false;
        },
        .pointer => |ptr| {
            if (ptr.size == .slice) {
                if (expected.len != actual.len) {
                    var next_path_buf: [128]u8 = undefined;
                    const next_path = appendFieldPath(&next_path_buf, path, "len");
                    emitLeafDiff(usize, out, next_path, expected.len, actual.len);
                    return true;
                }
                if (ptr.child == u8) {
                    if (std.mem.indexOfDiff(u8, expected, actual)) |idx| {
                        var next_path_buf: [128]u8 = undefined;
                        const next_path = appendIndexPath(&next_path_buf, path, idx);
                        emitLeafDiff(u8, out, next_path, expected[idx], actual[idx]);
                        return true;
                    }
                    return false;
                }
                for (expected, actual, 0..) |exp_elem, act_elem, idx| {
                    var next_path_buf: [128]u8 = undefined;
                    const next_path = appendIndexPath(&next_path_buf, path, idx);
                    if (findAndFormatMismatchDetail(ptr.child, out, next_path, exp_elem, act_elem)) {
                        return true;
                    }
                }
            }
            return false;
        },
        .vector => |vec| {
            for (0..vec.len) |idx| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendIndexPath(&next_path_buf, path, idx);
                if (findAndFormatMismatchDetail(vec.child, out, next_path, expected[idx], actual[idx])) {
                    return true;
                }
            }
            return false;
        },
        .error_union => |eu| {
            if (expected) |exp_val| {
                if (actual) |act_val| {
                    return findAndFormatMismatchDetail(eu.payload, out, path, exp_val, act_val);
                } else |_| {
                    emitLeafDiff(T, out, path, expected, actual);
                    return true;
                }
            } else |exp_err| {
                if (actual) |_| {
                    emitLeafDiff(T, out, path, expected, actual);
                    return true;
                } else |act_err| {
                    if (exp_err == act_err) return false;
                    emitLeafDiff(T, out, path, expected, actual);
                    return true;
                }
            }
        },
        .optional => |opt| {
            if (expected == null and actual == null) return false;
            if (expected != null and actual != null) {
                return findAndFormatMismatchDetail(opt.child, out, path, expected.?, actual.?);
            }
            emitLeafDiff(T, out, path, expected, actual);
            return true;
        },
        .@"union" => |un| {
            if (un.tag_type) |TagT| {
                const exp_tag: TagT = expected;
                const act_tag: TagT = actual;
                if (exp_tag == act_tag) {
                    switch (expected) {
                        inline else => |exp_payload, tag| {
                            const field_name = @tagName(tag);
                            const act_payload = @field(actual, field_name);
                            var next_path_buf: [128]u8 = undefined;
                            const next_path = appendFieldPath(&next_path_buf, path, field_name);
                            return findAndFormatMismatchDetail(@TypeOf(exp_payload), out, next_path, exp_payload, act_payload);
                        },
                    }
                }
                emitLeafDiff(T, out, path, expected, actual);
                return true;
            }
            if (hash.canonicalEql(expected, actual)) return false;
            emitLeafDiff(T, out, path, expected, actual);
            return true;
        },
        else => {
            if (hash.canonicalEql(expected, actual)) return false;
            emitLeafDiff(T, out, path, expected, actual);
            return true;
        },
    }
}

fn formatProjectionMismatchDetail(
    comptime StateT: type,
    expected: *const StateT,
    actual: *const StateT,
    detail_buf: []u8,
) []const u8 {
    if (detail_buf.len == 0) return "";
    var out: DetailBuf = .{ .buf = detail_buf };
    if (!findAndFormatMismatchDetail(StateT, &out, "", expected.*, actual.*)) {
        emitLeafDiff(StateT, &out, "", expected.*, actual.*);
    }
    return out.finish();
}

fn resolveModelAllocator(config: ShadowConfig) std.mem.Allocator {
    return config.model_allocator orelse config.backing_allocator orelse if (builtin.is_test)
        std.testing.allocator
    else
        @panic("ShadowRunner: outside test binaries requires an explicit ShadowConfig.model_allocator or ShadowConfig.backing_allocator");
}

fn modelInitTakesAllocator(comptime Model: type) bool {
    const fn_info = @typeInfo(@TypeOf(Model.init)).@"fn";
    return fn_info.param_types.len == 1;
}

fn modelNearLimitTakesAllocator(comptime Model: type) bool {
    if (!@hasDecl(Model, "initNearLimit")) return false;
    const fn_info = @typeInfo(@TypeOf(Model.initNearLimit)).@"fn";
    return fn_info.param_types.len == 2;
}

fn modelOptedInManagedDeinit(comptime Model: type) bool {
    if (!@hasDecl(Model, "managed_model_deinit")) return false;
    if (@TypeOf(Model.managed_model_deinit) != bool) {
        @compileError("shadow: Model.managed_model_deinit must be a bool");
    }
    return Model.managed_model_deinit;
}

fn stateHasDeinit(comptime StateT: type) bool {
    return switch (@typeInfo(StateT)) {
        .@"struct", .@"union", .@"enum", .@"opaque" => @hasDecl(StateT, "deinit"),
        else => false,
    };
}

fn initModel(
    comptime Model: type,
    comptime StateT: type,
    model_allocator: std.mem.Allocator,
    near_limit: ?env.NearLimitConfig,
) anyerror!StateT {
    if (near_limit) |cfg| {
        if (comptime !@hasDecl(Model, "initNearLimit")) {
            @panic("ShadowRunner: near_limit configured but Model does not declare initNearLimit");
        }
        const fn_info = @typeInfo(@TypeOf(Model.initNearLimit)).@"fn";
        if (fn_info.param_types.len == 1) {
            if (fn_info.param_types[0]) |Param0| {
                if (Param0 != env.NearLimitConfig) {
                    @compileError("shadow: 1-arg Model.initNearLimit must take (NearLimitConfig)");
                }
            }
            const raw = Model.initNearLimit(cfg);
            return if (@typeInfo(@TypeOf(raw)) == .error_union) try raw else raw;
        } else if (fn_info.param_types.len == 2) {
            if (fn_info.param_types[0]) |Param0| {
                if (Param0 != std.mem.Allocator) {
                    @compileError("shadow: 2-arg Model.initNearLimit must take (std.mem.Allocator, NearLimitConfig)");
                }
            }
            if (fn_info.param_types[1]) |Param1| {
                if (Param1 != env.NearLimitConfig) {
                    @compileError("shadow: 2-arg Model.initNearLimit must take (std.mem.Allocator, NearLimitConfig)");
                }
            }
            const raw = Model.initNearLimit(model_allocator, cfg);
            return if (@typeInfo(@TypeOf(raw)) == .error_union) try raw else raw;
        }
        @compileError("shadow: Model.initNearLimit must take (NearLimitConfig) or (std.mem.Allocator, NearLimitConfig)");
    }

    const fn_info = @typeInfo(@TypeOf(Model.init)).@"fn";
    if (fn_info.param_types.len == 0) {
        const raw = Model.init();
        return if (@typeInfo(@TypeOf(raw)) == .error_union) try raw else raw;
    } else if (fn_info.param_types.len == 1) {
        if (fn_info.param_types[0]) |Param0| {
            if (Param0 != std.mem.Allocator) {
                @compileError("shadow: 1-arg Model.init parameter must be std.mem.Allocator");
            }
        }
        const raw = Model.init(model_allocator);
        return if (@typeInfo(@TypeOf(raw)) == .error_union) try raw else raw;
    }
    @compileError("shadow: Model.init must take () or (std.mem.Allocator)");
}

fn deinitModelWithAllocator(
    comptime Model: type,
    comptime StateT: type,
    model_ptr: *StateT,
    model_allocator: std.mem.Allocator,
) void {
    const model_has_deinit = comptime @hasDecl(Model, "deinit");
    const state_has_deinit = comptime stateHasDeinit(StateT);
    if (comptime Model != StateT and model_has_deinit and state_has_deinit) {
        @compileError("shadow: ambiguous dual Model.deinit and Model.State.deinit declarations; define only one");
    }
    if (comptime model_has_deinit) {
        const fn_info = @typeInfo(@TypeOf(Model.deinit)).@"fn";
        if (fn_info.param_types.len == 1) {
            if (fn_info.param_types[0] != *StateT) {
                @compileError("shadow: 1-arg Model.deinit must take (*State)");
            }
            Model.deinit(model_ptr);
            return;
        } else if (fn_info.param_types.len == 2) {
            if (fn_info.param_types[0] != *StateT or fn_info.param_types[1] != std.mem.Allocator) {
                @compileError("shadow: 2-arg Model.deinit must take (*State, std.mem.Allocator)");
            }
            Model.deinit(model_ptr, model_allocator);
            return;
        }
        @compileError("shadow: Model.deinit must take (*State) or (*State, std.mem.Allocator)");
    } else if (comptime state_has_deinit) {
        const fn_info = @typeInfo(@TypeOf(StateT.deinit)).@"fn";
        if (fn_info.param_types.len == 1) {
            if (fn_info.param_types[0] != *StateT) {
                @compileError("shadow: 1-arg Model.State.deinit must take (*State)");
            }
            model_ptr.deinit();
            return;
        } else if (fn_info.param_types.len == 2) {
            if (fn_info.param_types[0] != *StateT or fn_info.param_types[1] != std.mem.Allocator) {
                @compileError("shadow: 2-arg Model.State.deinit must take (*State, std.mem.Allocator)");
            }
            model_ptr.deinit(model_allocator);
            return;
        }
        @compileError("shadow: Model.State.deinit must take (*State) or (*State, std.mem.Allocator)");
    }
}

fn deinitModelManagedNoAlloc(
    comptime Model: type,
    comptime StateT: type,
    model_ptr: *StateT,
) void {
    const model_has_deinit = comptime @hasDecl(Model, "deinit");
    const state_has_deinit = comptime stateHasDeinit(StateT);
    if (comptime Model != StateT and model_has_deinit and state_has_deinit) {
        @compileError("shadow: ambiguous dual Model.deinit and Model.State.deinit declarations; define only one");
    }
    if (comptime model_has_deinit) {
        const fn_info = @typeInfo(@TypeOf(Model.deinit)).@"fn";
        if (fn_info.param_types.len != 1 or fn_info.param_types[0] != *StateT) {
            @compileError("shadow: non-allocator Model.deinit (with managed_model_deinit = true) must take (*State)");
        }
        Model.deinit(model_ptr);
        return;
    } else if (comptime state_has_deinit) {
        const fn_info = @typeInfo(@TypeOf(StateT.deinit)).@"fn";
        if (fn_info.param_types.len != 1 or fn_info.param_types[0] != *StateT) {
            @compileError("shadow: non-allocator Model.State.deinit (with managed_model_deinit = true) must take (*State)");
        }
        model_ptr.deinit();
        return;
    }
}

/// Releases runner-owned model state when either (a) the model was initialized
/// via an allocator-taking constructor (`Model.init(allocator)` or
/// `Model.initNearLimit(allocator, cfg)`), or (b) a non-allocator model
/// explicitly opted in via `pub const managed_model_deinit = true;`.
/// Legacy non-allocator models without `managed_model_deinit = true` are left
/// untouched so unrelated `deinit` helpers or borrowed handles are unaffected.
fn deinitModel(
    comptime Model: type,
    comptime StateT: type,
    model_ptr: *StateT,
    model_allocator: std.mem.Allocator,
    used_allocator: bool,
) void {
    if (used_allocator) {
        if (comptime modelInitTakesAllocator(Model) or modelNearLimitTakesAllocator(Model)) {
            deinitModelWithAllocator(Model, StateT, model_ptr, model_allocator);
        }
    } else if (comptime modelOptedInManagedDeinit(Model)) {
        deinitModelManagedNoAlloc(Model, StateT, model_ptr);
    }
}

fn initSut(comptime Sut: type, env_ptr: *env.Env, near_limit: ?env.NearLimitConfig) anyerror!Sut {
    if (near_limit) |cfg| {
        if (comptime !@hasDecl(Sut, "initNearLimit")) {
            @panic("ShadowRunner: near_limit configured but Sut does not declare initNearLimit");
        }
        const fn_info = @typeInfo(@TypeOf(Sut.initNearLimit)).@"fn";
        if (fn_info.param_types.len != 2) {
            @compileError("shadow: Sut.initNearLimit must take (*Env, NearLimitConfig) or (std.mem.Allocator, NearLimitConfig)");
        }
        const FirstParam = fn_info.param_types[0].?;
        const RetT = fn_info.return_type.?;
        const is_err = @typeInfo(RetT) == .error_union;
        if (FirstParam == *env.Env) {
            return if (is_err) try Sut.initNearLimit(env_ptr, cfg) else Sut.initNearLimit(env_ptr, cfg);
        } else if (FirstParam == std.mem.Allocator) {
            return if (is_err) try Sut.initNearLimit(env_ptr.allocator(), cfg) else Sut.initNearLimit(env_ptr.allocator(), cfg);
        }
        @compileError("shadow: Sut.initNearLimit first parameter must be *Env or std.mem.Allocator");
    }

    const fn_info = @typeInfo(@TypeOf(Sut.init)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_err = @typeInfo(RetT) == .error_union;
    if (fn_info.param_types.len == 0) {
        return if (is_err) try Sut.init() else Sut.init();
    } else if (fn_info.param_types.len == 1) {
        const FirstParam = fn_info.param_types[0].?;
        if (FirstParam == *env.Env) {
            return if (is_err) try Sut.init(env_ptr) else Sut.init(env_ptr);
        } else if (FirstParam == std.mem.Allocator) {
            return if (is_err) try Sut.init(env_ptr.allocator()) else Sut.init(env_ptr.allocator());
        }
        @compileError("shadow: Sut.init parameter must be *Env or std.mem.Allocator");
    }
    @compileError("shadow: Sut.init must take 0 or 1 parameters");
}

fn deinitSut(comptime Sut: type, sut_ptr: *Sut) void {
    if (comptime @hasDecl(Sut, "deinit")) {
        sut_ptr.deinit();
    }
}

fn callSutStep(comptime Sut: type, comptime Action: type, sut_ptr: *Sut, env_ptr: *env.Env, action: Action) ?[]const u8 {
    const fn_info = @typeInfo(@TypeOf(Sut.step)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_err = @typeInfo(RetT) == .error_union;

    if (fn_info.param_types.len == 3) {
        if (is_err) {
            sut_ptr.step(env_ptr, action) catch |err| return @errorName(err);
        } else {
            sut_ptr.step(env_ptr, action);
        }
        return null;
    } else if (fn_info.param_types.len == 2) {
        if (is_err) {
            sut_ptr.step(action) catch |err| return @errorName(err);
        } else {
            sut_ptr.step(action);
        }
        return null;
    }
    @compileError("shadow: Sut.step must take (*Sut, *Env, Action) or (*Sut, Action)");
}

fn callModelStep(
    comptime Model: type,
    comptime StateT: type,
    comptime Action: type,
    state_ptr: *StateT,
    clock_ptr: *const env.VirtualClock,
    fault_reader_ptr: *env.StepFaultReader,
    action: Action,
) ?[]const u8 {
    const fn_info = @typeInfo(@TypeOf(Model.step)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_err = @typeInfo(RetT) == .error_union;

    if (fn_info.param_types.len == 2) {
        if (is_err) {
            Model.step(state_ptr, action) catch |err| return @errorName(err);
        } else {
            Model.step(state_ptr, action);
        }
        return null;
    } else if (fn_info.param_types.len == 3) {
        const MidParam = fn_info.param_types[1].?;
        if (MidParam == *const env.VirtualClock) {
            if (is_err) {
                Model.step(state_ptr, clock_ptr, action) catch |err| return @errorName(err);
            } else {
                Model.step(state_ptr, clock_ptr, action);
            }
            return null;
        } else if (MidParam == *env.StepFaultReader) {
            if (is_err) {
                Model.step(state_ptr, fault_reader_ptr, action) catch |err| return @errorName(err);
            } else {
                Model.step(state_ptr, fault_reader_ptr, action);
            }
            return null;
        } else if (MidParam == *env.StepFaultCursor or MidParam == *const env.StepFaultCursor) {
            if (is_err) {
                Model.step(state_ptr, &fault_reader_ptr.cursor, action) catch |err| return @errorName(err);
            } else {
                Model.step(state_ptr, &fault_reader_ptr.cursor, action);
            }
            return null;
        }
        @compileError("shadow: 3-arg Model.step middle parameter must be *const VirtualClock, *StepFaultReader, or *StepFaultCursor");
    } else if (fn_info.param_types.len == 4) {
        const ThirdParam = fn_info.param_types[2] orelse *env.StepFaultCursor;
        if (ThirdParam == *env.StepFaultReader) {
            if (is_err) {
                Model.step(state_ptr, clock_ptr, fault_reader_ptr, action) catch |err| return @errorName(err);
            } else {
                Model.step(state_ptr, clock_ptr, fault_reader_ptr, action);
            }
            return null;
        }
        if (is_err) {
            Model.step(state_ptr, clock_ptr, &fault_reader_ptr.cursor, action) catch |err| return @errorName(err);
        } else {
            Model.step(state_ptr, clock_ptr, &fault_reader_ptr.cursor, action);
        }
        return null;
    }
    @compileError("shadow: Model.step must take 2, 3, or 4 parameters");
}

fn callModelOnOom(comptime Model: type, comptime StateT: type, comptime Action: type, state_ptr: *StateT, action: Action) void {
    if (comptime @hasDecl(Model, "onOom")) {
        const fn_info = @typeInfo(@TypeOf(Model.onOom)).@"fn";
        if (fn_info.param_types.len == 2) {
            Model.onOom(state_ptr, action);
        } else if (fn_info.param_types.len == 1) {
            Model.onOom(state_ptr);
        } else {
            @compileError("shadow: Model.onOom must take (*State, Action) or (*State)");
        }
    }
}

/// Two-tier verification runner that steps a pure reference `Model` alongside a
/// mutable `Sut` under a deterministic `Env` seam.
///
/// Enforces:
/// - Paired `init` / `initNearLimit` construction (supporting optional `std.mem.Allocator`
///   injection for growable reference models and optional `Model.deinit` / `State.deinit` teardown).
/// - Model-driven rejection atomicity: invalid actions are fed to both `Model`
///   and `Sut` (never filtered out), asserting identical error names and
///   `canonicalEql(sut.projectToModel(), model)` after every step.
/// - Step-scoped OOM, stream, disk, and dual-clock fault injection via
///   `Env.beginStep` / `Env.endStep`, verifying allocation balance (zero
///   leaked bytes on injected OOM) and valid post-OOM domain state.
/// - Direct integration with `shrink.shrinkTrace` and `std.testing.fuzz`.
///
/// Execution boundary: `ShadowRunner` executes `Sut` in-process, so Zig safety
/// panics (`@panic`, `unreachable`, integer overflow, or bounds checks) abort
/// the test process rather than returning a `RunSummary`. When panic-, signal-,
/// or hang-safe capture (`FailureKind.crash` / `FailureKind.timeout`) is
/// required, run the SUT out-of-process through `diff.SbppDriver(Action)`
/// (`runTrace` / `compareChildren` and `shrinkChildFailure` /
/// `shrinkCrossBinaryFailure`) over SBPP.
///
/// Lifetime contract: 1-arg `checkInvariants(state)` and 2-arg
/// `mismatchId(expected, actual)` hooks must return static string literals (or
/// slices that outlive `RunSummary` after `Sut.deinit` runs), matching
/// `@errorName` and comptime `inv_*` declaration names. Buffer-backed 2-arg
/// `checkInvariants(state, buf: []u8)` and 3-arg
/// `mismatchId(expected, actual, buf: []u8)` hooks write into a runner-owned
/// scratch buffer (`ShadowConfig.id_buffer` or a thread-local buffer) valid
/// until the next `ShadowRunner` run on the same thread; callers retaining a
/// `FailureSignature` across runs should duplicate it via
/// `FailureSignature.dupe` (done automatically by `shrink.shrinkTrace` and
/// `ShadowRunner.shrinkFailure`).
pub fn ShadowRunner(comptime Model: type, comptime Sut: type, comptime Action: type) type {
    const StateT = ModelStateType(Model);
    comptime {
        if (!trace.isSerializableActionType(Action)) {
            @compileError("shadow: Action must be a serializable value type: " ++ @typeName(Action));
        }
        if (!hash.isCanonicalType(StateT)) {
            @compileError("shadow: Model state must be a canonical hashable type: " ++ @typeName(StateT));
        }
        if (!@hasDecl(Model, "init")) {
            @compileError("shadow: Model must declare pub fn init() or pub fn init(std.mem.Allocator)");
        }
        if (!@hasDecl(Model, "step")) {
            @compileError("shadow: Model must declare pub fn step(...)");
        }
        if (!@hasDecl(Sut, "init")) {
            @compileError("shadow: Sut must declare pub fn init(...)");
        }
        if (!@hasDecl(Sut, "step")) {
            @compileError("shadow: Sut must declare pub fn step(...)");
        }
        if (!@hasDecl(Sut, "projectToModel")) {
            @compileError("shadow: Sut must declare pub fn projectToModel(*const Sut) State");
        }
    }

    return struct {
        const Self = @This();
        pub const State = StateT;
        pub const Step = trace.TraceStep(Action);

        pub const FuzzContext = struct {
            allocator: std.mem.Allocator,
            config: ShadowConfig = .{},
            /// When true, `fuzzTestOne` logs the failing `FailureInfo` and
            /// formatted failing trace prefix via `std.log.err` before
            /// returning `error.ShadowVerificationFailed`. Set to `false` in
            /// negative tests that deliberately catch `error.ShadowVerificationFailed`,
            /// since Zig's default test runner treats `std.log.err` output as a
            /// test-run failure.
            log_failures: bool = true,
            /// Optional callback invoked on failure before `fuzzTestOne`
            /// returns `error.ShadowVerificationFailed`. Receives the
            /// `RunSummary` and the exact failing prefix slice
            /// (`steps[0..summary.steps_executed]`), which is valid for the
            /// duration of the callback.
            on_failure: ?*const fn (
                ctx: ?*anyopaque,
                summary: RunSummary,
                failing_prefix: []const Step,
            ) void = null,
            on_failure_ctx: ?*anyopaque = null,
        };

        fn startupErrorSummaryFor(origin: FailureOrigin, err: anyerror) RunSummary {
            return .{
                .passed = false,
                .steps_executed = 0,
                .oom_injections = 0,
                .expected_rejections = 0,
                .failure = .{
                    .step_index = 0,
                    .initial_state_failure = true,
                    .signature = .{
                        .failure_kind = .startup_error,
                        .origin = origin,
                        .oom_injected = false,
                        .error_code = @errorName(err),
                    },
                },
            };
        }

        fn startupErrorSummary(err: anyerror) RunSummary {
            return startupErrorSummaryFor(.sut, err);
        }

        fn checkInitialState(
            env_inst: *env.Env,
            init_clock: env.VirtualClock,
            model: *const StateT,
            sut: *const Sut,
            config: ShadowConfig,
        ) ?RunSummary {
            if (env_inst.clock.mono_ns != init_clock.mono_ns or
                env_inst.clock.wall_ns != init_clock.wall_ns)
            {
                env_inst.clock = init_clock;
                return .{
                    .passed = false,
                    .steps_executed = 0,
                    .oom_injections = 0,
                    .expected_rejections = 0,
                    .failure = .{
                        .step_index = 0,
                        .initial_state_failure = true,
                        .signature = .{
                            .failure_kind = .invariant_violation,
                            .origin = .sut,
                            .oom_injected = false,
                            .failed_invariant_id = "sut_clock_mutation",
                        },
                    },
                };
            }

            if (config.check_initial_state) {
                const init_proj = sut.projectToModel();
                const id_buf = resolveIdBuffer(config);
                const detail_buf = resolveDetailBuffer(config, id_buf);
                if (!hash.canonicalEql(init_proj, model.*)) {
                    return .{
                        .passed = false,
                        .steps_executed = 0,
                        .oom_injections = 0,
                        .expected_rejections = 0,
                        .failure = .{
                            .step_index = 0,
                            .initial_state_failure = true,
                            .signature = .{
                                .failure_kind = .state_mismatch,
                                .origin = .sut,
                                .oom_injected = false,
                                .failed_invariant_id = projectionMismatchId(Model, StateT, model, &init_proj, id_buf),
                            },
                            .mismatch_detail = formatProjectionMismatchDetail(StateT, model, &init_proj, detail_buf),
                        },
                    };
                }
                if (checkModelInvariants(Model, StateT, model, id_buf)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = 0,
                        .oom_injections = 0,
                        .expected_rejections = 0,
                        .failure = .{
                            .step_index = 0,
                            .initial_state_failure = true,
                            .signature = .{
                                .failure_kind = .invariant_violation,
                                .origin = .model,
                                .oom_injected = false,
                                .failed_invariant_id = inv_name,
                            },
                        },
                    };
                }
                if (checkSutInvariants(Sut, sut, id_buf)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = 0,
                        .oom_injections = 0,
                        .expected_rejections = 0,
                        .failure = .{
                            .step_index = 0,
                            .initial_state_failure = true,
                            .signature = .{
                                .failure_kind = .invariant_violation,
                                .origin = .sut,
                                .oom_injected = false,
                                .failed_invariant_id = inv_name,
                            },
                        },
                    };
                }
            }

            return null;
        }

        fn executeStep(
            env_inst: *env.Env,
            model: *StateT,
            sut: *Sut,
            step: Step,
            idx: usize,
            oom_injections: *usize,
            expected_rejections: *usize,
            faults: *FaultCoverage,
            id_buf: []u8,
            detail_buf: []u8,
        ) ?RunSummary {
            if (step.fault_plan.oomIndex() != null) {
                faults.oom_scheduled += 1;
            }
            if (step.fault_plan.streamKind() != .none) {
                faults.stream_scheduled += 1;
            }
            if (step.fault_plan.diskKind() != .none) {
                faults.disk_scheduled += 1;
            }

            const pre_live_bytes = env_inst.alloc.liveBytes();
            env_inst.beginStep(step.fault_plan);
            // Snapshot the planned clock after beginStep and before the SUT
            // runs; any SUT-side clock mutation is a SUT-origin violation.
            const step_clock = env_inst.clock;
            const sut_err = callSutStep(Sut, Action, sut, env_inst, step.action);
            const clock_mutated = env_inst.clock.mono_ns != step_clock.mono_ns or
                env_inst.clock.wall_ns != step_clock.wall_ns;
            env_inst.clock = step_clock;
            const odo = env_inst.endStep();

            if (odo.oom_injected) {
                oom_injections.* += 1;
                faults.oom_reached += 1;
            }
            if (odo.reachedPlannedStreamFault(step.fault_plan)) {
                faults.sut_stream_reached += 1;
            }
            if (odo.reachedPlannedDiskFault(step.fault_plan)) {
                faults.sut_disk_reached += 1;
            }

            if (clock_mutated) {
                return .{
                    .passed = false,
                    .steps_executed = idx + 1,
                    .oom_injections = oom_injections.*,
                    .expected_rejections = expected_rejections.*,
                    .faults = faults.*,
                    .failure = .{
                        .step_index = idx,
                        .oom_injected = odo.oom_injected,
                        .signature = .{
                            .failure_kind = .invariant_violation,
                            .origin = .sut,
                            .oom_injected = odo.oom_injected,
                            .failed_invariant_id = "sut_clock_mutation",
                            .error_code = sut_err orelse "",
                        },
                    },
                };
            }

            const is_injected_oom = odo.oom_injected and
                sut_err != null and
                std.mem.eql(u8, sut_err.?, "OutOfMemory");

            if (is_injected_oom) {
                // Check allocation balance independently of projection parity so
                // partial allocations leaked before an injected OOM fail in
                // RunSummary and are visible to shrinkOracle.
                if (env_inst.alloc.liveBytes() > pre_live_bytes) {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections.*,
                        .expected_rejections = expected_rejections.*,
                        .faults = faults.*,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = true,
                            .signature = .{
                                .failure_kind = .oom_corruption,
                                .origin = .sut,
                                .oom_injected = true,
                                .failed_invariant_id = "oom_allocation_leak",
                                .error_code = "OutOfMemory",
                            },
                        },
                    };
                }

                callModelOnOom(Model, StateT, Action, model, step.action);

                const projected = sut.projectToModel();
                if (!hash.canonicalEql(projected, model.*)) {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections.*,
                        .expected_rejections = expected_rejections.*,
                        .faults = faults.*,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = true,
                            .signature = .{
                                .failure_kind = .oom_corruption,
                                .origin = .sut,
                                .oom_injected = true,
                                .failed_invariant_id = projectionMismatchId(Model, StateT, model, &projected, id_buf),
                                .error_code = "OutOfMemory",
                            },
                            .mismatch_detail = formatProjectionMismatchDetail(StateT, model, &projected, detail_buf),
                        },
                    };
                }
                if (checkModelInvariants(Model, StateT, model, id_buf)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections.*,
                        .expected_rejections = expected_rejections.*,
                        .faults = faults.*,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = true,
                            .signature = .{
                                .failure_kind = .oom_corruption,
                                .origin = .model,
                                .oom_injected = true,
                                .failed_invariant_id = inv_name,
                                .error_code = "OutOfMemory",
                            },
                        },
                    };
                }
                if (checkSutInvariants(Sut, sut, id_buf)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections.*,
                        .expected_rejections = expected_rejections.*,
                        .faults = faults.*,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = true,
                            .signature = .{
                                .failure_kind = .oom_corruption,
                                .origin = .sut,
                                .oom_injected = true,
                                .failed_invariant_id = inv_name,
                                .error_code = "OutOfMemory",
                            },
                        },
                    };
                }
                return null;
            }

            var model_faults = env.StepFaultReader.init(step.fault_plan);
            const model_err = callModelStep(
                Model,
                StateT,
                Action,
                model,
                &step_clock,
                &model_faults,
                step.action,
            );
            if (model_faults.reachedInitialPlannedStreamFault()) {
                faults.model_stream_reached += 1;
            }
            if (model_faults.reachedInitialPlannedDiskFault()) {
                faults.model_disk_reached += 1;
            }

            if (model_err == null and sut_err != null) {
                return .{
                    .passed = false,
                    .steps_executed = idx + 1,
                    .oom_injections = oom_injections.*,
                    .expected_rejections = expected_rejections.*,
                    .faults = faults.*,
                    .failure = .{
                        .step_index = idx,
                        .oom_injected = odo.oom_injected,
                        .signature = .{
                            .failure_kind = .unexpected_sut_error,
                            .origin = .sut,
                            .oom_injected = odo.oom_injected,
                            .error_code = sut_err.?,
                        },
                    },
                };
            }
            if (model_err != null and sut_err == null) {
                return .{
                    .passed = false,
                    .steps_executed = idx + 1,
                    .oom_injections = oom_injections.*,
                    .expected_rejections = expected_rejections.*,
                    .faults = faults.*,
                    .failure = .{
                        .step_index = idx,
                        .oom_injected = odo.oom_injected,
                        .signature = .{
                            .failure_kind = .missing_expected_error,
                            .origin = .sut,
                            .oom_injected = odo.oom_injected,
                            .expected_error_code = model_err.?,
                            .error_code = model_err.?,
                        },
                    },
                };
            }
            if (model_err != null and sut_err != null) {
                if (!std.mem.eql(u8, model_err.?, sut_err.?)) {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections.*,
                        .expected_rejections = expected_rejections.*,
                        .faults = faults.*,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = odo.oom_injected,
                            .signature = .{
                                .failure_kind = .error_mismatch,
                                .origin = .sut,
                                .oom_injected = odo.oom_injected,
                                .error_code = sut_err.?,
                                .expected_error_code = model_err.?,
                            },
                        },
                    };
                }
                expected_rejections.* += 1;
            }

            const projected = sut.projectToModel();
            if (!hash.canonicalEql(projected, model.*)) {
                return .{
                    .passed = false,
                    .steps_executed = idx + 1,
                    .oom_injections = oom_injections.*,
                    .expected_rejections = expected_rejections.*,
                    .faults = faults.*,
                    .failure = .{
                        .step_index = idx,
                        .oom_injected = odo.oom_injected,
                        .signature = .{
                            .failure_kind = .state_mismatch,
                            .origin = .sut,
                            .oom_injected = odo.oom_injected,
                            .failed_invariant_id = projectionMismatchId(Model, StateT, model, &projected, id_buf),
                        },
                        .mismatch_detail = formatProjectionMismatchDetail(StateT, model, &projected, detail_buf),
                    },
                };
            }

            if (checkModelInvariants(Model, StateT, model, id_buf)) |inv_name| {
                return .{
                    .passed = false,
                    .steps_executed = idx + 1,
                    .oom_injections = oom_injections.*,
                    .expected_rejections = expected_rejections.*,
                    .faults = faults.*,
                    .failure = .{
                        .step_index = idx,
                        .oom_injected = odo.oom_injected,
                        .signature = .{
                            .failure_kind = .invariant_violation,
                            .origin = .model,
                            .oom_injected = odo.oom_injected,
                            .failed_invariant_id = inv_name,
                        },
                    },
                };
            }
            if (checkSutInvariants(Sut, sut, id_buf)) |inv_name| {
                return .{
                    .passed = false,
                    .steps_executed = idx + 1,
                    .oom_injections = oom_injections.*,
                    .expected_rejections = expected_rejections.*,
                    .faults = faults.*,
                    .failure = .{
                        .step_index = idx,
                        .oom_injected = odo.oom_injected,
                        .signature = .{
                            .failure_kind = .invariant_violation,
                            .origin = .sut,
                            .oom_injected = odo.oom_injected,
                            .failed_invariant_id = inv_name,
                        },
                    },
                };
            }

            return null;
        }

        fn finalizeDeinit(
            env_inst: *env.Env,
            sut: *Sut,
            sut_deinited: *bool,
            steps_executed: usize,
            oom_injections: usize,
            expected_rejections: usize,
            faults: FaultCoverage,
        ) RunSummary {
            env_inst.alloc.disarm();
            env_inst.alloc.clearOdometer();
            deinitSut(Sut, sut);
            sut_deinited.* = true;

            if (env_inst.alloc.liveBytes() > 0) {
                return .{
                    .passed = false,
                    .steps_executed = steps_executed,
                    .oom_injections = oom_injections,
                    .expected_rejections = expected_rejections,
                    .faults = faults,
                    .failure = .{
                        .step_index = if (steps_executed > 0) steps_executed - 1 else 0,
                        .oom_injected = false,
                        .signature = .{
                            .failure_kind = .invariant_violation,
                            .origin = .sut,
                            .oom_injected = false,
                            .failed_invariant_id = "allocation_leak_on_deinit",
                        },
                    },
                };
            }

            return .{
                .passed = true,
                .steps_executed = steps_executed,
                .oom_injections = oom_injections,
                .expected_rejections = expected_rejections,
                .faults = faults,
            };
        }

        fn deinitSutEarly(env_inst: *env.Env, sut: *Sut, sut_deinited: *bool) void {
            if (!sut_deinited.*) {
                env_inst.alloc.disarm();
                env_inst.alloc.clearOdometer();
                deinitSut(Sut, sut);
                sut_deinited.* = true;
            }
        }

        fn trimGeneratedSteps(
            allocator: std.mem.Allocator,
            generated: []Step,
            keep_len: usize,
        ) error{OutOfMemory}![]Step {
            if (keep_len >= generated.len) return generated;
            if (keep_len == 0) {
                allocator.free(generated);
                return &.{};
            }
            if (allocator.resize(generated, keep_len)) {
                return generated[0..keep_len];
            }
            return allocator.realloc(generated, keep_len);
        }

        /// Executes `steps` against a fresh `(Env, Model, Sut)` triple, verifying
        /// outcome parity, projected-state equality, allocation balance on
        /// injected OOM, and all `inv_*` predicates after every step.
        pub fn runTrace(steps: []const Step, config: ShadowConfig) RunSummary {
            var env_inst = env.Env.init(.{
                .seed = config.seed,
                .backing_allocator = config.backing_allocator,
                .initial_mono_ns = config.initial_mono_ns,
                .initial_wall_ns = config.initial_wall_ns,
            });

            const model_used_alloc = if (config.near_limit != null)
                comptime modelNearLimitTakesAllocator(Model)
            else
                comptime modelInitTakesAllocator(Model);
            const model_alloc = resolveModelAllocator(config);
            var model = initModel(Model, StateT, model_alloc, config.near_limit) catch |err| {
                return startupErrorSummaryFor(.model, err);
            };
            defer deinitModel(Model, StateT, &model, model_alloc, model_used_alloc);
            const init_clock = env_inst.clock;
            var sut = initSut(Sut, &env_inst, config.near_limit) catch |err| {
                return startupErrorSummary(err);
            };
            var sut_deinited = false;
            defer {
                if (!sut_deinited) {
                    env_inst.alloc.disarm();
                    env_inst.alloc.clearOdometer();
                    deinitSut(Sut, &sut);
                }
            }

            if (checkInitialState(&env_inst, init_clock, &model, &sut, config)) |fail_summary| {
                return fail_summary;
            }

            var oom_injections: usize = 0;
            var expected_rejections: usize = 0;
            var faults: FaultCoverage = .{};

            const id_buf = resolveIdBuffer(config);
            const detail_buf = resolveDetailBuffer(config, id_buf);
            for (steps, 0..) |step, idx| {
                if (executeStep(
                    &env_inst,
                    &model,
                    &sut,
                    step,
                    idx,
                    &oom_injections,
                    &expected_rejections,
                    &faults,
                    id_buf,
                    detail_buf,
                )) |fail_summary| {
                    return fail_summary;
                }
            }

            return finalizeDeinit(
                &env_inst,
                &sut,
                &sut_deinited,
                steps.len,
                oom_injections,
                expected_rejections,
                faults,
            );
        }

        /// Oracle adapter suitable for passing directly to `shrink.shrinkTrace`.
        pub fn shrinkOracle(config: ShadowConfig, steps: []const Step) ?FailureSignature {
            var oracle_cfg = config;
            oracle_cfg.detail_buffer = &.{};
            return runTrace(steps, oracle_cfg).signature();
        }

        /// Convenience wrapper that shrinks a failing trace while locking onto
        /// the original `FailureSignature`.
        pub fn shrinkFailure(
            allocator: std.mem.Allocator,
            original_steps: []const Step,
            expected_signature: ?FailureSignature,
            shadow_config: ShadowConfig,
            shrink_config: shrink.ShrinkConfig,
        ) anyerror!shrink.ShrinkResult(Action) {
            return shrink.shrinkTrace(
                Action,
                allocator,
                original_steps,
                expected_signature,
                shrink_config,
                shadow_config,
                shrinkOracle,
            );
        }

        /// Generates a deterministic `SplitMix64`-driven trace of `step_count`
        /// steps via `nextStep(gen_ctx, &prng, step_idx)` and executes it under
        /// `runTrace`. On failure, the returned `steps` slice is trimmed to the
        /// exact failing prefix (`0..summary.steps_executed`).
        pub fn runSeeded(
            allocator: std.mem.Allocator,
            seed: u64,
            step_count: usize,
            config: ShadowConfig,
            gen_ctx: anytype,
            comptime nextStep: fn (ctx: @TypeOf(gen_ctx), prng: *std.Random.SplitMix64, step_idx: usize) Step,
        ) error{OutOfMemory}!SeededRunResult(Action) {
            var prng = std.Random.SplitMix64.init(seed);
            const generated = try allocator.alloc(Step, step_count);
            errdefer allocator.free(generated);

            for (0..step_count) |i| {
                generated[i] = nextStep(gen_ctx, &prng, i);
            }

            const summary = runTrace(generated, config);
            if (!summary.passed and summary.steps_executed < generated.len) {
                const prefix = try trimGeneratedSteps(allocator, generated, summary.steps_executed);
                return .{
                    .summary = summary,
                    .steps = prefix,
                };
            }
            return .{
                .summary = summary,
                .steps = generated,
            };
        }

        /// Generates a deterministic `SplitMix64`-driven trace of up to
        /// `step_count` steps, passing the live reference `*const State` into
        /// `nextStep(gen_ctx, &prng, &model, step_idx)` before each step.
        ///
        /// Because `nextStep` observes the evolving model state (including
        /// after expected rejections and injected OOM rollbacks via `onOom`),
        /// generators can target valid live handles, keys, or deep
        /// state-dependent transitions without blind guessing.
        ///
        /// Every executed step is recorded in the returned `steps` slice so
        /// failures can be replayed identically with `runTrace` and minimized
        /// with `shrinkFailure`. On failure, `steps` is trimmed to the exact
        /// failing prefix (`0..summary.steps_executed`). When using a bounded
        /// `config.backing_allocator`, pass an independent trace `allocator` so
        /// trace storage does not compete with the SUT's memory budget.
        pub fn runGuided(
            allocator: std.mem.Allocator,
            seed: u64,
            step_count: usize,
            config: ShadowConfig,
            gen_ctx: anytype,
            comptime nextStep: fn (
                ctx: @TypeOf(gen_ctx),
                prng: *std.Random.SplitMix64,
                model_state: *const State,
                step_idx: usize,
            ) Step,
        ) error{OutOfMemory}!SeededRunResult(Action) {
            var prng = std.Random.SplitMix64.init(seed);
            const generated = try allocator.alloc(Step, step_count);
            errdefer allocator.free(generated);

            var env_inst = env.Env.init(.{
                .seed = config.seed,
                .backing_allocator = config.backing_allocator,
                .initial_mono_ns = config.initial_mono_ns,
                .initial_wall_ns = config.initial_wall_ns,
            });

            const model_used_alloc = if (config.near_limit != null)
                comptime modelNearLimitTakesAllocator(Model)
            else
                comptime modelInitTakesAllocator(Model);
            const model_alloc = resolveModelAllocator(config);
            var model = initModel(Model, StateT, model_alloc, config.near_limit) catch |err| {
                const trimmed = try trimGeneratedSteps(allocator, generated, 0);
                return .{
                    .summary = startupErrorSummaryFor(.model, err),
                    .steps = trimmed,
                };
            };
            var model_deinited = false;
            defer {
                if (!model_deinited) {
                    deinitModel(Model, StateT, &model, model_alloc, model_used_alloc);
                }
            }
            const init_clock = env_inst.clock;
            var sut = initSut(Sut, &env_inst, config.near_limit) catch |err| {
                deinitModel(Model, StateT, &model, model_alloc, model_used_alloc);
                model_deinited = true;
                const trimmed = try trimGeneratedSteps(allocator, generated, 0);
                return .{
                    .summary = startupErrorSummary(err),
                    .steps = trimmed,
                };
            };
            var sut_deinited = false;
            defer {
                if (!sut_deinited) {
                    env_inst.alloc.disarm();
                    env_inst.alloc.clearOdometer();
                    deinitSut(Sut, &sut);
                }
            }

            if (checkInitialState(&env_inst, init_clock, &model, &sut, config)) |fail_summary| {
                deinitSutEarly(&env_inst, &sut, &sut_deinited);
                deinitModel(Model, StateT, &model, model_alloc, model_used_alloc);
                model_deinited = true;
                const trimmed = try trimGeneratedSteps(allocator, generated, 0);
                return .{
                    .summary = fail_summary,
                    .steps = trimmed,
                };
            }

            var oom_injections: usize = 0;
            var expected_rejections: usize = 0;
            var faults: FaultCoverage = .{};

            const id_buf = resolveIdBuffer(config);
            const detail_buf = resolveDetailBuffer(config, id_buf);
            for (0..step_count) |idx| {
                const step = nextStep(gen_ctx, &prng, &model, idx);
                generated[idx] = step;
                if (executeStep(
                    &env_inst,
                    &model,
                    &sut,
                    step,
                    idx,
                    &oom_injections,
                    &expected_rejections,
                    &faults,
                    id_buf,
                    detail_buf,
                )) |fail_summary| {
                    deinitSutEarly(&env_inst, &sut, &sut_deinited);
                    deinitModel(Model, StateT, &model, model_alloc, model_used_alloc);
                    model_deinited = true;
                    const trimmed = try trimGeneratedSteps(allocator, generated, fail_summary.steps_executed);
                    return .{
                        .summary = fail_summary,
                        .steps = trimmed,
                    };
                }
            }

            const summary = finalizeDeinit(
                &env_inst,
                &sut,
                &sut_deinited,
                step_count,
                oom_injections,
                expected_rejections,
                faults,
            );
            return .{
                .summary = summary,
                .steps = generated,
            };
        }

        /// Formats a human-readable diagnostic report containing the failing
        /// `FailureInfo` metadata and the formatted failing trace prefix from
        /// `trace.formatTraceAlloc`.
        pub fn formatFailureAlloc(
            allocator: std.mem.Allocator,
            summary: RunSummary,
            failing_prefix: []const Step,
        ) error{OutOfMemory}![]u8 {
            var list: std.ArrayList(u8) = .empty;
            errdefer list.deinit(allocator);

            if (summary.failure) |f| {
                const actual_error = if (f.signature.failure_kind == .missing_expected_error)
                    ""
                else
                    f.signature.error_code;
                try list.print(
                    allocator,
                    "sinebar shadow failure: kind={s} origin={s} step={d} initial={any} oom={any} invariant='{s}' error='{s}' expected_error='{s}' (steps_executed={d})\n",
                    .{
                        @tagName(f.signature.failure_kind),
                        @tagName(f.signature.origin),
                        f.step_index,
                        f.initial_state_failure,
                        f.oom_injected,
                        f.signature.failed_invariant_id,
                        actual_error,
                        f.signature.expected_error_code,
                        summary.steps_executed,
                    },
                );
                if (f.mismatch_detail.len > 0) {
                    try list.print(allocator, "  mismatch: {s}\n", .{f.mismatch_detail});
                }
            } else {
                try list.print(
                    allocator,
                    "sinebar shadow failure: passed={any} steps_executed={d}\n",
                    .{ summary.passed, summary.steps_executed },
                );
            }

            const formatted_trace = try trace.formatTraceAlloc(Action, allocator, failing_prefix);
            defer allocator.free(formatted_trace);
            try list.appendSlice(allocator, formatted_trace);

            return list.toOwnedSlice(allocator);
        }

        /// `std.testing.fuzz` byte bridge: decodes arbitrary fuzz bytes via
        /// `trace.decodeFuzzBytes` (which is total and infallible for any byte
        /// slice) into a bounded `TraceStep(Action)` buffer and runs `runTrace`.
        /// Allocating the step buffer may fail with `error.OutOfMemory`.
        pub fn runFuzzBytes(
            allocator: std.mem.Allocator,
            fuzz_bytes: []const u8,
            config: ShadowConfig,
        ) error{OutOfMemory}!RunSummary {
            const buf = try allocator.alloc(Step, config.max_fuzz_steps);
            defer allocator.free(buf);
            const steps = trace.decodeFuzzBytes(Action, fuzz_bytes, buf);
            return runTrace(steps, config);
        }

        /// Bridges Zig 0.17's `*std.testing.Smith` fuzzer handle into
        /// `runFuzzBytes` using a bounded byte slice.
        pub fn runFuzzSmith(
            allocator: std.mem.Allocator,
            smith: *std.testing.Smith,
            config: ShadowConfig,
        ) error{OutOfMemory}!RunSummary {
            const buf = try allocator.alloc(u8, config.max_fuzz_bytes);
            defer allocator.free(buf);
            const schema_tag: u32 = @truncate(trace.actionSchemaHash(Action));
            const len = smith.sliceWithHash(buf, schema_tag);
            return runFuzzBytes(allocator, buf[0..len], config);
        }

        /// Direct callback for `std.testing.fuzz(Runner.FuzzContext{ ... }, Runner.fuzzTestOne, .{})`.
        ///
        /// On failure, invokes `ctx.on_failure` (if set) and/or logs the
        /// `FailureInfo` and formatted failing trace prefix via `std.log.err`
        /// (when `ctx.log_failures` is true) before returning
        /// `error.ShadowVerificationFailed`.
        pub fn fuzzTestOne(ctx: FuzzContext, smith: *std.testing.Smith) anyerror!void {
            const raw_buf = try ctx.allocator.alloc(u8, ctx.config.max_fuzz_bytes);
            defer ctx.allocator.free(raw_buf);
            const schema_tag: u32 = @truncate(trace.actionSchemaHash(Action));
            const raw_len = smith.sliceWithHash(raw_buf, schema_tag);

            const steps_buf = try ctx.allocator.alloc(Step, ctx.config.max_fuzz_steps);
            defer ctx.allocator.free(steps_buf);
            const steps = trace.decodeFuzzBytes(Action, raw_buf[0..raw_len], steps_buf);

            const summary = runTrace(steps, ctx.config);
            if (!summary.passed) {
                const prefix_len = @min(summary.steps_executed, steps.len);
                const failing_prefix = steps[0..prefix_len];
                // Pre-format the failure report before invoking `ctx.on_failure`
                // so a re-entrant `runTrace`/`shrinkFailure` inside the callback
                // cannot overwrite a shared `default_id_buffer` / `default_detail_buffer`
                // or `ctx.config.id_buffer` / `ctx.config.detail_buffer` before logging.
                const preformatted_report: ?[]u8 = if (ctx.log_failures)
                    formatFailureAlloc(ctx.allocator, summary, failing_prefix) catch null
                else
                    null;
                defer if (preformatted_report) |report| ctx.allocator.free(report);

                if (ctx.on_failure) |cb| {
                    cb(ctx.on_failure_ctx, summary, failing_prefix);
                }
                if (ctx.log_failures) {
                    if (preformatted_report) |report| {
                        std.log.err("{s}", .{report});
                    } else if (summary.failure) |f| {
                        std.log.err(
                            "sinebar shadow failure: kind={s} origin={s} step={d} (trace formatting skipped: OutOfMemory)",
                            .{ @tagName(f.signature.failure_kind), @tagName(f.signature.origin), f.step_index },
                        );
                    } else {
                        std.log.err("sinebar shadow failure: steps_executed={d}", .{summary.steps_executed});
                    }
                }
                return error.ShadowVerificationFailed;
            }
        }
    };
}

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

test "FailureInfo.format and RunSummary.format render readable failure details" {
    const alloc = std.testing.allocator;

    const info = FailureInfo{
        .step_index = 4,
        .initial_state_failure = false,
        .oom_injected = true,
        .signature = .{
            .failure_kind = .invariant_violation,
            .origin = .sut,
            .oom_injected = true,
            .failed_invariant_id = "inv_balance_non_negative",
            .error_code = "OutOfMemory",
        },
    };
    const info_str = try std.fmt.allocPrint(alloc, "{f}", .{info});
    defer alloc.free(info_str);
    try std.testing.expectEqualStrings(
        "step=4 initial=false oom_injected=true signature=(kind=invariant_violation origin=sut oom=true invariant=\"inv_balance_non_negative\" error=\"OutOfMemory\")",
        info_str,
    );

    const passing = RunSummary{
        .passed = true,
        .steps_executed = 12,
        .oom_injections = 2,
        .expected_rejections = 3,
    };
    const passing_str = try std.fmt.allocPrint(alloc, "{f}", .{passing});
    defer alloc.free(passing_str);
    try std.testing.expectEqualStrings(
        "passed=true steps_executed=12 oom_injections=2 expected_rejections=3",
        passing_str,
    );

    const failing = RunSummary{
        .passed = false,
        .steps_executed = 5,
        .oom_injections = 1,
        .expected_rejections = 0,
        .failure = info,
    };
    const failing_str = try std.fmt.allocPrint(alloc, "{f}", .{failing});
    defer alloc.free(failing_str);
    try std.testing.expectEqualStrings(
        "passed=false steps_executed=5 oom_injections=1 expected_rejections=0 failure=(step=4 initial=false oom_injected=true signature=(kind=invariant_violation origin=sut oom=true invariant=\"inv_balance_non_negative\" error=\"OutOfMemory\"))",
        failing_str,
    );

    const missing_run = RunSummary{
        .passed = false,
        .steps_executed = 2,
        .oom_injections = 0,
        .expected_rejections = 0,
        .failure = .{
            .step_index = 1,
            .signature = .{
                .failure_kind = .missing_expected_error,
                .origin = .sut,
                .error_code = "MustReject",
                .expected_error_code = "MustReject",
            },
        },
    };
    const missing_run_str = try std.fmt.allocPrint(alloc, "{f}", .{missing_run});
    defer alloc.free(missing_run_str);
    try std.testing.expectEqualStrings(
        "passed=false steps_executed=2 oom_injections=0 expected_rejections=0 failure=(step=1 initial=false oom_injected=false signature=(kind=missing_expected_error origin=sut oom=false expected_error=\"MustReject\"))",
        missing_run_str,
    );
}

test "default projectionMismatchId descends into fixed-size arrays and optionals without element indices" {
    const Slot = struct {
        id: u16 = 0,
        tombstoned: bool = false,
    };
    const RingState = struct {
        shots: [4]Slot = @splat(.{}),
        optional_slots: [2]?Slot = .{ null, null },
        raw_bytes: [3]u8 = .{ 0, 0, 0 },
    };
    const Action = enum(u8) {
        corrupt_shot_tombstone = 0,
        corrupt_optional_slot_id = 1,
        corrupt_optional_presence = 2,
        corrupt_raw_bytes = 3,
    };

    const Model = struct {
        pub const State = RingState;
        pub fn init() RingState {
            var st: RingState = .{};
            st.optional_slots[1] = .{ .id = 7, .tombstoned = false };
            return st;
        }
        pub fn step(_: *State, _: Action) void {}
    };

    const Sut = struct {
        state: RingState,
        pub fn init(_: *env.Env) @This() {
            return .{ .state = Model.init() };
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .corrupt_shot_tombstone => self.state.shots[3].tombstoned = true,
                .corrupt_optional_slot_id => self.state.optional_slots[1].?.id = 99,
                .corrupt_optional_presence => self.state.optional_slots[1] = null,
                .corrupt_raw_bytes => self.state.raw_bytes[2] = 0xff,
            }
        }
        pub fn projectToModel(self: *const @This()) RingState {
            return self.state;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    const r1 = Runner.runTrace(&.{Runner.Step.init(.corrupt_shot_tombstone)}, .{});
    try std.testing.expect(!r1.passed);
    try std.testing.expectEqual(FailureKind.state_mismatch, r1.failure.?.signature.failure_kind);
    try std.testing.expectEqualStrings("shots.tombstoned", r1.failure.?.signature.failed_invariant_id);

    const r2 = Runner.runTrace(&.{Runner.Step.init(.corrupt_optional_slot_id)}, .{});
    try std.testing.expect(!r2.passed);
    try std.testing.expectEqualStrings("optional_slots.id", r2.failure.?.signature.failed_invariant_id);

    const r3 = Runner.runTrace(&.{Runner.Step.init(.corrupt_optional_presence)}, .{});
    try std.testing.expect(!r3.passed);
    try std.testing.expectEqualStrings("optional_slots", r3.failure.?.signature.failed_invariant_id);

    const r4 = Runner.runTrace(&.{Runner.Step.init(.corrupt_raw_bytes)}, .{});
    try std.testing.expect(!r4.passed);
    try std.testing.expectEqualStrings("raw_bytes", r4.failure.?.signature.failed_invariant_id);
}

test "buffer-backed mismatchId and checkInvariants survive runTrace and shrinkFailure" {
    const Action = union(enum) {
        noop: void,
        trigger_mismatch: u8,
        trigger_model_inv: u8,
        trigger_sut_inv: u8,
    };

    const Model = struct {
        pub const State = struct {
            bucket: u8 = 0,
            bad_model_bucket: u8 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(self: *State, action: Action) void {
            switch (action) {
                .noop => {},
                .trigger_mismatch => |b| self.bucket = b,
                .trigger_model_inv => |b| self.bad_model_bucket = b,
                .trigger_sut_inv => {},
            }
        }
        pub fn mismatchId(expected: *const State, actual: *const State, buf: []u8) []const u8 {
            return std.fmt.bufPrint(buf, "bucket_mismatch:{d}!={d}", .{ expected.bucket, actual.bucket }) catch "bucket_mismatch";
        }
        pub fn checkInvariants(state: *const State, buf: []u8) ?[]const u8 {
            if (state.bad_model_bucket != 0) {
                return std.fmt.bufPrint(buf, "model_inv_bucket_{d}", .{state.bad_model_bucket}) catch "model_inv";
            }
            return null;
        }
    };

    const Sut = struct {
        bucket: u8 = 0,
        bad_model_bucket: u8 = 0,
        bad_sut_tag: u8 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .noop => {},
                .trigger_mismatch => |b| self.bucket = b +% 1,
                .trigger_model_inv => |b| self.bad_model_bucket = b,
                .trigger_sut_inv => |t| self.bad_sut_tag = t,
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{
                .bucket = self.bucket,
                .bad_model_bucket = self.bad_model_bucket,
            };
        }
        pub fn checkInvariants(self: *const @This(), buf: []u8) ?[]const u8 {
            if (self.bad_sut_tag != 0) {
                return std.fmt.bufPrint(buf, "sut_inv_tag_{d}", .{self.bad_sut_tag}) catch "sut_inv";
            }
            return null;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    // 1. Buffer-backed mismatchId with caller-supplied buffer and shrinkFailure.
    var custom_buf: [64]u8 = undefined;
    const trace_steps = [_]Runner.Step{
        Runner.Step.init(.noop),
        Runner.Step.init(.{ .trigger_mismatch = 4 }),
        Runner.Step.init(.noop),
    };
    const res_mismatch = Runner.runTrace(&trace_steps, .{ .id_buffer = &custom_buf });
    try std.testing.expect(!res_mismatch.passed);
    try std.testing.expectEqualStrings("bucket_mismatch:4!=5", res_mismatch.failure.?.signature.failed_invariant_id);

    var shrunk = try Runner.shrinkFailure(
        std.testing.allocator,
        &trace_steps,
        res_mismatch.signature(),
        .{},
        .{ .max_evals = 256, .shrink_payloads = false },
    );
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk.steps.len);
    try std.testing.expectEqualStrings("bucket_mismatch:4!=5", shrunk.signature.failed_invariant_id);

    // 2. Buffer-backed Model.checkInvariants using default thread-local buffer.
    const res_model_inv = Runner.runTrace(&.{Runner.Step.init(.{ .trigger_model_inv = 9 })}, .{});
    try std.testing.expect(!res_model_inv.passed);
    try std.testing.expectEqual(FailureOrigin.model, res_model_inv.failure.?.signature.origin);
    try std.testing.expectEqualStrings("model_inv_bucket_9", res_model_inv.failure.?.signature.failed_invariant_id);

    // 3. Buffer-backed Sut.checkInvariants using default thread-local buffer.
    const res_sut_inv = Runner.runTrace(&.{Runner.Step.init(.{ .trigger_sut_inv = 3 })}, .{});
    try std.testing.expect(!res_sut_inv.passed);
    try std.testing.expectEqual(FailureOrigin.sut, res_sut_inv.failure.?.signature.origin);
    try std.testing.expectEqualStrings("sut_inv_tag_3", res_sut_inv.failure.?.signature.failed_invariant_id);
}

test "checkInvariants and mismatchId accept coercible mutable slice return types (?[]u8 and []u8)" {
    const Action = enum(u8) { trigger_mismatch, trigger_model_inv, trigger_sut_inv };

    const Model = struct {
        pub const State = struct {
            bucket: u8 = 0,
            bad_model: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(self: *State, action: Action) void {
            switch (action) {
                .trigger_mismatch => self.bucket = 7,
                .trigger_model_inv => self.bad_model = true,
                .trigger_sut_inv => {},
            }
        }
        pub fn mismatchId(expected: *const State, actual: *const State, buf: []u8) []u8 {
            return std.fmt.bufPrint(buf, "mut_mismatch:{d}:{d}", .{ expected.bucket, actual.bucket }) catch buf[0..0];
        }
        pub fn checkInvariants(state: *const State, buf: []u8) ?[]u8 {
            if (state.bad_model) {
                return std.fmt.bufPrint(buf, "mut_model_inv", .{}) catch null;
            }
            return null;
        }
    };

    const Sut = struct {
        var static_inv_buf: [16]u8 = "mut_sut_inv_1arg".*;
        bucket: u8 = 0,
        bad_model: bool = false,
        bad_sut: bool = false,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .trigger_mismatch => self.bucket = 8,
                .trigger_model_inv => self.bad_model = true,
                .trigger_sut_inv => self.bad_sut = true,
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .bucket = self.bucket, .bad_model = self.bad_model };
        }
        // 1-arg checkInvariants returning ?[]u8 (regression for strict return-type check).
        pub fn checkInvariants(self: *const @This()) ?[]u8 {
            if (self.bad_sut) return &static_inv_buf;
            return null;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    const r1 = Runner.runTrace(&.{Runner.Step.init(.trigger_mismatch)}, .{});
    try std.testing.expect(!r1.passed);
    try std.testing.expectEqualStrings("mut_mismatch:7:8", r1.failure.?.signature.failed_invariant_id);

    const r2 = Runner.runTrace(&.{Runner.Step.init(.trigger_model_inv)}, .{});
    try std.testing.expect(!r2.passed);
    try std.testing.expectEqualStrings("mut_model_inv", r2.failure.?.signature.failed_invariant_id);

    const r3 = Runner.runTrace(&.{Runner.Step.init(.trigger_sut_inv)}, .{});
    try std.testing.expect(!r3.passed);
    try std.testing.expectEqualStrings("mut_sut_inv_1arg", r3.failure.?.signature.failed_invariant_id);
}

test "fuzzTestOne and shrinkFailure handle re-entrant runTrace sharing default_id_buffer" {
    const Action = union(enum) {
        noop: void,
        fail_a: u8,
        fail_b: u8,
    };

    const Model = struct {
        pub const State = struct {
            val: u8 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(self: *State, action: Action) void {
            switch (action) {
                .noop => {},
                .fail_a => |v| self.val = v,
                .fail_b => |v| self.val = v,
            }
        }
        pub fn mismatchId(expected: *const State, actual: *const State, buf: []u8) []const u8 {
            return std.fmt.bufPrint(buf, "reent:{d}!={d}", .{ expected.val, actual.val }) catch "reent";
        }
    };

    const Sut = struct {
        val: u8 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .noop => {},
                .fail_a => |v| self.val = v +% 1,
                .fail_b => |v| self.val = v +% 2,
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .val = self.val };
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    // 1. Both runTrace and shrinkFailure sharing default_id_buffer (id_buffer == null).
    const trace_steps = [_]Runner.Step{
        Runner.Step.init(.noop),
        Runner.Step.init(.{ .fail_a = 10 }),
        Runner.Step.init(.noop),
    };
    const r = Runner.runTrace(&trace_steps, .{});
    try std.testing.expect(!r.passed);
    try std.testing.expectEqualStrings("reent:10!=11", r.failure.?.signature.failed_invariant_id);

    var shrunk = try Runner.shrinkFailure(
        std.testing.allocator,
        &trace_steps,
        r.signature(),
        .{},
        .{ .max_evals = 256, .shrink_payloads = false },
    );
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk.steps.len);
    try std.testing.expectEqualStrings("reent:10!=11", shrunk.signature.failed_invariant_id);

    // 2. fuzzTestOne where on_failure re-enters shrinkFailure and runTrace on the same thread.
    const Capture = struct {
        shrunk_id: ?[]u8 = null,
        overwrite_id: ?[]u8 = null,

        fn onFailure(raw_ctx: ?*anyopaque, summary: RunSummary, failing_prefix: []const Runner.Step) void {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            if (Runner.shrinkFailure(
                std.testing.allocator,
                failing_prefix,
                summary.signature(),
                .{},
                .{ .max_evals = 256, .shrink_payloads = false },
            )) |res| {
                var owned_res = res;
                defer owned_res.deinit(std.testing.allocator);
                self.shrunk_id = std.testing.allocator.dupe(u8, owned_res.signature.failed_invariant_id) catch null;
            } else |_| {}

            // Explicitly overwrite default_id_buffer with a different mismatch.
            const other = Runner.runTrace(&.{Runner.Step.init(.{ .fail_b = 77 })}, .{});
            if (other.failure) |f| {
                self.overwrite_id = std.testing.allocator.dupe(u8, f.signature.failed_invariant_id) catch null;
            }
        }
    };

    var capture: Capture = .{};
    defer if (capture.shrunk_id) |s| std.testing.allocator.free(s);
    defer if (capture.overwrite_id) |s| std.testing.allocator.free(s);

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
    try std.testing.expect(capture.shrunk_id != null);
    try std.testing.expect(std.mem.startsWith(u8, capture.shrunk_id.?, "reent:"));
    try std.testing.expectEqualStrings("reent:77!=79", capture.overwrite_id.?);
}

test "ShadowRunner populates mismatch_detail with expected and projected field values across structs, arrays, optionals, unions, canonicalView, and truncation" {
    const Mode = enum(u8) { idle = 0, active = 1 };
    const Payload = union(enum) {
        none: void,
        count: u16,
    };
    const Slot = struct {
        id: u16 = 0,
        tombstoned: bool = false,
    };
    const DemoState = struct {
        mode: Mode = .idle,
        shots: [4]Slot = @splat(.{}),
        opt_slot: ?Slot = null,
        payload: Payload = .none,
    };
    const Action = enum(u8) {
        bad_enum,
        bad_array_field,
        bad_optional_presence,
        bad_union_payload,
        bad_union_tag,
    };

    const Model = struct {
        pub const State = DemoState;
        pub fn init() DemoState {
            return .{
                .mode = .idle,
                .opt_slot = .{ .id = 7, .tombstoned = false },
                .payload = .{ .count = 10 },
            };
        }
        pub fn step(_: *DemoState, _: Action) void {}
    };

    const Sut = struct {
        state: DemoState,
        pub fn init(_: *env.Env) @This() {
            return .{ .state = Model.init() };
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .bad_enum => self.state.mode = .active,
                .bad_array_field => self.state.shots[3].tombstoned = true,
                .bad_optional_presence => self.state.opt_slot = null,
                .bad_union_payload => self.state.payload = .{ .count = 42 },
                .bad_union_tag => self.state.payload = .none,
            }
        }
        pub fn projectToModel(self: *const @This()) DemoState {
            return self.state;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    // 1. Enum mismatch detail + formatFailureAlloc + FailureInfo.format.
    const r_enum = Runner.runTrace(&.{Runner.Step.init(.bad_enum)}, .{});
    try std.testing.expect(!r_enum.passed);
    try std.testing.expectEqualStrings("mode", r_enum.failure.?.signature.failed_invariant_id);
    try std.testing.expectEqualStrings("mode: expected=.idle projected=.active", r_enum.failure.?.mismatch_detail);

    const fmt_info = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{r_enum.failure.?});
    defer std.testing.allocator.free(fmt_info);
    try std.testing.expect(std.mem.indexOf(u8, fmt_info, "detail=(mode: expected=.idle projected=.active)") != null);

    const report = try Runner.formatFailureAlloc(std.testing.allocator, r_enum, &.{Runner.Step.init(.bad_enum)});
    defer std.testing.allocator.free(report);
    try std.testing.expect(std.mem.indexOf(u8, report, "  mismatch: mode: expected=.idle projected=.active\n") != null);

    // 2. Array element field mismatch: signature stays index-free while detail includes [3].
    const r_arr = Runner.runTrace(&.{Runner.Step.init(.bad_array_field)}, .{});
    try std.testing.expect(!r_arr.passed);
    try std.testing.expectEqualStrings("shots.tombstoned", r_arr.failure.?.signature.failed_invariant_id);
    try std.testing.expectEqualStrings("shots[3].tombstoned: expected=false projected=true", r_arr.failure.?.mismatch_detail);

    // 3. Optional null vs non-null mismatch.
    const r_opt = Runner.runTrace(&.{Runner.Step.init(.bad_optional_presence)}, .{});
    try std.testing.expect(!r_opt.passed);
    try std.testing.expectEqualStrings("opt_slot", r_opt.failure.?.signature.failed_invariant_id);
    try std.testing.expect(std.mem.startsWith(u8, r_opt.failure.?.mismatch_detail, "opt_slot: expected="));
    try std.testing.expect(std.mem.endsWith(u8, r_opt.failure.?.mismatch_detail, " projected=null"));

    // 4. Tagged union same-tag payload mismatch vs tag mismatch.
    const r_upay = Runner.runTrace(&.{Runner.Step.init(.bad_union_payload)}, .{});
    try std.testing.expect(!r_upay.passed);
    try std.testing.expectEqualStrings("payload.count: expected=10 projected=42", r_upay.failure.?.mismatch_detail);

    const r_utag = Runner.runTrace(&.{Runner.Step.init(.bad_union_tag)}, .{});
    try std.testing.expect(!r_utag.passed);
    try std.testing.expect(std.mem.startsWith(u8, r_utag.failure.?.mismatch_detail, "payload: expected="));

    // 5. Caller-supplied tight detail_buffer truncates cleanly with "...".
    var tiny_buf: [20]u8 = undefined;
    const r_trunc = Runner.runTrace(&.{Runner.Step.init(.bad_array_field)}, .{ .detail_buffer = &tiny_buf });
    try std.testing.expect(!r_trunc.passed);
    try std.testing.expectEqual(@as(usize, 20), r_trunc.failure.?.mismatch_detail.len);
    try std.testing.expect(std.mem.endsWith(u8, r_trunc.failure.?.mismatch_detail, "..."));

    // 6. Zero-length detail_buffer disables detail formatting safely without panicking.
    var empty_buf: [0]u8 = .{};
    const r_empty = Runner.runTrace(&.{Runner.Step.init(.bad_enum)}, .{ .detail_buffer = &empty_buf });
    try std.testing.expect(!r_empty.passed);
    try std.testing.expectEqualStrings("", r_empty.failure.?.mismatch_detail);
}

test "ShadowRunner mismatch_detail descends into canonicalView and slice length/element diffs" {
    const Action = enum(u8) { wrong_len, wrong_elem };

    const ViewState = struct {
        items: [4]u8 = .{ 1, 2, 3, 4 },
        len: usize = 2,

        pub const View = struct {
            data: []const u8,
        };

        pub fn canonicalView(self: *const @This()) View {
            return .{ .data = self.items[0..self.len] };
        }
    };

    const Model = struct {
        pub const State = ViewState;
        pub fn init() ViewState {
            return .{};
        }
        pub fn step(_: *ViewState, _: Action) void {}
    };

    const Sut = struct {
        state: ViewState = .{},
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) void {
            switch (action) {
                .wrong_len => self.state.len = 3,
                .wrong_elem => self.state.items[1] = 99,
            }
        }
        pub fn projectToModel(self: *const @This()) ViewState {
            return self.state;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);

    const r_len = Runner.runTrace(&.{Runner.Step.init(.wrong_len)}, .{});
    try std.testing.expect(!r_len.passed);
    try std.testing.expectEqualStrings("data.len: expected=2 projected=3", r_len.failure.?.mismatch_detail);

    const r_elem = Runner.runTrace(&.{Runner.Step.init(.wrong_elem)}, .{});
    try std.testing.expect(!r_elem.passed);
    try std.testing.expectEqualStrings("data[1]: expected=2 projected=99", r_elem.failure.?.mismatch_detail);
}

test "ShadowRunner mismatch_detail handles print truncation without stale bytes, canonicalView error_union slices, and distinct NaN bit patterns" {
    // 1. Sentinel-filled detail_buffer ensures print truncation never leaks stale/uninitialized bytes.
    var sentinel_buf: [24]u8 = @splat(0xAA);
    var dbuf: DetailBuf = .{ .buf = &sentinel_buf };
    dbuf.appendSlice("x: ");
    // Force a single formatted print that overflows remaining 21 bytes.
    dbuf.print("{s}", .{"012345678901234567890123456789"});
    const out = dbuf.finish();
    try std.testing.expect(std.mem.endsWith(u8, out, "..."));
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, out, 0xAA));

    // 2. canonicalView returning an error_union over a slice (and error-vs-payload diff).
    const ErrViewAction = enum(u8) { wrong_elem, become_err };
    const ErrViewState = struct {
        buf: [2]u8 = .{ 10, 20 },
        is_err: bool = false,

        pub const View = error{Bad}![]const u8;
        pub fn canonicalView(self: *const @This()) View {
            if (self.is_err) return error.Bad;
            return &self.buf;
        }
    };
    const ErrModel = struct {
        pub const State = ErrViewState;
        pub fn init() ErrViewState {
            return .{};
        }
        pub fn step(_: *ErrViewState, _: ErrViewAction) void {}
    };
    const ErrSut = struct {
        state: ErrViewState = .{},
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: ErrViewAction) void {
            switch (action) {
                .wrong_elem => self.state.buf[1] = 99,
                .become_err => self.state.is_err = true,
            }
        }
        pub fn projectToModel(self: *const @This()) ErrViewState {
            return self.state;
        }
    };

    const ErrRunner = ShadowRunner(ErrModel, ErrSut, ErrViewAction);
    const r_ev_elem = ErrRunner.runTrace(&.{ErrRunner.Step.init(.wrong_elem)}, .{});
    try std.testing.expect(!r_ev_elem.passed);
    try std.testing.expectEqualStrings("[1]: expected=20 projected=99", r_ev_elem.failure.?.mismatch_detail);

    const r_ev_err = ErrRunner.runTrace(&.{ErrRunner.Step.init(.become_err)}, .{});
    try std.testing.expect(!r_ev_err.passed);
    try std.testing.expect(std.mem.endsWith(u8, r_ev_err.failure.?.mismatch_detail, " projected=error.Bad"));

    // 3. Distinct NaN bit patterns render hex bits so expected != projected is visible.
    const NanAction = enum(u8) { flip_nan };
    const NanState = struct {
        val: f32 = @bitCast(@as(u32, 0x7fc0_0001)),
    };
    const NanModel = struct {
        pub const State = NanState;
        pub fn init() NanState {
            return .{};
        }
        pub fn step(_: *NanState, _: NanAction) void {}
    };
    const NanSut = struct {
        val: f32 = @bitCast(@as(u32, 0x7fc0_0001)),
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: NanAction) void {
            self.val = @bitCast(@as(u32, 0x7fc0_0002));
        }
        pub fn projectToModel(self: *const @This()) NanState {
            return .{ .val = self.val };
        }
    };

    const NanRunner = ShadowRunner(NanModel, NanSut, NanAction);
    const r_nan = NanRunner.runTrace(&.{NanRunner.Step.init(.flip_nan)}, .{});
    try std.testing.expect(!r_nan.passed);
    try std.testing.expectEqualStrings("val: expected=nan(0x7fc00001) projected=nan(0x7fc00002)", r_nan.failure.?.mismatch_detail);
}

test "ShadowRunner mismatch_detail handles non-formattable canonicalView states, overlapping scratch buffers, and wide f128 floats" {
    // 1. State with comptime fn () void field excluded by canonicalView compiles and formats canonically.
    const HiddenPayload = struct {
        ready: bool = false,
        internal_id: u32 = 332211,
        comptime callback: fn () void = struct {
            fn noop() void {}
        }.noop,

        pub fn canonicalView(self: @This()) bool {
            return self.ready;
        }
    };
    const CvState = struct {
        item: ?HiddenPayload = null,
    };
    const CvAction = enum(u8) { drop_item };
    const CvModel = struct {
        pub const State = CvState;
        pub fn init() CvState {
            return .{ .item = .{ .ready = true, .internal_id = 332211 } };
        }
        pub fn step(_: *CvState, _: CvAction) void {}
    };
    const CvSut = struct {
        state: CvState,
        pub fn init(_: *env.Env) @This() {
            return .{ .state = CvModel.init() };
        }
        pub fn step(self: *@This(), _: *env.Env, _: CvAction) void {
            self.state.item = null;
        }
        pub fn projectToModel(self: *const @This()) CvState {
            return self.state;
        }
    };
    const CvRunner = ShadowRunner(CvModel, CvSut, CvAction);
    const r_cv = CvRunner.runTrace(&.{CvRunner.Step.init(.drop_item)}, .{});
    try std.testing.expect(!r_cv.passed);
    try std.testing.expectEqualStrings("item: expected=true projected=null", r_cv.failure.?.mismatch_detail);

    // 2. Overlapping id_buffer and detail_buffer never corrupt failed_invariant_id or break shrinkFailure.
    const AliasAction = union(enum) { noop: void, diverge: u8 };
    const AliasModel = struct {
        pub const State = struct { count: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, action: AliasAction) void {
            switch (action) {
                .noop => {},
                .diverge => |v| s.count = v,
            }
        }
        pub fn mismatchId(expected: *const State, actual: *const State, buf: []u8) []const u8 {
            return std.fmt.bufPrint(buf, "channel:{d}!={d}", .{ expected.count, actual.count }) catch "channel";
        }
    };
    const AliasSut = struct {
        count: u8 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: AliasAction) void {
            switch (action) {
                .noop => {},
                .diverge => |v| self.count = v +% 1,
            }
        }
        pub fn projectToModel(self: *const @This()) AliasModel.State {
            return .{ .count = self.count };
        }
    };
    const AliasRunner = ShadowRunner(AliasModel, AliasSut, AliasAction);
    var shared_buf: [128]u8 = undefined;
    const alias_cfg: ShadowConfig = .{
        .id_buffer = &shared_buf,
        .detail_buffer = &shared_buf,
    };
    const alias_steps = [_]AliasRunner.Step{
        AliasRunner.Step.init(.noop),
        AliasRunner.Step.init(.{ .diverge = 4 }),
        AliasRunner.Step.init(.noop),
    };
    const r_alias = AliasRunner.runTrace(&alias_steps, alias_cfg);
    try std.testing.expect(!r_alias.passed);
    try std.testing.expectEqualStrings("channel:4!=5", r_alias.failure.?.signature.failed_invariant_id);
    try std.testing.expectEqualStrings("count: expected=4 projected=5", r_alias.failure.?.mismatch_detail);

    var shrunk_alias = try AliasRunner.shrinkFailure(
        std.testing.allocator,
        &alias_steps,
        r_alias.signature(),
        alias_cfg,
        .{ .max_evals = 256, .shrink_payloads = false },
    );
    defer shrunk_alias.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), shrunk_alias.steps.len);
    try std.testing.expectEqualStrings("channel:4!=5", shrunk_alias.signature.failed_invariant_id);

    // 3. Distinct large-exponent f128 values format distinctly via scientific notation.
    const F128Action = enum(u8) { diverge };
    const F128State = struct { n: f128 = 1e1000 };
    const F128Model = struct {
        pub const State = F128State;
        pub fn init() F128State {
            return .{};
        }
        pub fn step(_: *F128State, _: F128Action) void {}
    };
    const F128Sut = struct {
        n: f128 = 1e1000,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: F128Action) void {
            self.n = 2e1000;
        }
        pub fn projectToModel(self: *const @This()) F128State {
            return .{ .n = self.n };
        }
    };
    const F128Runner = ShadowRunner(F128Model, F128Sut, F128Action);
    const r_f128 = F128Runner.runTrace(&.{F128Runner.Step.init(.diverge)}, .{});
    try std.testing.expect(!r_f128.passed);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, r_f128.failure.?.mismatch_detail, "(float)"));
    try std.testing.expect(std.mem.indexOf(u8, r_f128.failure.?.mismatch_detail, "1e1000") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_f128.failure.?.mismatch_detail, "2e1000") != null);
}

test "ShadowRunner passes StepFaultReader to 3-arg and 4-arg Model.step and tracks scheduled vs reached faults for both tiers" {
    const Action = enum(u8) {
        toggle_gate,
        send_stream,
        sync_disk,
        alloc_and_stream,
        corrupt_now,
    };

    const GatedState = struct {
        gate_open: bool = false,
        stream_ok: u32 = 0,
        stream_resets: u32 = 0,
        disk_syncs: u32 = 0,
        disk_errors: u32 = 0,
        last_ts: u64 = 0,
        oom_rollbacks: u32 = 0,
    };

    // 4-arg Model.step(*State, *const VirtualClock, *StepFaultReader, Action)
    const Model4 = struct {
        pub const State = GatedState;
        pub fn init() State {
            return .{};
        }
        pub fn step(
            s: *State,
            clock: *const env.VirtualClock,
            faults: *env.StepFaultReader,
            action: Action,
        ) error{ GateClosed, StreamReset, DiskError }!void {
            switch (action) {
                .toggle_gate => s.gate_open = !s.gate_open,
                .send_stream, .alloc_and_stream => {
                    if (!s.gate_open) return error.GateClosed;
                    s.last_ts = clock.nowMonoNs();
                    switch (faults.nextStreamOpOn(.write)) {
                        .allow => s.stream_ok += 1,
                        .rst, .peer_eof, .would_block => {
                            s.stream_resets += 1;
                            return error.StreamReset;
                        },
                    }
                },
                .sync_disk => {
                    switch (faults.nextDiskOp()) {
                        .allow => s.disk_syncs += 1,
                        .torn_write, .fsync_err, .dir_fsync_err, .crash_now => {
                            s.disk_errors += 1;
                            return error.DiskError;
                        },
                    }
                },
                .corrupt_now => {},
            }
        }
        pub fn onOom(s: *State, _: Action) void {
            s.oom_rollbacks += 1;
        }
    };

    const GatedSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        state: GatedState = .{},

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }
        pub fn step(
            self: *Self,
            env_inst: *env.Env,
            action: Action,
        ) error{ GateClosed, StreamReset, DiskError, OutOfMemory }!void {
            switch (action) {
                .toggle_gate => self.state.gate_open = !self.state.gate_open,
                .send_stream => {
                    if (!self.state.gate_open) return error.GateClosed;
                    self.state.last_ts = env_inst.clock.nowMonoNs();
                    switch (env_inst.nextStreamOpOn(.write)) {
                        .allow => self.state.stream_ok += 1,
                        .rst, .peer_eof, .would_block => {
                            self.state.stream_resets += 1;
                            return error.StreamReset;
                        },
                    }
                },
                .alloc_and_stream => {
                    if (!self.state.gate_open) return error.GateClosed;
                    const tmp = self.allocator.create(u64) catch |err| {
                        self.state.oom_rollbacks += 1;
                        return err;
                    };
                    self.allocator.destroy(tmp);
                    self.state.last_ts = env_inst.clock.nowMonoNs();
                    switch (env_inst.nextStreamOpOn(.write)) {
                        .allow => self.state.stream_ok += 1,
                        .rst, .peer_eof, .would_block => {
                            self.state.stream_resets += 1;
                            return error.StreamReset;
                        },
                    }
                },
                .sync_disk => {
                    switch (env_inst.nextDiskOp()) {
                        .allow => self.state.disk_syncs += 1,
                        .torn_write, .fsync_err, .dir_fsync_err, .crash_now => {
                            self.state.disk_errors += 1;
                            return error.DiskError;
                        },
                    }
                },
                .corrupt_now => self.state.stream_ok += 99,
            }
        }
        pub fn projectToModel(self: *const Self) GatedState {
            return self.state;
        }
    };

    const Runner4 = ShadowRunner(Model4, GatedSut, Action);
    const steps = [_]Runner4.Step{
        // Step 0: gate closed -> scheduled write stream fault is NOT reached on either tier.
        Runner4.Step.withFault(.send_stream, env.StepFaultPlan.withChannelStreamFault(.write, .rst, 0, 0)),
        // Step 1: open gate.
        Runner4.Step.init(.toggle_gate),
        // Step 2: gate open -> scheduled write stream fault IS reached on both tiers.
        Runner4.Step.withFault(
            .send_stream,
            env.StepFaultPlan.withChannelStreamFault(.write, .rst, 0, 0).andMonoDelta(50),
        ),
        // Step 3: scheduled read-channel stream fault does NOT match write op -> unreached on both tiers.
        Runner4.Step.withFault(.send_stream, env.StepFaultPlan.withChannelStreamFault(.read, .rst, 0, 0)),
        // Step 4: scheduled disk fault IS reached on both tiers.
        Runner4.Step.withFault(.sync_disk, env.StepFaultPlan.withDiskFault(.fsync_err, 0, 0)),
        // Step 5: co-scheduled OOM + stream fault: OOM fires before stream op, so OOM reached=1, stream reached=0.
        Runner4.Step.withFault(
            .alloc_and_stream,
            env.StepFaultPlan.withOom(0).andChannelStreamFault(.write, .rst, 0, 0),
        ),
        // Step 6: scheduled OOM on step that does no allocation -> oom_scheduled += 1, oom_reached unchanged.
        Runner4.Step.withFault(.toggle_gate, env.StepFaultPlan.withOom(0)),
    };

    const res = Runner4.runTrace(&steps, .{});
    try std.testing.expect(res.passed);
    try std.testing.expectEqual(@as(usize, 2), res.faults.oom_scheduled);
    try std.testing.expectEqual(@as(usize, 1), res.faults.oom_reached);
    try std.testing.expectEqual(@as(usize, 4), res.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), res.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 1), res.faults.model_stream_reached);
    try std.testing.expectEqual(@as(usize, 1), res.faults.disk_scheduled);
    try std.testing.expectEqual(@as(usize, 1), res.faults.sut_disk_reached);
    try std.testing.expectEqual(@as(usize, 1), res.faults.model_disk_reached);

    const fmt_cov = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{res.faults});
    defer std.testing.allocator.free(fmt_cov);
    try std.testing.expectEqualStrings(
        "oom=1/2 stream=(sut=1/4 model=1/4) disk=(sut=1/1 model=1/1)",
        fmt_cov,
    );

    // Partial failure preserves FaultCoverage accumulated up through the failing step.
    const fail_steps = [_]Runner4.Step{
        Runner4.Step.init(.toggle_gate),
        Runner4.Step.withFault(.send_stream, env.StepFaultPlan.withChannelStreamFault(.write, .rst, 0, 0)),
        Runner4.Step.init(.corrupt_now),
        Runner4.Step.withFault(.sync_disk, env.StepFaultPlan.withDiskFault(.fsync_err, 0, 0)),
    };
    const fail_res = Runner4.runTrace(&fail_steps, .{});
    try std.testing.expect(!fail_res.passed);
    try std.testing.expectEqual(@as(usize, 1), fail_res.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), fail_res.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 1), fail_res.faults.model_stream_reached);
    try std.testing.expectEqual(@as(usize, 0), fail_res.faults.disk_scheduled);

    // 3-arg Model.step(*State, *StepFaultReader, Action) and legacy *StepFaultCursor both compile and work.
    const Model3Reader = struct {
        pub const State = struct { resets: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, faults: *env.StepFaultReader, _: u8) void {
            if (faults.nextStreamOp() == .rst) s.resets += 1;
        }
    };
    const Sut3 = struct {
        resets: u32 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), env_inst: *env.Env, _: u8) void {
            if (env_inst.nextStreamOp() == .rst) self.resets += 1;
        }
        pub fn projectToModel(self: *const @This()) Model3Reader.State {
            return .{ .resets = self.resets };
        }
    };
    const Runner3 = ShadowRunner(Model3Reader, Sut3, u8);
    const r3 = Runner3.runTrace(&.{
        Runner3.Step.withFault(1, env.StepFaultPlan.withStreamFault(.rst, 0, 0)),
    }, .{});
    try std.testing.expect(r3.passed);
    try std.testing.expectEqual(@as(usize, 1), r3.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), r3.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 1), r3.faults.model_stream_reached);

    const Model3Cursor = struct {
        pub const State = struct { resets: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, faults: *const env.StepFaultCursor, _: u8) void {
            var local_odo: env.StepOdometer = .{};
            if (faults.nextStreamOp(&local_odo) == .rst) s.resets += 1;
        }
    };
    const Sut3Cursor = struct {
        resets: u32 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), env_inst: *env.Env, _: u8) void {
            if (env_inst.nextStreamOp() == .rst) self.resets += 1;
        }
        pub fn projectToModel(self: *const @This()) Model3Cursor.State {
            return .{ .resets = self.resets };
        }
    };
    const Runner3Cursor = ShadowRunner(Model3Cursor, Sut3Cursor, u8);
    const r3c = Runner3Cursor.runTrace(&.{
        Runner3Cursor.Step.withFault(1, env.StepFaultPlan.withStreamFault(.rst, 0, 0)),
    }, .{});
    try std.testing.expect(r3c.passed);
    try std.testing.expectEqual(@as(usize, 1), r3c.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), r3c.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 0), r3c.faults.model_stream_reached);

    // 4-arg generic `faults: anytype` preserves pre-StepFaultReader *StepFaultCursor dispatch.
    const Model4Generic = struct {
        pub const State = Model3Cursor.State;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: *const env.VirtualClock, faults: anytype, _: u8) void {
            var local_odo: env.StepOdometer = .{};
            if (faults.nextStreamOp(&local_odo) == .rst) s.resets += 1;
        }
    };
    const Runner4Generic = ShadowRunner(Model4Generic, Sut3Cursor, u8);
    const r4g = Runner4Generic.runTrace(&.{
        Runner4Generic.Step.withFault(1, env.StepFaultPlan.withStreamFault(.rst, 0, 0)),
    }, .{});
    try std.testing.expect(r4g.passed);
    try std.testing.expectEqual(@as(usize, 1), r4g.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), r4g.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 0), r4g.faults.model_stream_reached);
}

test "shadow: 4-arg Model.step preserves cursor pointer coercions" {
    const ModelOpt = struct {
        pub const State = struct { resets: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: *const env.VirtualClock, faults: ?*const env.StepFaultCursor, _: u8) void {
            if (faults) |cursor| {
                var local_odo: env.StepOdometer = .{};
                if (cursor.nextStreamOp(&local_odo) == .rst) s.resets += 1;
            }
        }
    };
    const ModelOpaque = struct {
        pub const State = ModelOpt.State;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: *const env.VirtualClock, raw: *anyopaque, _: u8) void {
            const cursor: *const env.StepFaultCursor = @ptrCast(@alignCast(raw));
            var local_odo: env.StepOdometer = .{};
            if (cursor.nextStreamOp(&local_odo) == .rst) s.resets += 1;
        }
    };
    const Sut = struct {
        resets: u32 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), env_inst: *env.Env, _: u8) void {
            if (env_inst.nextStreamOp() == .rst) self.resets += 1;
        }
        pub fn projectToModel(self: *const @This()) ModelOpt.State {
            return .{ .resets = self.resets };
        }
    };

    const RunnerOpt = ShadowRunner(ModelOpt, Sut, u8);
    const ro = RunnerOpt.runTrace(&.{
        RunnerOpt.Step.withFault(1, env.StepFaultPlan.withStreamFault(.rst, 0, 0)),
    }, .{});
    try std.testing.expect(ro.passed);
    try std.testing.expectEqual(@as(usize, 1), ro.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), ro.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 0), ro.faults.model_stream_reached);

    const RunnerOpaque = ShadowRunner(ModelOpaque, Sut, u8);
    const rp = RunnerOpaque.runTrace(&.{
        RunnerOpaque.Step.withFault(1, env.StepFaultPlan.withStreamFault(.rst, 0, 0)),
    }, .{});
    try std.testing.expect(rp.passed);
    try std.testing.expectEqual(@as(usize, 1), rp.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), rp.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 0), rp.faults.model_stream_reached);
}

test "shadow: FaultCoverage ignores in-step StepFaultReader.reset skew" {
    const Action = enum(u8) {
        reset_to_fault_on_clean_step,
        hit_then_reset_to_none,
        hit_disk_then_reset_to_none,
    };
    const Model = struct {
        pub const State = struct { ops: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, faults: *env.StepFaultReader, action: Action) void {
            switch (action) {
                .reset_to_fault_on_clean_step => {
                    faults.reset(env.StepFaultPlan.withStreamFault(.rst, 0, 0));
                    _ = faults.nextStreamOp();
                    s.ops += 1;
                },
                .hit_then_reset_to_none => {
                    _ = faults.nextStreamOp();
                    faults.reset(.none);
                    s.ops += 1;
                },
                .hit_disk_then_reset_to_none => {
                    _ = faults.nextDiskOp();
                    faults.reset(.none);
                    s.ops += 1;
                },
            }
        }
    };
    const Sut = struct {
        ops: u32 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), env_inst: *env.Env, action: Action) void {
            switch (action) {
                .reset_to_fault_on_clean_step => {
                    self.ops += 1;
                },
                .hit_then_reset_to_none => {
                    _ = env_inst.nextStreamOp();
                    self.ops += 1;
                },
                .hit_disk_then_reset_to_none => {
                    _ = env_inst.nextDiskOp();
                    self.ops += 1;
                },
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .ops = self.ops };
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);
    const res = Runner.runTrace(&.{
        Runner.Step.init(.reset_to_fault_on_clean_step),
        Runner.Step.withFault(.hit_then_reset_to_none, env.StepFaultPlan.withStreamFault(.rst, 0, 0)),
        Runner.Step.withFault(.hit_disk_then_reset_to_none, env.StepFaultPlan.withDiskFault(.fsync_err, 0, 0)),
    }, .{});
    try std.testing.expect(res.passed);
    try std.testing.expectEqual(@as(usize, 1), res.faults.stream_scheduled);
    try std.testing.expectEqual(@as(usize, 1), res.faults.sut_stream_reached);
    try std.testing.expectEqual(@as(usize, 1), res.faults.model_stream_reached);
    try std.testing.expectEqual(@as(usize, 1), res.faults.disk_scheduled);
    try std.testing.expectEqual(@as(usize, 1), res.faults.sut_disk_reached);
    try std.testing.expectEqual(@as(usize, 1), res.faults.model_disk_reached);
}
