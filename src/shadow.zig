const std = @import("std");
const builtin = @import("builtin");
const env = @import("env.zig");
const hash = @import("hash.zig");
const trace = @import("trace.zig");
const bfs = @import("bfs.zig");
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
    /// Set when this failure came directly from a `canonicalEql(projected, model)`
    /// mismatch (initial state, post-step, or post-OOM), distinguishing projection
    /// mismatches from allocation leaks or invariant violations without matching strings.
    projection_mismatch: bool = false,
    /// Concise human-readable diff of the first differing field's expected
    /// (Model) vs. projected (SUT) value on projection mismatches (e.g.,
    /// `"shots[3].tombstoned: expected=false projected=true"`).
    ///
    /// Backed by `ShadowConfig.detail_buffer` or a thread-local scratch buffer
    /// valid until the next `ShadowRunner` run on the same thread. Excluded
    /// from `FailureSignature` so signature-locked shrinking remains
    /// independent of concrete field values and element indices.
    mismatch_detail: []const u8 = "",

    /// Writes a human-readable summary of this failure with zero allocation.
    pub fn writeSummary(self: FailureInfo, writer: *std.Io.Writer) std.Io.Writer.Error!void {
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

    /// Formats a human-readable summary of this failure for `{f}`.
    pub fn format(self: FailureInfo, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    /// Writes this failure report as a compact JSON object with zero allocation.
    pub fn writeJson(self: FailureInfo, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print(
            "{{\"step_index\":{d},\"initial_state_failure\":{any},\"oom_injected\":{any},\"mismatch_detail\":",
            .{
                self.step_index,
                self.initial_state_failure,
                self.oom_injected,
            },
        );
        try trace.writeJsonString(writer, self.mismatch_detail);
        try writer.writeAll(",\"signature\":");
        try self.signature.writeJson(writer);
        try writer.writeByte('}');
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

    /// Writes a human-readable summary of scheduled vs. reached faults with zero allocation.
    pub fn writeSummary(self: FaultCoverage, writer: *std.Io.Writer) std.Io.Writer.Error!void {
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

    /// Formats a human-readable summary of scheduled vs. reached faults for `{f}`.
    pub fn format(self: FaultCoverage, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    /// Writes fault coverage counts as a compact JSON object with zero allocation.
    pub fn writeJson(self: FaultCoverage, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print(
            "{{\"oom_scheduled\":{d},\"oom_reached\":{d},\"stream_scheduled\":{d},\"sut_stream_reached\":{d},\"model_stream_reached\":{d},\"disk_scheduled\":{d},\"sut_disk_reached\":{d},\"model_disk_reached\":{d}}}",
            .{
                self.oom_scheduled,
                self.oom_reached,
                self.stream_scheduled,
                self.sut_stream_reached,
                self.model_stream_reached,
                self.disk_scheduled,
                self.sut_disk_reached,
                self.model_disk_reached,
            },
        );
    }
};

pub const RunSummary = struct {
    passed: bool,
    steps_executed: usize,
    oom_injections: usize,
    expected_rejections: usize,
    /// Action-generator seed passed to `runSeeded` / `runGuided` (`null` for `runTrace`).
    action_seed: ?u64 = null,
    /// `ShadowConfig.seed` used to initialize `Env` for this run (`null` when constructed manually).
    shadow_seed: ?u64 = null,
    faults: FaultCoverage = .{},
    failure: ?FailureInfo = null,

    pub fn signature(self: RunSummary) ?FailureSignature {
        if (self.failure) |f| return f.signature;
        return null;
    }

    pub fn withSeeds(self: RunSummary, action_seed: ?u64, shadow_seed: u64) RunSummary {
        var copy = self;
        copy.action_seed = action_seed;
        copy.shadow_seed = shadow_seed;
        return copy;
    }

    /// Writes a human-readable summary of this run with zero allocation.
    pub fn writeSummary(self: RunSummary, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("passed={any} steps_executed={d} oom_injections={d} expected_rejections={d}", .{
            self.passed,
            self.steps_executed,
            self.oom_injections,
            self.expected_rejections,
        });
        if (self.action_seed) |s| {
            try writer.print(" action_seed={d}", .{s});
        }
        if (self.shadow_seed) |s| {
            try writer.print(" shadow_seed={d}", .{s});
        }
        if (self.failure) |f| {
            try writer.print(" failure=({f})", .{f});
        }
    }

    /// Formats a human-readable summary of this run for `{f}`.
    pub fn format(self: RunSummary, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    fn writeJsonOptSeed(writer: *std.Io.Writer, seed: ?u64) std.Io.Writer.Error!void {
        if (seed) |s| {
            try writer.print("\"{d}\"", .{s});
        } else {
            try writer.writeAll("null");
        }
    }

    /// Writes this run summary as a compact JSON object with zero allocation.
    /// Present `u64` seeds are emitted as quoted decimal strings to preserve
    /// full 64-bit precision across IEEE-754 JSON parsers.
    pub fn writeJson(self: RunSummary, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print(
            "{{\"passed\":{any},\"steps_executed\":{d},\"oom_injections\":{d},\"expected_rejections\":{d},\"action_seed\":",
            .{
                self.passed,
                self.steps_executed,
                self.oom_injections,
                self.expected_rejections,
            },
        );
        try writeJsonOptSeed(writer, self.action_seed);
        try writer.writeAll(",\"shadow_seed\":");
        try writeJsonOptSeed(writer, self.shadow_seed);
        try writer.writeAll(",\"faults\":");
        try self.faults.writeJson(writer);
        try writer.writeAll(",\"failure\":");
        if (self.failure) |f| {
            try f.writeJson(writer);
        } else {
            try writer.writeAll("null");
        }
        try writer.writeByte('}');
    }
};

pub fn SeededRunResult(comptime Action: type) type {
    return struct {
        const Self = @This();

        summary: RunSummary,
        steps: []trace.TraceStep(Action),
        /// Action-generator seed passed to `runSeeded` / `runGuided`.
        action_seed: u64 = 0,
        /// `ShadowConfig.seed` used to initialize `Env`.
        shadow_seed: u64 = 0,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            self.steps = &.{};
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try self.summary.writeSummary(writer);
            try writer.print(" trace_len={d}", .{self.steps.len});
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        /// Writes this seeded run result as a compact JSON object with zero allocation.
        /// Top-level `action_seed` and `shadow_seed` are derived from `self.summary`
        /// and emitted as quoted decimal strings (or `null`) so both levels always
        /// agree and preserve full 64-bit seed precision.
        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.writeAll("{\"action_seed\":");
            try RunSummary.writeJsonOptSeed(writer, self.summary.action_seed);
            try writer.writeAll(",\"shadow_seed\":");
            try RunSummary.writeJsonOptSeed(writer, self.summary.shadow_seed);
            try writer.print(",\"trace_len\":{d},\"summary\":", .{self.steps.len});
            try self.summary.writeJson(writer);
            try writer.writeByte('}');
        }
    };
}

/// Outcome of perturbing a single top-level `Model.State` field during
/// `ShadowRunner.auditSensitivity`.
pub const FieldSensitivityStatus = enum(u8) {
    /// Perturbing the projected field caused `ShadowRunner.runTrace` to fail with a
    /// projection mismatch as expected.
    detected = 0,
    /// Perturbing the projected field went unnoticed (dead/unobserved projection field
    /// or `projectToModel` was never checked during the trace).
    undetected = 1,
    /// The field type or runtime value had no safe perturbable value (e.g. `void`,
    /// `u0`, empty array, single-variant enum, `comptime` field, opaque pointer/slice,
    /// or a custom `canonicalView()` type without `perturbForSensitivity` / opt-in).
    skipped_unperturbable = 2,
    /// Field perturbation was not completed (baseline failed or an unrelated rerun
    /// error occurred before a projection check could confirm sensitivity).
    not_run = 3,
};

/// Per-field result recorded by `ShadowRunner.auditSensitivity`.
pub const FieldSensitivity = struct {
    pub const max_detected_id_len: usize = 64;

    name: []const u8,
    status: FieldSensitivityStatus,
    failure_kind: ?FailureKind = null,
    detected_id_buf: [max_detected_id_len]u8 = @splat(0),
    detected_id_len: usize = 0,

    /// Returns the `failed_invariant_id` captured when the perturbation was detected
    /// (copied into inline storage so subsequent runs never alias or overwrite it).
    pub fn detectedId(self: *const FieldSensitivity) []const u8 {
        return self.detected_id_buf[0..self.detected_id_len];
    }

    fn setDetectedId(self: *FieldSensitivity, id: []const u8) void {
        const n = @min(id.len, max_detected_id_len);
        @memcpy(self.detected_id_buf[0..n], id[0..n]);
        self.detected_id_len = n;
    }

    pub fn writeSummary(self: FieldSensitivity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{s}={s}", .{ self.name, @tagName(self.status) });
        if (self.failure_kind) |kind| {
            try writer.print("({s}", .{@tagName(kind)});
            if (self.detected_id_len > 0) {
                try writer.print(":{q}", .{self.detected_id_buf[0..self.detected_id_len]});
            }
            try writer.writeByte(')');
        }
    }

    pub fn format(self: FieldSensitivity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    pub fn writeJson(self: FieldSensitivity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("{\"name\":");
        try trace.writeJsonString(writer, self.name);
        try writer.writeAll(",\"status\":");
        try trace.writeJsonString(writer, @tagName(self.status));
        try writer.writeAll(",\"failure_kind\":");
        if (self.failure_kind) |kind| {
            try trace.writeJsonString(writer, @tagName(kind));
        } else {
            try writer.writeAll("null");
        }
        try writer.writeAll(",\"detected_id\":");
        try trace.writeJsonString(writer, self.detected_id_buf[0..self.detected_id_len]);
        try writer.writeByte('}');
    }
};

/// Configuration for `ShadowRunner.auditSensitivityWithConfig`.
pub const SensitivityConfig = struct {
    /// When `true`, sweeps every perturbable leaf inside each top-level nested struct/array
    /// field (up to `max_deep_leaves_per_field`) and marks the top-level field `.undetected`
    /// if any nested leaf goes unnoticed. Defaults to `true` under `AuditProfile.deep` and
    /// `false` under `AuditProfile.smoke`.
    deep_nested: bool = @import("sinebar_audit_options").audit_profile == .deep,
    /// Upper bound on nested leaf perturbations tested per top-level field when `deep_nested`
    /// is enabled.
    max_deep_leaves_per_field: usize = 16,
};

fn sensitivityFieldCount(comptime StateT: type) usize {
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| st.field_names.len,
        else => 1,
    };
}

/// Zero-allocation report returned by `ShadowRunner.auditSensitivity`.
pub fn SensitivityReport(comptime StateT: type) type {
    const field_count = comptime sensitivityFieldCount(StateT);
    return struct {
        const Self = @This();

        baseline_passed: bool,
        baseline_failure: ?FailureInfo = null,
        /// Set when an audit could not exhaustively verify all fields (e.g. a
        /// `canonicalView()` type without `perturbForSensitivity` / opt-in, a deep
        /// leaf sweep truncated by `max_deep_leaves_per_field`, an unrelated rerun
        /// error, or zero perturbable fields).
        incomplete: bool = false,
        /// First non-projection failure encountered during a perturbation rerun
        /// (for example `OutOfMemory` when reusing an exhausted allocator).
        rerun_error: ?FailureInfo = null,
        total_fields: usize = field_count,
        checked_fields: usize = 0,
        detected_fields: usize = 0,
        undetected_fields: usize = 0,
        skipped_fields: usize = 0,
        all_detected: bool = false,
        fields: [field_count]FieldSensitivity = undefined,

        pub fn expectAllDetected(self: Self) error{ BaselineFailed, UnobservedProjectionField, AuditIncomplete }!void {
            if (!self.baseline_passed) return error.BaselineFailed;
            if (self.undetected_fields > 0) return error.UnobservedProjectionField;
            if (self.incomplete or self.rerun_error != null or self.checked_fields == 0) return error.AuditIncomplete;
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "baseline_passed={any} all_detected={any} incomplete={any} total_fields={d} checked={d} detected={d} undetected={d} skipped={d}",
                .{
                    self.baseline_passed,
                    self.all_detected,
                    self.incomplete,
                    self.total_fields,
                    self.checked_fields,
                    self.detected_fields,
                    self.undetected_fields,
                    self.skipped_fields,
                },
            );
            if (self.baseline_failure) |f| {
                try writer.print(" baseline_failure=({f})", .{f});
            }
            if (self.rerun_error) |f| {
                try writer.print(" rerun_error=({f})", .{f});
            }
            if (self.undetected_fields > 0) {
                try writer.writeAll(" undetected_fields=[");
                var first = true;
                for (self.fields) |field| {
                    if (field.status != .undetected) continue;
                    if (!first) try writer.writeAll(", ");
                    first = false;
                    try writer.writeAll(field.name);
                }
                try writer.writeByte(']');
            }
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "{{\"baseline_passed\":{any},\"all_detected\":{any},\"incomplete\":{any},\"total_fields\":{d},\"checked_fields\":{d},\"detected_fields\":{d},\"undetected_fields\":{d},\"skipped_fields\":{d},\"baseline_failure\":",
                .{
                    self.baseline_passed,
                    self.all_detected,
                    self.incomplete,
                    self.total_fields,
                    self.checked_fields,
                    self.detected_fields,
                    self.undetected_fields,
                    self.skipped_fields,
                },
            );
            if (self.baseline_failure) |f| {
                try f.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"rerun_error\":");
            if (self.rerun_error) |f| {
                try f.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"fields\":[");
            for (self.fields, 0..) |field, i| {
                if (i > 0) try writer.writeByte(',');
                try field.writeJson(writer);
            }
            try writer.writeAll("]}");
        }
    };
}

/// Zero-allocation milestone tracker for `pub fn sometimes_*(state) bool` and
/// `pub fn reachable_*(state) bool` predicates declared on `Model`, usable across
/// `ShadowRunner.runTraceObserving`, `ShadowRunner.runCorpus`, or merged across
/// multi-seed campaigns to catch vacuous-green harnesses.
fn validateShadowPropertyDecls(comptime Model: type, comptime StateT: type) void {
    const names = bfs.propertyDeclNames(Model);
    for (names) |decl_name| {
        const func = @field(Model, decl_name);
        const fn_info = @typeInfo(@TypeOf(func));
        if (fn_info != .@"fn") {
            @compileError("shadow: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must be a function fn(*const State) bool or fn(State) bool");
        }
        if (fn_info.@"fn".param_types.len != 1) {
            @compileError("shadow: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must accept 1 state parameter");
        }
        if (fn_info.@"fn".param_types[0]) |ParamT| {
            if (ParamT != *const StateT and ParamT != StateT) {
                @compileError("shadow: " ++ @typeName(Model) ++ "." ++ decl_name ++ " parameter must be *const State or State");
            }
        }
        if (fn_info.@"fn".return_type != bool) {
            @compileError("shadow: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must return bool");
        }
    }
}

pub fn PropertyTracker(comptime Model: type) type {
    const StateT = ModelStateType(Model);
    comptime {
        validateShadowPropertyDecls(Model, StateT);
    }
    const property_count = bfs.propertyDeclCount(Model);
    const property_names = bfs.propertyDeclNames(Model);

    return struct {
        const Self = @This();

        pub const total: usize = property_count;
        pub const names: [property_count][]const u8 = property_names;

        hit_counts: [property_count]usize = @splat(0),

        pub fn observe(self: *Self, state_ptr: *const StateT) void {
            if (comptime property_count == 0) return;
            inline for (property_names, 0..) |decl_name, i| {
                if (callStatePredicate(bool, Model, StateT, decl_name, state_ptr)) {
                    self.hit_counts[i] += 1;
                }
            }
        }

        pub fn merge(self: *Self, other: Self) void {
            for (0..property_count) |i| {
                self.hit_counts[i] += other.hit_counts[i];
            }
        }

        pub fn reachedCount(self: Self) usize {
            var count: usize = 0;
            for (self.hit_counts) |hits| {
                if (hits > 0) count += 1;
            }
            return count;
        }

        pub fn hitCount(self: Self, name: []const u8) ?usize {
            inline for (property_names, 0..) |decl_name, i| {
                if (std.mem.eql(u8, decl_name, name)) return self.hit_counts[i];
            }
            return null;
        }

        pub fn unreachedProperty(self: Self) ?[]const u8 {
            inline for (property_names, 0..) |decl_name, i| {
                if (self.hit_counts[i] == 0) return decl_name;
            }
            return null;
        }

        pub fn expectAllReached(self: Self) error{UnsatisfiedProperty}!void {
            if (self.unreachedProperty() != null) return error.UnsatisfiedProperty;
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("properties={d}/{d}", .{ self.reachedCount(), property_count });
            if (self.unreachedProperty()) |prop| {
                try writer.print(" unreached_property={q}", .{prop});
            }
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("{{\"reached\":{d},\"total\":{d},\"unreached_property\":", .{
                self.reachedCount(),
                property_count,
            });
            if (self.unreachedProperty()) |prop| {
                try trace.writeJsonString(writer, prop);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"hits\":{");
            inline for (property_names, 0..) |decl_name, i| {
                if (i > 0) try writer.writeByte(',');
                try trace.writeJsonString(writer, decl_name);
                try writer.print(":{d}", .{self.hit_counts[i]});
            }
            try writer.writeAll("}}");
        }
    };
}

/// Configuration for `ShadowRunner.runCorpus` BFS witness corpus replay.
pub const CorpusConfig = struct {
    shadow: ShadowConfig = .{},
    /// When `true`, sweeps `StepFaultPlan.oom_on_nth_alloc` across each step of
    /// every witness trace (up to `max_oom_allocs_per_step`, stopping early on a
    /// step once an OOM index is not reached).
    sweep_oom_steps: bool = false,
    /// Upper bound on OOM allocation indices (`0..max_oom_allocs_per_step`) swept per step.
    max_oom_allocs_per_step: u16 = 4,
    /// When `true`, marks the corpus run failed if any declared `sometimes_*` or
    /// `reachable_*` property on `Model` was never satisfied across the corpus.
    require_all_properties: bool = false,
};

/// Outcome of replaying a BFS-synthesized witness corpus through `ShadowRunner.runCorpus`.
pub fn CorpusRunResult(comptime Model: type, comptime Action: type) type {
    _ = Action;
    return struct {
        const Self = @This();

        passed: bool,
        witnesses_run: usize = 0,
        oom_sweeps_run: usize = 0,
        failed_witness_index: ?usize = null,
        failed_witness_label: ?[]const u8 = null,
        failed_oom_step: ?usize = null,
        failed_oom_alloc: ?u16 = null,
        failure_summary: ?RunSummary = null,
        unreached_property: ?[]const u8 = null,
        properties: PropertyTracker(Model) = .{},

        pub fn expectAllPropertiesReached(self: Self) error{UnsatisfiedProperty}!void {
            return self.properties.expectAllReached();
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("corpus passed={any} witnesses_run={d} oom_sweeps_run={d} {f}", .{
                self.passed,
                self.witnesses_run,
                self.oom_sweeps_run,
                self.properties,
            });
            if (self.failed_witness_index) |idx| {
                try writer.print(" failed_witness={d}", .{idx});
            }
            if (self.failed_witness_label) |lbl| {
                try writer.print(" label={q}", .{lbl});
            }
            if (self.failed_oom_step) |st| {
                try writer.print(" oom_step={d}", .{st});
            }
            if (self.failed_oom_alloc) |al| {
                try writer.print(" oom_alloc={d}", .{al});
            }
            if (self.failure_summary) |fs| {
                try writer.print(" failure_summary=({f})", .{fs});
            }
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("{{\"passed\":{any},\"witnesses_run\":{d},\"oom_sweeps_run\":{d},\"failed_witness_index\":", .{
                self.passed,
                self.witnesses_run,
                self.oom_sweeps_run,
            });
            if (self.failed_witness_index) |idx| {
                try writer.print("{d}", .{idx});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"failed_witness_label\":");
            if (self.failed_witness_label) |lbl| {
                try trace.writeJsonString(writer, lbl);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"failed_oom_step\":");
            if (self.failed_oom_step) |st| {
                try writer.print("{d}", .{st});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"failed_oom_alloc\":");
            if (self.failed_oom_alloc) |al| {
                try writer.print("{d}", .{al});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"unreached_property\":");
            if (self.unreached_property) |prop| {
                try trace.writeJsonString(writer, prop);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"properties\":");
            try self.properties.writeJson(writer);
            try writer.writeAll(",\"failure_summary\":");
            if (self.failure_summary) |fs| {
                try fs.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeByte('}');
        }
    };
}

const SensitivityTlsState = struct {
    field_target: usize = 0,
    proj_calls: usize = 0,
    perturbed_calls: usize = 0,
    leaf_target: usize = 0,
    deep_all_elements: bool = false,
};

threadlocal var sensitivity_tls: SensitivityTlsState = .{};

fn typeHasCustomView(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct", .@"enum", .@"union" => @hasDecl(T, "canonicalView"),
        else => false,
    };
}

fn typeHasCustomPerturbHook(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct", .@"enum", .@"union" => @hasDecl(T, "perturbForSensitivity"),
        else => false,
    };
}

fn typeAllowsRawSensitivityPerturbation(comptime T: type) bool {
    if (!typeHasCustomView(T)) return true;
    return @hasDecl(T, "sensitivity_allow_raw_perturbation") and T.sensitivity_allow_raw_perturbation;
}

fn typeIsUnauditedCustomView(comptime T: type) bool {
    return typeHasCustomView(T) and !typeHasCustomPerturbHook(T) and !typeAllowsRawSensitivityPerturbation(T);
}

fn customPerturbLeafCount(comptime T: type) usize {
    return switch (@typeInfo(T)) {
        .@"struct" => |st| comptime blk: {
            if (@hasDecl(T, "sensitivity_leaf_count")) break :blk T.sensitivity_leaf_count;
            var count: usize = 0;
            for (st.field_attrs) |fattr| {
                if (!fattr.@"comptime") count += 1;
            }
            break :blk count;
        },
        .@"enum", .@"union" => if (@hasDecl(T, "sensitivity_leaf_count")) T.sensitivity_leaf_count else 1,
        else => 1,
    };
}

fn mapCustomPerturbSlot(comptime T: type, slot_index: usize) usize {
    return switch (@typeInfo(T)) {
        .@"struct" => |st| blk: {
            if (@hasDecl(T, "sensitivity_leaf_count")) break :blk slot_index;
            comptime var seen: usize = 0;
            inline for (st.field_attrs, 0..) |fattr, fi| {
                if (!fattr.@"comptime") {
                    if (slot_index == seen) break :blk fi;
                    seen += 1;
                }
            }
            unreachable;
        },
        else => slot_index,
    };
}

fn typeContainsUnauditedCustomView(comptime T: type) bool {
    if (typeIsUnauditedCustomView(T)) return true;
    if (typeHasCustomPerturbHook(T)) return false;
    return switch (@typeInfo(T)) {
        .optional => |opt| typeContainsUnauditedCustomView(opt.child),
        .error_union => |eu| typeContainsUnauditedCustomView(eu.payload),
        .array => |arr| arr.len > 0 and typeContainsUnauditedCustomView(arr.child),
        .vector => |vec| vec.len > 0 and typeContainsUnauditedCustomView(vec.child),
        .@"struct" => |st| blk: {
            inline for (st.field_types, st.field_attrs) |FieldT, fattr| {
                if (fattr.@"comptime") continue;
                if (typeContainsUnauditedCustomView(FieldT)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |u| blk: {
            if (u.tag_type == null) break :blk false;
            inline for (u.field_types) |SubT| {
                if (typeContainsUnauditedCustomView(SubT)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn sensitivityDefaultValue(comptime T: type) ?T {
    return switch (@typeInfo(T)) {
        .void => {},
        .bool => false,
        .int => 0,
        .float => 0.0,
        .optional => @as(T, null),
        .error_set => |es| blk: {
            if (es.error_names) |names| {
                if (names.len == 0) break :blk null;
                break :blk @field(T, names[0]);
            }
            break :blk error.SinebarSensitivityProbeA;
        },
        .error_union => |eu| blk: {
            if (sensitivityDefaultValue(eu.payload)) |v| break :blk v;
            if (sensitivityDefaultValue(eu.error_set)) |e| break :blk e;
            break :blk null;
        },
        .@"enum" => |e| blk: {
            if (e.field_names.len == 0) break :blk null;
            break :blk @field(T, e.field_names[0]);
        },
        .array => |arr| blk: {
            if (arr.sentinel_ptr != null) break :blk null;
            if (arr.len == 0) break :blk .{};
            const elem = sensitivityDefaultValue(arr.child) orelse break :blk null;
            break :blk @as(T, @splat(elem));
        },
        .vector => |vec| blk: {
            if (vec.len == 0) break :blk null;
            const elem = sensitivityDefaultValue(vec.child) orelse break :blk null;
            break :blk @as(T, @splat(elem));
        },
        .@"struct" => |st| blk: {
            if (!typeAllowsRawSensitivityPerturbation(T)) break :blk null;
            var out: T = undefined;
            inline for (st.field_names, st.field_types, st.field_attrs) |fname, FieldT, fattr| {
                if (fattr.@"comptime") continue;
                @field(out, fname) = sensitivityDefaultValue(FieldT) orelse break :blk null;
            }
            break :blk out;
        },
        .@"union" => |u| blk: {
            if (!typeAllowsRawSensitivityPerturbation(T)) break :blk null;
            if (u.tag_type == null or u.field_names.len == 0) break :blk null;
            inline for (u.field_names, u.field_types) |fname, FieldT| {
                if (sensitivityDefaultValue(FieldT)) |v| {
                    break :blk @unionInit(T, fname, v);
                }
            }
            break :blk null;
        },
        else => null,
    };
}

/// Comptime-stable leaf slot count for `T` so sibling fields never shift leaf
/// indices across steps when an optional toggles or a tagged union changes variant.
fn comptimeLeafCount(comptime T: type, deep_all_elements: bool) usize {
    if (comptime typeIsUnauditedCustomView(T)) return 0;
    if (comptime typeHasCustomPerturbHook(T)) return customPerturbLeafCount(T);
    return switch (@typeInfo(T)) {
        .bool, .float => 1,
        .int => |info| if (info.bits == 0) 0 else 1,
        .error_set => |es| if (es.error_names) |names| (if (names.len >= 2) 1 else 0) else 1,
        .error_union => |eu| blk: {
            const has_err_slot: usize = if (@typeInfo(eu.error_set).error_set.error_names) |names|
                (if (names.len >= 1) 1 else 0)
            else
                1;
            break :blk has_err_slot +| comptimeLeafCount(eu.payload, deep_all_elements);
        },
        .@"enum" => |e| blk: {
            if (e.field_names.len >= 2) break :blk 1;
            if (e.mode != .exhaustive and @typeInfo(e.tag_type).int.bits > 0) break :blk 1;
            break :blk 0;
        },
        .optional => |opt| 1 +| comptimeLeafCount(opt.child, deep_all_elements),
        .array => |arr| blk: {
            if (arr.len == 0) break :blk 0;
            const elem_leaves = comptimeLeafCount(arr.child, deep_all_elements);
            if (deep_all_elements) {
                break :blk std.math.mul(usize, arr.len, elem_leaves) catch std.math.maxInt(usize);
            }
            break :blk elem_leaves;
        },
        .vector => |vec| blk: {
            if (vec.len == 0) break :blk 0;
            const elem_leaves = comptimeLeafCount(vec.child, deep_all_elements);
            if (deep_all_elements) {
                break :blk std.math.mul(usize, vec.len, elem_leaves) catch std.math.maxInt(usize);
            }
            break :blk elem_leaves;
        },
        .@"struct" => |st| blk: {
            var total: usize = 0;
            inline for (st.field_types, st.field_attrs) |FieldT, fattr| {
                if (fattr.@"comptime") continue;
                total +|= comptimeLeafCount(FieldT, deep_all_elements);
            }
            break :blk total;
        },
        .@"union" => |u| blk: {
            if (u.tag_type == null) break :blk 0;
            const tag_slots: usize = if (u.field_names.len >= 2) 1 else 0;
            if (deep_all_elements) {
                var sum_payload: usize = 0;
                inline for (u.field_types) |SubT| {
                    sum_payload +|= comptimeLeafCount(SubT, true);
                }
                break :blk tag_slots +| sum_payload;
            }
            var max_payload: usize = 0;
            inline for (u.field_types) |SubT| {
                const sub_leaves = comptimeLeafCount(SubT, false);
                if (sub_leaves > max_payload) max_payload = sub_leaves;
            }
            break :blk tag_slots +| max_payload;
        },
        else => 0,
    };
}

fn topLevelFieldLeafCount(comptime StateT: type, comptime field_index: usize, deep_all_elements: bool) usize {
    if (comptime typeIsUnauditedCustomView(StateT)) return 0;
    if (comptime typeHasCustomPerturbHook(StateT)) return 1;
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| if (st.field_attrs[field_index].@"comptime")
            0
        else
            comptimeLeafCount(st.field_types[field_index], deep_all_elements),
        else => comptimeLeafCount(StateT, deep_all_elements),
    };
}

fn topLevelFieldHasUnauditedView(comptime StateT: type, comptime field_index: usize) bool {
    if (comptime typeIsUnauditedCustomView(StateT)) return true;
    if (comptime typeHasCustomPerturbHook(StateT)) return false;
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| if (st.field_attrs[field_index].@"comptime")
            false
        else
            typeContainsUnauditedCustomView(st.field_types[field_index]),
        else => typeContainsUnauditedCustomView(StateT),
    };
}

fn perturbNthLeaf(comptime T: type, ptr: *T, target_leaf: usize, cursor: *usize, deep_all_elements: bool) bool {
    if (cursor.* == std.math.maxInt(usize)) return false;
    if (comptime typeIsUnauditedCustomView(T)) return false;
    if (comptime typeHasCustomPerturbHook(T)) {
        const count = comptime customPerturbLeafCount(T);
        if (count == 0) return false;
        const base = cursor.*;
        const end = base +| count;
        cursor.* = end;
        if (target_leaf >= base and target_leaf < end) {
            const mapped_idx = mapCustomPerturbSlot(T, target_leaf - base);
            return T.perturbForSensitivity(ptr, mapped_idx);
        }
        return false;
    }
    switch (@typeInfo(T)) {
        .bool => {
            const idx = cursor.*;
            cursor.* += 1;
            if (idx == target_leaf) {
                ptr.* = !ptr.*;
                return true;
            }
            return false;
        },
        .int => |info| {
            if (info.bits == 0) return false;
            const idx = cursor.*;
            cursor.* += 1;
            if (idx == target_leaf) {
                if (comptime info.signedness == .signed and info.bits == 1) {
                    ptr.* = if (ptr.* == 0) -1 else 0;
                } else {
                    ptr.* ^= 1;
                }
                return true;
            }
            return false;
        },
        .float => {
            const idx = cursor.*;
            cursor.* += 1;
            if (idx == target_leaf) {
                if (std.math.isNan(ptr.*)) {
                    ptr.* = 0.0;
                } else if (ptr.* == 0.0) {
                    ptr.* = 1.0;
                } else {
                    ptr.* = -ptr.*;
                }
                return true;
            }
            return false;
        },
        .error_set => |es| {
            if (es.error_names) |names| {
                if (names.len < 2) return false;
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    inline for (names) |name| {
                        const cand: T = @field(T, name);
                        if (cand != ptr.*) {
                            ptr.* = cand;
                            return true;
                        }
                    }
                }
                return false;
            } else {
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    ptr.* = if (ptr.* == error.SinebarSensitivityProbeA)
                        error.SinebarSensitivityProbeB
                    else
                        error.SinebarSensitivityProbeA;
                    return true;
                }
                return false;
            }
        },
        .error_union => |eu| {
            const has_err_slot: usize = if (@typeInfo(eu.error_set).error_set.error_names) |names|
                (if (names.len >= 1) 1 else 0)
            else
                1;
            const base = cursor.*;
            const end = base +| has_err_slot +| comptimeLeafCount(eu.payload, deep_all_elements);
            if (has_err_slot == 1 and target_leaf == base) {
                cursor.* = end;
                if (ptr.*) |_| {
                    if (comptime sensitivityDefaultValue(eu.error_set)) |e| {
                        ptr.* = e;
                        return true;
                    }
                    return false;
                } else |cur_err| {
                    if (comptime sensitivityDefaultValue(eu.payload)) |v| {
                        ptr.* = v;
                        return true;
                    }
                    var err_val: eu.error_set = cur_err;
                    var err_cursor: usize = 0;
                    if (perturbNthLeaf(eu.error_set, &err_val, 0, &err_cursor, deep_all_elements)) {
                        ptr.* = err_val;
                        return true;
                    }
                    return false;
                }
            }
            if (target_leaf >= base +| has_err_slot and target_leaf < end) {
                if (ptr.*) |*inner| {
                    var inner_cursor = base +| has_err_slot;
                    const hit = perturbNthLeaf(eu.payload, inner, target_leaf, &inner_cursor, deep_all_elements);
                    cursor.* = end;
                    return hit;
                } else |_| {}
            }
            cursor.* = end;
            return false;
        },
        .@"enum" => |e| {
            if (e.field_names.len >= 2) {
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    inline for (e.field_names) |fname| {
                        const cand: T = @field(T, fname);
                        if (cand != ptr.*) {
                            ptr.* = cand;
                            return true;
                        }
                    }
                }
                return false;
            }
            if (e.mode != .exhaustive) {
                const TagT = e.tag_type;
                const tag_info = @typeInfo(TagT).int;
                if (tag_info.bits == 0) return false;
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    var raw: TagT = @backingInt(ptr.*);
                    if (comptime tag_info.signedness == .signed and tag_info.bits == 1) {
                        raw = if (raw == 0) -1 else 0;
                    } else {
                        raw ^= 1;
                    }
                    ptr.* = @fromBackingInt(@intCast(raw));
                    return true;
                }
            }
            return false;
        },
        .optional => |opt| {
            const base = cursor.*;
            const end = base +| 1 +| comptimeLeafCount(opt.child, deep_all_elements);
            if (target_leaf == base) {
                cursor.* = end;
                if (ptr.* != null) {
                    ptr.* = null;
                    return true;
                } else if (comptime sensitivityDefaultValue(opt.child)) |v| {
                    ptr.* = v;
                    return true;
                }
                return false;
            }
            if (target_leaf > base and target_leaf < end) {
                if (ptr.*) |*inner| {
                    var inner_cursor = base + 1;
                    const hit = perturbNthLeaf(opt.child, inner, target_leaf, &inner_cursor, deep_all_elements);
                    cursor.* = end;
                    return hit;
                }
            }
            cursor.* = end;
            return false;
        },
        .array => |arr| {
            if (arr.len == 0) return false;
            const elem_leaves = comptimeLeafCount(arr.child, deep_all_elements);
            if (elem_leaves == 0) return false;
            if (!deep_all_elements) {
                return perturbNthLeaf(arr.child, &ptr.*[0], target_leaf, cursor, false);
            }
            const base = cursor.*;
            const total = std.math.mul(usize, arr.len, elem_leaves) catch std.math.maxInt(usize);
            if (target_leaf >= base and target_leaf - base < total) {
                const rel = target_leaf - base;
                const elem_idx = rel / elem_leaves;
                var elem_cursor = base + elem_idx * elem_leaves;
                const hit = perturbNthLeaf(arr.child, &ptr.*[elem_idx], target_leaf, &elem_cursor, true);
                cursor.* = base +| total;
                return hit;
            }
            cursor.* = base +| total;
            return false;
        },
        .vector => |vec| {
            if (vec.len == 0) return false;
            const elem_leaves = comptimeLeafCount(vec.child, deep_all_elements);
            if (elem_leaves == 0) return false;
            var arr_val: [vec.len]vec.child = ptr.*;
            if (!deep_all_elements) {
                if (perturbNthLeaf(vec.child, &arr_val[0], target_leaf, cursor, false)) {
                    ptr.* = arr_val;
                    return true;
                }
                return false;
            }
            const base = cursor.*;
            const total = std.math.mul(usize, vec.len, elem_leaves) catch std.math.maxInt(usize);
            if (target_leaf >= base and target_leaf - base < total) {
                const rel = target_leaf - base;
                const elem_idx = rel / elem_leaves;
                var elem_cursor = base + elem_idx * elem_leaves;
                const hit = perturbNthLeaf(vec.child, &arr_val[elem_idx], target_leaf, &elem_cursor, true);
                if (hit) ptr.* = arr_val;
                cursor.* = base +| total;
                return hit;
            }
            cursor.* = base +| total;
            return false;
        },
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types, st.field_attrs) |fname, FieldT, fattr| {
                if (fattr.@"comptime") continue;
                var val: FieldT = @field(ptr.*, fname);
                if (perturbNthLeaf(FieldT, &val, target_leaf, cursor, deep_all_elements)) {
                    @field(ptr.*, fname) = val;
                    return true;
                }
            }
            return false;
        },
        .@"union" => |u| {
            if (u.tag_type == null) return false;
            const tag_slots: usize = if (u.field_names.len >= 2) 1 else 0;
            const base = cursor.*;
            const end = base +| comptimeLeafCount(T, deep_all_elements);
            if (tag_slots == 1 and target_leaf == base) {
                cursor.* = end;
                const orig_tag = std.meta.activeTag(ptr.*);
                inline for (u.field_names, u.field_types) |fname, SubT| {
                    const cand_tag = @field(u.tag_type.?, fname);
                    if (cand_tag != orig_tag) {
                        if (comptime sensitivityDefaultValue(SubT)) |min_payload| {
                            ptr.* = @unionInit(T, fname, min_payload);
                            return true;
                        }
                    }
                }
                return false;
            }
            if (target_leaf >= base +| tag_slots and target_leaf < end) {
                switch (ptr.*) {
                    inline else => |payload, tag| {
                        const PayloadT = @TypeOf(payload);
                        if (PayloadT != void) {
                            const variant_offset: usize = if (deep_all_elements) blk: {
                                var off: usize = 0;
                                inline for (u.field_names, u.field_types) |fname, SubT| {
                                    if (comptime std.mem.eql(u8, fname, @tagName(tag))) break :blk off;
                                    off +|= comptimeLeafCount(SubT, true);
                                }
                                break :blk off;
                            } else 0;
                            const variant_base = base +| tag_slots +| variant_offset;
                            const variant_end = variant_base +| comptimeLeafCount(PayloadT, deep_all_elements);
                            if (target_leaf >= variant_base and target_leaf < variant_end) {
                                var val: PayloadT = payload;
                                var inner_cursor = variant_base;
                                if (perturbNthLeaf(PayloadT, &val, target_leaf, &inner_cursor, deep_all_elements)) {
                                    ptr.* = @unionInit(T, @tagName(tag), val);
                                    cursor.* = end;
                                    return true;
                                }
                            }
                        }
                    },
                }
            }
            cursor.* = end;
            return false;
        },
        else => return false,
    }
}

fn perturbTopLevelField(
    comptime StateT: type,
    state: *StateT,
    field_index: usize,
    target_leaf: usize,
    deep_all_elements: bool,
) bool {
    if (comptime typeIsUnauditedCustomView(StateT)) return false;
    if (comptime typeHasCustomPerturbHook(StateT)) {
        return StateT.perturbForSensitivity(state, field_index);
    }
    var cursor: usize = 0;
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| blk: {
            inline for (st.field_names, st.field_types, st.field_attrs, 0..) |fname, FieldT, fattr, fi| {
                if (field_index == fi) {
                    if (fattr.@"comptime") break :blk false;
                    var val: FieldT = @field(state.*, fname);
                    if (perturbNthLeaf(FieldT, &val, target_leaf, &cursor, deep_all_elements)) {
                        @field(state.*, fname) = val;
                        break :blk true;
                    }
                    break :blk false;
                }
            }
            break :blk false;
        },
        else => if (field_index == 0)
            perturbNthLeaf(StateT, state, target_leaf, &cursor, deep_all_elements)
        else
            false,
    };
}

fn isProjectionMismatchFailure(f: FailureInfo) bool {
    return f.projection_mismatch;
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
            const arr_val: [vec.len]vec.child = value;
            const max_preview = 8;
            out.appendSlice("{ ");
            const limit = @min(vec.len, max_preview);
            for (0..limit) |i| {
                if (i > 0) out.appendSlice(", ");
                formatLeafValue(vec.child, out, arr_val[i]);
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
            const exp_arr: [vec.len]vec.child = expected;
            const act_arr: [vec.len]vec.child = actual;
            for (0..vec.len) |idx| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendIndexPath(&next_path_buf, path, idx);
                if (findAndFormatMismatchDetail(vec.child, out, next_path, exp_arr[idx], act_arr[idx])) {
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
                            .projection_mismatch = true,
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
                            .projection_mismatch = true,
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
                        .projection_mismatch = true,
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

        pub const Milestones = PropertyTracker(Model);
        pub const CorpusResult = CorpusRunResult(Model, Action);

        const OomStepProbe = struct {
            step_index: usize,
            oom_reached: bool = false,
        };

        fn runTraceInternal(
            steps: []const Step,
            config: ShadowConfig,
            tracker: anytype,
            oom_probe: ?*OomStepProbe,
        ) RunSummary {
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
                return startupErrorSummaryFor(.model, err).withSeeds(null, config.seed);
            };
            defer deinitModel(Model, StateT, &model, model_alloc, model_used_alloc);
            const init_clock = env_inst.clock;
            var sut = initSut(Sut, &env_inst, config.near_limit) catch |err| {
                return startupErrorSummary(err).withSeeds(null, config.seed);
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
                return fail_summary.withSeeds(null, config.seed);
            }
            if (comptime @TypeOf(tracker) != @TypeOf(null)) tracker.observe(&model);

            var oom_injections: usize = 0;
            var expected_rejections: usize = 0;
            var faults: FaultCoverage = .{};

            const id_buf = resolveIdBuffer(config);
            const detail_buf = resolveDetailBuffer(config, id_buf);
            for (steps, 0..) |step, idx| {
                const oom_before = faults.oom_reached;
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
                    return fail_summary.withSeeds(null, config.seed);
                }
                if (oom_probe) |probe| {
                    if (idx == probe.step_index and faults.oom_reached > oom_before) {
                        probe.oom_reached = true;
                    }
                }
                if (comptime @TypeOf(tracker) != @TypeOf(null)) tracker.observe(&model);
            }

            return finalizeDeinit(
                &env_inst,
                &sut,
                &sut_deinited,
                steps.len,
                oom_injections,
                expected_rejections,
                faults,
            ).withSeeds(null, config.seed);
        }

        /// Executes `steps` against a fresh `(Env, Model, Sut)` triple, verifying
        /// outcome parity, projected-state equality, allocation balance on
        /// injected OOM, and all `inv_*` predicates after every step.
        pub fn runTrace(steps: []const Step, config: ShadowConfig) RunSummary {
            return runTraceInternal(steps, config, null, null);
        }

        /// Executes `steps` like `runTrace` while observing all valid model states
        /// into `tracker` for `sometimes_*` / `reachable_*` milestone coverage.
        pub fn runTraceObserving(
            steps: []const Step,
            config: ShadowConfig,
            tracker: *PropertyTracker(Model),
        ) RunSummary {
            return runTraceInternal(steps, config, tracker, null);
        }

        /// Replays a BFS-synthesized `WitnessEntry(Action)` corpus against `(Model, Sut)`,
        /// optionally sweeping `StepFaultPlan.oom_on_nth_alloc` across each witness step
        /// and enforcing `sometimes_*` / `reachable_*` milestone coverage.
        pub fn runCorpus(
            allocator: std.mem.Allocator,
            entries: []const bfs.WitnessEntry(Action),
            config: CorpusConfig,
        ) error{OutOfMemory}!CorpusResult {
            var tracker: PropertyTracker(Model) = .{};
            var witnesses_run: usize = 0;
            var oom_sweeps_run: usize = 0;

            var sweep_buf: std.ArrayList(Step) = .empty;
            defer sweep_buf.deinit(allocator);

            for (entries, 0..) |entry, w_idx| {
                witnesses_run += 1;
                if (entry.from_custom_initial_state and config.shadow.near_limit == null) {
                    return .{
                        .passed = false,
                        .witnesses_run = witnesses_run,
                        .oom_sweeps_run = oom_sweeps_run,
                        .failed_witness_index = w_idx,
                        .failed_witness_label = entry.label,
                        .failure_summary = .{
                            .passed = false,
                            .steps_executed = 0,
                            .oom_injections = 0,
                            .expected_rejections = 0,
                            .shadow_seed = config.shadow.seed,
                            .failure = .{
                                .step_index = 0,
                                .initial_state_failure = true,
                                .signature = .{
                                    .failure_kind = .startup_error,
                                    .origin = .model,
                                    .oom_injected = false,
                                    .failed_invariant_id = "corpus_custom_initial_state",
                                },
                            },
                        },
                        .unreached_property = tracker.unreachedProperty(),
                        .properties = tracker,
                    };
                }
                const base_summary = runTraceInternal(entry.steps, config.shadow, &tracker, null);
                if (!base_summary.passed) {
                    return .{
                        .passed = false,
                        .witnesses_run = witnesses_run,
                        .oom_sweeps_run = oom_sweeps_run,
                        .failed_witness_index = w_idx,
                        .failed_witness_label = entry.label,
                        .failure_summary = base_summary,
                        .unreached_property = tracker.unreachedProperty(),
                        .properties = tracker,
                    };
                }

                if (config.sweep_oom_steps and entry.steps.len > 0 and config.max_oom_allocs_per_step > 0) {
                    sweep_buf.clearRetainingCapacity();
                    try sweep_buf.appendSlice(allocator, entry.steps);
                    for (entry.steps, 0..) |orig_step, step_idx| {
                        var alloc_idx: u16 = 0;
                        while (alloc_idx < config.max_oom_allocs_per_step) : (alloc_idx += 1) {
                            sweep_buf.items[step_idx].fault_plan.oom_on_nth_alloc = alloc_idx;
                            oom_sweeps_run += 1;
                            var probe: OomStepProbe = .{ .step_index = step_idx };
                            const oom_summary = runTraceInternal(sweep_buf.items, config.shadow, &tracker, &probe);
                            sweep_buf.items[step_idx].fault_plan = orig_step.fault_plan;
                            if (!oom_summary.passed) {
                                return .{
                                    .passed = false,
                                    .witnesses_run = witnesses_run,
                                    .oom_sweeps_run = oom_sweeps_run,
                                    .failed_witness_index = w_idx,
                                    .failed_witness_label = entry.label,
                                    .failed_oom_step = step_idx,
                                    .failed_oom_alloc = alloc_idx,
                                    .failure_summary = oom_summary,
                                    .unreached_property = tracker.unreachedProperty(),
                                    .properties = tracker,
                                };
                            }
                            if (!probe.oom_reached) break;
                        }
                    }
                }
            }

            const unreached = tracker.unreachedProperty();
            const all_ok = !config.require_all_properties or (unreached == null);
            return .{
                .passed = all_ok,
                .witnesses_run = witnesses_run,
                .oom_sweeps_run = oom_sweeps_run,
                .unreached_property = unreached,
                .properties = tracker,
            };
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

            const summary = runTrace(generated, config).withSeeds(seed, config.seed);
            if (!summary.passed and summary.steps_executed < generated.len) {
                const prefix = try trimGeneratedSteps(allocator, generated, summary.steps_executed);
                return .{
                    .summary = summary,
                    .steps = prefix,
                    .action_seed = seed,
                    .shadow_seed = config.seed,
                };
            }
            return .{
                .summary = summary,
                .steps = generated,
                .action_seed = seed,
                .shadow_seed = config.seed,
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
                    .summary = startupErrorSummaryFor(.model, err).withSeeds(seed, config.seed),
                    .steps = trimmed,
                    .action_seed = seed,
                    .shadow_seed = config.seed,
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
                    .summary = startupErrorSummary(err).withSeeds(seed, config.seed),
                    .steps = trimmed,
                    .action_seed = seed,
                    .shadow_seed = config.seed,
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
                    .summary = fail_summary.withSeeds(seed, config.seed),
                    .steps = trimmed,
                    .action_seed = seed,
                    .shadow_seed = config.seed,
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
                        .summary = fail_summary.withSeeds(seed, config.seed),
                        .steps = trimmed,
                        .action_seed = seed,
                        .shadow_seed = config.seed,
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
            ).withSeeds(seed, config.seed);
            return .{
                .summary = summary,
                .steps = generated,
                .action_seed = seed,
                .shadow_seed = config.seed,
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

        const PerturbingSutProxy = struct {
            inner: Sut,

            pub fn init(e: *env.Env) anyerror!@This() {
                return .{ .inner = try initSut(Sut, e, null) };
            }

            pub fn initNearLimit(e: *env.Env, cfg: env.NearLimitConfig) anyerror!@This() {
                return .{ .inner = try initSut(Sut, e, cfg) };
            }

            pub fn deinit(self: *@This()) void {
                deinitSut(Sut, &self.inner);
            }

            pub fn step(self: *@This(), e: *env.Env, action: Action) @typeInfo(@TypeOf(Sut.step)).@"fn".return_type.? {
                const fn_info = @typeInfo(@TypeOf(Sut.step)).@"fn";
                if (comptime fn_info.param_types.len == 3) {
                    return self.inner.step(e, action);
                } else {
                    return self.inner.step(action);
                }
            }

            pub fn projectToModel(self: *const @This()) StateT {
                sensitivity_tls.proj_calls += 1;
                var projected = self.inner.projectToModel();
                if (perturbTopLevelField(
                    StateT,
                    &projected,
                    sensitivity_tls.field_target,
                    sensitivity_tls.leaf_target,
                    sensitivity_tls.deep_all_elements,
                )) {
                    sensitivity_tls.perturbed_calls += 1;
                }
                return projected;
            }

            pub fn checkInvariants(self: *const @This(), id_buf: []u8) ?[]const u8 {
                return checkSutInvariants(Sut, &self.inner, id_buf);
            }
        };

        /// Audits projection sensitivity by perturbing each top-level `Model.State` field
        /// via a comptime SUT proxy and asserting `runTrace` detects every perturbable field.
        ///
        /// Flags dead or unobserved projection fields (for example fields accidentally omitted
        /// by a custom `State.canonicalView()`, or vacuous harnesses where `projectToModel` is
        /// never checked). Deeper nested-leaf sweeps are automatically enabled when
        /// `AuditProfile.deep` is active.
        ///
        /// Safety contract for `canonicalView()`: types declaring `canonicalView()` may have
        /// cross-field invariants (e.g. `items[0..self.len]`) where raw field mutation would
        /// panic or read out of bounds. Such types are never blindly mutated; implement
        /// `pub fn perturbForSensitivity(self: *Self, field_index: usize) bool` for
        /// validity-preserving mutations, or declare
        /// `pub const sensitivity_allow_raw_perturbation = true;` if `canonicalView()` is
        /// total over arbitrary raw field values. Otherwise the report is marked `incomplete`.
        pub fn auditSensitivity(
            steps: []const Step,
            config: ShadowConfig,
        ) SensitivityReport(StateT) {
            return auditSensitivityWithConfig(steps, config, .{});
        }

        /// Configurable variant of `auditSensitivity`, allowing explicit control over
        /// `SensitivityConfig.deep_nested` and `max_deep_leaves_per_field`.
        pub fn auditSensitivityWithConfig(
            steps: []const Step,
            config: ShadowConfig,
            sensitivity_config: SensitivityConfig,
        ) SensitivityReport(StateT) {
            const saved_tls = sensitivity_tls;
            defer sensitivity_tls = saved_tls;

            const Report = SensitivityReport(StateT);
            const field_count = comptime sensitivityFieldCount(StateT);

            var report: Report = .{
                .baseline_passed = false,
                .total_fields = field_count,
            };
            inline for (0..field_count) |fi| {
                const fname: []const u8 = switch (@typeInfo(StateT)) {
                    .@"struct" => |st| st.field_names[fi],
                    else => "<root>",
                };
                report.fields[fi] = .{
                    .name = fname,
                    .status = .not_run,
                };
            }

            const baseline = runTrace(steps, config);
            if (!baseline.passed) {
                report.baseline_passed = false;
                report.baseline_failure = baseline.failure;
                report.all_detected = false;
                return report;
            }
            report.baseline_passed = true;

            if (comptime typeIsUnauditedCustomView(StateT)) {
                inline for (0..field_count) |fi| {
                    report.fields[fi].status = .skipped_unperturbable;
                }
                report.skipped_fields = field_count;
                report.incomplete = true;
                report.all_detected = false;
                return report;
            }

            const deep_leaf_budget: usize = sensitivity_config.max_deep_leaves_per_field;

            const ProxyRunner = ShadowRunner(Model, PerturbingSutProxy, Action);
            var halted_on_rerun_error = false;

            inline for (0..field_count) |fi| {
                if (!halted_on_rerun_error) {
                    var any_leaf_perturbed = false;
                    var any_leaf_undetected = false;
                    var any_rerun_error = false;
                    var any_proj_calls = false;
                    var first_detected_kind: ?FailureKind = null;
                    var first_detected_id: [FieldSensitivity.max_detected_id_len]u8 = @splat(0);
                    var first_detected_id_len: usize = 0;

                    const has_unaudited_nested = comptime topLevelFieldHasUnauditedView(StateT, fi);
                    if (has_unaudited_nested) report.incomplete = true;

                    const total_leaves = topLevelFieldLeafCount(StateT, fi, sensitivity_config.deep_nested);
                    const leaf_limit: usize = if (sensitivity_config.deep_nested)
                        @min(total_leaves, deep_leaf_budget)
                    else
                        total_leaves;
                    if (sensitivity_config.deep_nested and total_leaves > deep_leaf_budget) {
                        report.incomplete = true;
                    }

                    var leaf_idx: usize = 0;
                    while (leaf_idx < leaf_limit) : (leaf_idx += 1) {
                        sensitivity_tls = .{
                            .field_target = fi,
                            .proj_calls = 0,
                            .perturbed_calls = 0,
                            .leaf_target = leaf_idx,
                            .deep_all_elements = sensitivity_config.deep_nested,
                        };

                        const proxy_summary = ProxyRunner.runTrace(steps, config);
                        if (sensitivity_tls.proj_calls > 0) any_proj_calls = true;

                        if (proxy_summary.passed) {
                            if (sensitivity_tls.perturbed_calls == 0) {
                                // This structural leaf was inactive (e.g. null optional or void union
                                // variant); continue so sibling leaves with fixed indices are still tested.
                                continue;
                            }
                            any_leaf_perturbed = true;
                            any_leaf_undetected = true;
                            break;
                        } else {
                            const is_proj_mismatch = if (proxy_summary.failure) |f|
                                isProjectionMismatchFailure(f)
                            else
                                false;
                            if (sensitivity_tls.perturbed_calls == 0 or !is_proj_mismatch) {
                                // Unrelated rerun error (e.g. stateful allocator exhaustion) must not
                                // be misclassified as field detection.
                                any_rerun_error = true;
                                report.incomplete = true;
                                if (report.rerun_error == null) report.rerun_error = proxy_summary.failure;
                                break;
                            }
                            any_leaf_perturbed = true;
                            if (first_detected_kind == null) {
                                if (proxy_summary.failure) |f| {
                                    first_detected_kind = f.signature.failure_kind;
                                    const id = f.signature.failed_invariant_id;
                                    const n = @min(id.len, FieldSensitivity.max_detected_id_len);
                                    @memcpy(first_detected_id[0..n], id[0..n]);
                                    first_detected_id_len = n;
                                }
                            }
                        }
                        if (!sensitivity_config.deep_nested) break;
                    }

                    if (any_rerun_error) {
                        report.fields[fi].status = .not_run;
                        halted_on_rerun_error = true;
                    } else if (total_leaves == 0) {
                        report.fields[fi].status = .skipped_unperturbable;
                        report.skipped_fields += 1;
                    } else if (leaf_limit == 0) {
                        // Deep leaf budget was 0 for a perturbable field; leave .not_run and incomplete.
                        report.fields[fi].status = .not_run;
                    } else if (!any_proj_calls) {
                        // projectToModel was never checked during the trace.
                        report.fields[fi].status = .undetected;
                        report.checked_fields += 1;
                        report.undetected_fields += 1;
                    } else if (!any_leaf_perturbed) {
                        report.fields[fi].status = .skipped_unperturbable;
                        report.skipped_fields += 1;
                    } else if (any_leaf_undetected) {
                        report.fields[fi].status = .undetected;
                        report.checked_fields += 1;
                        report.undetected_fields += 1;
                    } else {
                        report.fields[fi].status = .detected;
                        report.fields[fi].failure_kind = first_detected_kind;
                        report.fields[fi].setDetectedId(first_detected_id[0..first_detected_id_len]);
                        report.checked_fields += 1;
                        report.detected_fields += 1;
                    }
                }
            }

            if (report.checked_fields == 0) report.incomplete = true;
            report.all_detected = report.baseline_passed and
                !report.incomplete and
                report.undetected_fields == 0 and
                report.checked_fields > 0;
            return report;
        }
    };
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

test {
    _ = @import("shadow_tests.zig");
    _ = @import("shadow_diag_tests.zig");
}

test "shadow: BFS witness corpus replays through ShadowRunner.runCorpus with OOM sweep and property tracking" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { push = 0, pop = 1, close = 2 };

    const StackModel = struct {
        pub const State = struct {
            len: u8 = 0,
            closed: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.closed) return out[0..0];
            out[0] = .push;
            out[1] = .pop;
            out[2] = .close;
            return out[0..3];
        }
        pub fn step(state: *State, action: Action) !void {
            if (state.closed) return error.Closed;
            switch (action) {
                .push => {
                    if (state.len >= 3) return error.Full;
                    state.len += 1;
                },
                .pop => {
                    if (state.len == 0) return error.Empty;
                    state.len -= 1;
                },
                .close => {
                    state.closed = true;
                },
            }
        }
        pub fn isTerminal(state: *const State) bool {
            return state.closed;
        }
        pub fn sometimes_full(state: *const State) bool {
            return state.len == 3;
        }
        pub fn reachable_closed(state: *const State) bool {
            return state.closed;
        }
    };

    const MakeSut = struct {
        fn build(comptime corrupt_on_oom: bool) type {
            return struct {
                const Self = @This();
                alloc: std.mem.Allocator,
                items: std.ArrayList(u8) = .empty,
                closed: bool = false,

                pub fn init(e: *env.Env) !Self {
                    return .{ .alloc = e.allocator() };
                }
                pub fn deinit(self: *Self) void {
                    self.items.deinit(self.alloc);
                }
                pub fn step(self: *Self, _: *env.Env, action: Action) !void {
                    if (self.closed) return error.Closed;
                    switch (action) {
                        .push => {
                            if (self.items.items.len >= 3) return error.Full;
                            self.items.append(self.alloc, 1) catch |err| {
                                if (comptime corrupt_on_oom) {
                                    self.closed = true;
                                }
                                return err;
                            };
                        },
                        .pop => {
                            if (self.items.items.len == 0) return error.Empty;
                            _ = self.items.pop();
                        },
                        .close => {
                            self.closed = true;
                        },
                    }
                }
                pub fn projectToModel(self: *const Self) StackModel.State {
                    return .{
                        .len = @intCast(self.items.items.len),
                        .closed = self.closed,
                    };
                }
            };
        }
    };

    // 1. Synthesize shortest concrete witness corpus from BFS.
    var bfs_res = try bfs.BfsModelChecker(StackModel, Action).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_witness_corpus = true,
    });
    defer bfs_res.deinit(alloc);
    try std.testing.expectEqual(bfs.BfsStatus.completed, bfs_res.status);
    try std.testing.expect(bfs_res.witness_corpus.len >= 6);

    // 2. Clean SUT passes corpus replay + OOM sweep and satisfies all sometimes_*/reachable_* properties.
    const CleanRunner = ShadowRunner(StackModel, MakeSut.build(false), Action);
    const clean_res = try CleanRunner.runCorpus(alloc, bfs_res.witness_corpus, .{
        .sweep_oom_steps = true,
        .max_oom_allocs_per_step = 4,
        .require_all_properties = true,
    });
    try std.testing.expect(clean_res.passed);
    try clean_res.expectAllPropertiesReached();
    try std.testing.expectEqual(bfs_res.witness_corpus.len, clean_res.witnesses_run);
    try std.testing.expect(clean_res.oom_sweeps_run > 0);
    try std.testing.expect(clean_res.properties.hitCount("sometimes_full").? > 0);
    try std.testing.expect(clean_res.properties.hitCount("reachable_closed").? > 0);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try clean_res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "corpus passed=true") != null);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try clean_res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("passed").?.bool);
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("properties").?.object.get("reached").?.integer);

    // 3. Buggy SUT that corrupts state on OOM is caught immediately by runCorpus OOM sweep.
    const BuggyRunner = ShadowRunner(StackModel, MakeSut.build(true), Action);
    const buggy_res = try BuggyRunner.runCorpus(alloc, bfs_res.witness_corpus, .{
        .sweep_oom_steps = true,
        .max_oom_allocs_per_step = 4,
    });
    try std.testing.expect(!buggy_res.passed);
    try std.testing.expect(buggy_res.failed_witness_index != null);
    try std.testing.expect(buggy_res.failed_oom_step != null);
    try std.testing.expectEqual(@as(?u16, 0), buggy_res.failed_oom_alloc);
    try std.testing.expect(buggy_res.failure_summary != null);
    try std.testing.expect(buggy_res.failure_summary.?.failure.?.oom_injected);

    // 4. Empty or partial corpus with require_all_properties = true fails closed on unreached property.
    const partial_res = try CleanRunner.runCorpus(alloc, &.{}, .{
        .require_all_properties = true,
    });
    try std.testing.expect(!partial_res.passed);
    try std.testing.expectEqualStrings("sometimes_full", partial_res.unreached_property.?);
    try std.testing.expectError(error.UnsatisfiedProperty, partial_res.expectAllPropertiesReached());

    // 5. PropertyTracker.merge combines milestones across independent runTraceObserving calls.
    var t1: CleanRunner.Milestones = .{};
    var t2: CleanRunner.Milestones = .{};
    const push3 = [_]trace.TraceStep(Action){
        trace.TraceStep(Action).init(.push),
        trace.TraceStep(Action).init(.push),
        trace.TraceStep(Action).init(.push),
    };
    const just_close = [_]trace.TraceStep(Action){
        trace.TraceStep(Action).init(.close),
    };
    try std.testing.expect(CleanRunner.runTraceObserving(&push3, .{}, &t1).passed);
    try std.testing.expectError(error.UnsatisfiedProperty, t1.expectAllReached());
    try std.testing.expect(CleanRunner.runTraceObserving(&just_close, .{}, &t2).passed);
    t1.merge(t2);
    try t1.expectAllReached();

    // 6. Self-contained Model (no nested `pub const State`) compiles and tracks sometimes_* cleanly.
    const SelfModel = struct {
        v: u8 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), action: Action) !void {
            if (action == .push) self.v += 1;
        }
        pub fn sometimes_nonzero(self: *const @This()) bool {
            return self.v > 0;
        }
    };
    const SelfSut = struct {
        v: u8 = 0,
        pub fn init(_: *env.Env) !@This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, action: Action) !void {
            if (action == .push) self.v += 1;
        }
        pub fn projectToModel(self: *const @This()) SelfModel {
            return .{ .v = self.v };
        }
    };
    const SelfRunner = ShadowRunner(SelfModel, SelfSut, Action);
    var st: SelfRunner.Milestones = .{};
    const one_push = [_]trace.TraceStep(Action){trace.TraceStep(Action).init(.push)};
    try std.testing.expect(SelfRunner.runTraceObserving(&one_push, .{}, &st).passed);
    try st.expectAllReached();
}

test "shadow: plain runTrace compiles with legacy reachable_ constant on model" {
    const Action = enum { inc };
    const LegacyModel = struct {
        pub const reachable_limit: u8 = 5;
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) !void {
            if (s.v >= reachable_limit) return error.Limit;
            s.v += 1;
        }
    };
    const Sut = struct {
        v: u8 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: Action) !void {
            if (self.v >= LegacyModel.reachable_limit) return error.Limit;
            self.v += 1;
        }
        pub fn projectToModel(self: *const @This()) LegacyModel.State {
            return .{ .v = self.v };
        }
    };

    const Runner = ShadowRunner(LegacyModel, Sut, Action);
    const steps = [_]trace.TraceStep(Action){
        trace.TraceStep(Action).init(.inc),
        trace.TraceStep(Action).init(.inc),
    };
    const summary = Runner.runTrace(&steps, .{});
    try std.testing.expect(summary.passed);
}

test "shadow: runCorpus OOM sweep probes alloc1 even when alloc0 suppresses a later planned OOM" {
    const Action = enum { prepare, probe };
    const Model = struct {
        pub const State = struct {
            prepared: bool = false,
            probed: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) !void {
            switch (a) {
                .prepare => {
                    if (s.prepared) return error.AlreadyPrepared;
                    s.prepared = true;
                },
                .probe => {
                    if (!s.prepared or s.probed) return error.NotReady;
                    s.probed = true;
                },
            }
        }
    };
    const BuggyOnSecondAllocSut = struct {
        alloc: std.mem.Allocator,
        prepared: bool = false,
        probed: bool = false,
        buf_a: ?[]u8 = null,
        buf_b: ?[]u8 = null,

        pub fn init(e: *env.Env) @This() {
            return .{ .alloc = e.allocator() };
        }
        pub fn deinit(self: *@This()) void {
            if (self.buf_a) |a| self.alloc.free(a);
            if (self.buf_b) |b| self.alloc.free(b);
        }
        pub fn step(self: *@This(), _: *env.Env, a: Action) !void {
            switch (a) {
                .prepare => {
                    if (self.prepared) return error.AlreadyPrepared;
                    const first = try self.alloc.alloc(u8, 8);
                    // Seeded bug: on second allocation OOM, leak-free cleanup runs
                    // but self.prepared is erroneously set true before returning OutOfMemory!
                    const second = self.alloc.alloc(u8, 8) catch |err| {
                        self.alloc.free(first);
                        self.prepared = true;
                        return err;
                    };
                    self.buf_a = first;
                    self.buf_b = second;
                    self.prepared = true;
                },
                .probe => {
                    if (!self.prepared or self.probed) return error.NotReady;
                    const tmp = try self.alloc.alloc(u8, 4);
                    self.alloc.free(tmp);
                    self.probed = true;
                },
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .prepared = self.prepared, .probed = self.probed };
        }
    };

    const Runner = ShadowRunner(Model, BuggyOnSecondAllocSut, Action);
    const steps = [_]trace.TraceStep(Action){
        trace.TraceStep(Action).init(.prepare),
        trace.TraceStep(Action).withFault(.probe, env.StepFaultPlan.withOom(0)),
    };
    const entries = [_]bfs.WitnessEntry(Action){
        .{ .kind = .action_accepted, .label = "probe", .steps = &steps },
    };

    const res = try Runner.runCorpus(std.testing.allocator, &entries, .{
        .sweep_oom_steps = true,
        .max_oom_allocs_per_step = 4,
        .require_all_properties = false,
    });
    try std.testing.expect(!res.passed);
    try std.testing.expectEqual(@as(?usize, 0), res.failed_oom_step);
    try std.testing.expectEqual(@as(?u16, 1), res.failed_oom_alloc);
}

test "shadow: runCorpus rejects custom initial_state corpus when shadow.near_limit is null" {
    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.v +|= 1;
        }
    };
    const Sut = struct {
        v: u8 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: Action) !void {
            self.v +|= 1;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .v = self.v };
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);
    const steps = [_]trace.TraceStep(Action){trace.TraceStep(Action).init(.inc)};
    const entries = [_]bfs.WitnessEntry(Action){
        .{
            .kind = .action_accepted,
            .label = "inc",
            .from_custom_initial_state = true,
            .steps = &steps,
        },
    };
    const res = try Runner.runCorpus(std.testing.allocator, &entries, .{
        .require_all_properties = false,
    });
    try std.testing.expect(!res.passed);
    try std.testing.expectEqual(@as(?usize, 0), res.failed_witness_index);
    const failure = res.failure_summary.?.failure.?;
    try std.testing.expectEqualStrings("corpus_custom_initial_state", failure.signature.failed_invariant_id);
}
