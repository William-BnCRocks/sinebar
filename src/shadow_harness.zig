const std = @import("std");
const builtin = @import("builtin");
const trace = @import("trace.zig");
const shrink = @import("shrink.zig");
const shadow = @import("shadow.zig");

pub const sut_clock_mutation_hint = "SUT mutated env.clock; treat env.clock as read-only and drive clock advances or wall jumps via TraceStep.fault_plan";

fn emitReport(text: []const u8) void {
    if (comptime builtin.os.tag != .freestanding) {
        std.debug.print("{s}", .{text});
    }
}

fn addFaultCoverage(dst: *shadow.FaultCoverage, other: shadow.FaultCoverage) void {
    dst.oom_scheduled += other.oom_scheduled;
    dst.oom_reached += other.oom_reached;
    dst.stream_scheduled += other.stream_scheduled;
    dst.sut_stream_reached += other.sut_stream_reached;
    dst.model_stream_reached += other.model_stream_reached;
    dst.disk_scheduled += other.disk_scheduled;
    dst.sut_disk_reached += other.sut_disk_reached;
    dst.model_disk_reached += other.model_disk_reached;
}

pub const ReportFormat = enum {
    text,
    json,
};

pub fn activeReportFormat() ReportFormat {
    const opts = @import("sinebar_audit_options");
    if (@hasDecl(opts, "report_format")) {
        return switch (opts.report_format) {
            .text => .text,
            .json => .json,
        };
    }
    return .text;
}

pub fn defaultSeedCount() usize {
    const opts = @import("sinebar_audit_options");
    return if (opts.audit_profile == .deep) 64 else 16;
}

pub const HarnessVerdict = enum {
    survived,
    killed,
    inconclusive,
};

pub const HarnessError = error{OutOfMemory} || std.Io.Writer.Error;

pub const HarnessInconclusiveReason = enum {
    none,
    planted_bug_survived,
    planted_startup_failure,
    planted_bug_shrink_failed,
    insufficient_clean_budget,
    unsatisfied_properties,
    blind_projection_fields,
    never_varied_fields,
    excessive_rejections,
};

pub const harness_verdict_schema = "sinebar.harness_verdict.v2";

pub const ReproInfo = struct {
    signature: shadow.FailureSignature,
    shadow_config: shadow.ShadowConfig,
    shrunk: bool = false,
    shrink_error: []const u8 = "",
    trigger_changed: bool = false,

    fn deinit(self: *ReproInfo, allocator: std.mem.Allocator) void {
        self.signature.deinitOwned(allocator);
    }
};

const never_varied_hint = "some projected fields kept one value in every clean run, so a hardcoded projection would pass; broaden the generator or initial state to exercise them (see sensitivity.fields[].varied)";

const trigger_changed_hint = "shrinking changed the trigger, so the shrunk steps may show a different bug; set shrink_config.require_same_trigger to keep the original trigger";

fn takeShrunkRepro(shrunk: anytype, shadow_config: shadow.ShadowConfig) ReproInfo {
    const signature = shrunk.signature;
    shrunk.signature = .{ .failure_kind = signature.failure_kind };
    return .{
        .signature = signature,
        .shadow_config = shadow_config,
        .shrunk = true,
        .trigger_changed = shrunk.trigger_changed,
    };
}

pub const HarnessConfig = struct {
    name: []const u8 = "unnamed",
    base_seed: u64 = 0x517e_ba70_4a7e_0001,
    planted_seeds: ?usize = null,
    clean_seeds: ?usize = null,
    steps_per_seed: usize = 64,
    shadow_config: shadow.ShadowConfig = .{},
    planted_shadow_config: ?shadow.ShadowConfig = null,
    shrink_config: shrink.ShrinkConfig = .{},
    planted_expected_kind: ?shadow.FailureKind = null,
    planted_expected_invariant: ?[]const u8 = null,
    planted_expect_startup_failure: bool = false,
    require_all_properties: bool = true,
    audit_sensitivity: bool = true,
    require_sensitive_projection: bool = true,
    require_varying_fields: bool = false,
    sensitivity_config: shadow.SensitivityConfig = .{},
    check_rejection_rate: bool = true,
    min_rejection_audit_steps: usize = 20,
    max_rejection_rate_bps: u16 = 9000,
    emit_report: bool = true,
    report_format_override: ?ReportFormat = null,
    report_writer: ?*std.Io.Writer = null,
};

const OwnedSignature = struct {
    sig: shadow.FailureSignature,
    owned_invariant_id: ?[]u8 = null,
    owned_error_code: ?[]u8 = null,
    owned_expected_error_code: ?[]u8 = null,
    owned_trigger_id: ?[]u8 = null,

    fn clone(allocator: std.mem.Allocator, src: shadow.FailureSignature) error{OutOfMemory}!OwnedSignature {
        var out: OwnedSignature = .{ .sig = src };
        errdefer out.deinit(allocator);

        if (src.failed_invariant_id.len > 0) {
            const copy = try allocator.dupe(u8, src.failed_invariant_id);
            out.owned_invariant_id = copy;
            out.sig.failed_invariant_id = copy;
        }
        if (src.error_code.len > 0) {
            const copy = try allocator.dupe(u8, src.error_code);
            out.owned_error_code = copy;
            out.sig.error_code = copy;
        }
        if (src.expected_error_code.len > 0) {
            const copy = try allocator.dupe(u8, src.expected_error_code);
            out.owned_expected_error_code = copy;
            out.sig.expected_error_code = copy;
        }
        if (src.trigger_id.len > 0) {
            const copy = try allocator.dupe(u8, src.trigger_id);
            out.owned_trigger_id = copy;
            out.sig.trigger_id = copy;
        }
        return out;
    }

    fn deinit(self: *OwnedSignature, allocator: std.mem.Allocator) void {
        if (self.owned_invariant_id) |buf| allocator.free(buf);
        if (self.owned_error_code) |buf| allocator.free(buf);
        if (self.owned_expected_error_code) |buf| allocator.free(buf);
        if (self.owned_trigger_id) |buf| allocator.free(buf);
        self.owned_trigger_id = null;
        self.owned_invariant_id = null;
        self.owned_error_code = null;
        self.owned_expected_error_code = null;
    }
};

const OwnedFailureInfo = struct {
    info: shadow.FailureInfo,
    owned_sig: OwnedSignature,
    owned_mismatch_detail: ?[]u8 = null,

    fn clone(allocator: std.mem.Allocator, src: shadow.FailureInfo) error{OutOfMemory}!OwnedFailureInfo {
        var owned_sig = try OwnedSignature.clone(allocator, src.signature);
        errdefer owned_sig.deinit(allocator);

        var detail_copy: ?[]u8 = null;
        if (src.mismatch_detail.len > 0) {
            detail_copy = try allocator.dupe(u8, src.mismatch_detail);
        }

        var info = src;
        info.signature = owned_sig.sig;
        if (detail_copy) |d| {
            info.mismatch_detail = d;
        }
        return .{
            .info = info,
            .owned_sig = owned_sig,
            .owned_mismatch_detail = detail_copy,
        };
    }

    fn deinit(self: *OwnedFailureInfo, allocator: std.mem.Allocator) void {
        self.owned_sig.deinit(allocator);
        if (self.owned_mismatch_detail) |buf| allocator.free(buf);
        self.owned_mismatch_detail = null;
    }
};

fn actionHasFuzzBoundsDepth(comptime T: type, comptime depth: usize) bool {
    if (depth == 0) return false;
    return switch (@typeInfo(T)) {
        .@"struct" => |st| blk: {
            if (@hasDecl(T, "fuzz_bounds")) break :blk true;
            inline for (st.field_types) |FieldT| {
                if (actionHasFuzzBoundsDepth(FieldT, depth - 1)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |un| blk: {
            if (@hasDecl(T, "fuzz_bounds")) break :blk true;
            inline for (un.field_types) |FieldT| {
                if (actionHasFuzzBoundsDepth(FieldT, depth - 1)) break :blk true;
            }
            break :blk false;
        },
        .optional => |opt| actionHasFuzzBoundsDepth(opt.child, depth - 1),
        .array => |arr| actionHasFuzzBoundsDepth(arr.child, depth - 1),
        .pointer => |ptr| if (ptr.size == .slice) actionHasFuzzBoundsDepth(ptr.child, depth - 1) else false,
        else => false,
    };
}

pub fn actionHasFuzzBounds(comptime Action: type) bool {
    return comptime actionHasFuzzBoundsDepth(Action, 8);
}

fn computeRejectionRateBps(rejections: usize, steps: usize) u16 {
    if (steps == 0) return 0;
    const clamped = @min(rejections, steps);
    const scaled: u128 = (@as(u128, clamped) * 10_000) / @as(u128, steps);
    return @intCast(@min(scaled, 10_000));
}

fn writeOptSeedJson(writer: *std.Io.Writer, seed: ?u64) std.Io.Writer.Error!void {
    if (seed) |s| {
        try writer.print("\"{d}\"", .{s});
    } else {
        try writer.writeAll("null");
    }
}

fn writeReproJson(
    comptime Action: type,
    writer: *std.Io.Writer,
    repro: ?ReproInfo,
    steps: []const trace.TraceStep(Action),
) std.Io.Writer.Error!void {
    const info = repro orelse return writer.writeAll("null");
    try writer.print("{{\"shrunk\":{any},\"shrink_error\":", .{info.shrunk});
    if (info.shrink_error.len > 0) {
        try trace.writeJsonString(writer, info.shrink_error);
    } else {
        try writer.writeAll("null");
    }
    try writer.print(",\"trigger_changed\":{any},\"signature\":", .{info.trigger_changed});
    try info.signature.writeJson(writer);
    try writer.writeAll(",\"shadow_config\":");
    try shadow.writeShadowConfigJson(writer, info.shadow_config);
    try writer.writeAll(",\"trace\":");
    try trace.writeTraceJson(Action, writer, steps);
    try writer.writeByte('}');
}

pub const VerdictSide = enum { planted, clean };

pub const VerdictReplay = struct {
    summary: shadow.RunSummary,
    reproduced: bool,
};

pub const VerdictReplayError = trace.TraceDecodeError || error{
    InvalidTraceBase64,
    InvalidShadowConfigJson,
    InvalidVerdictJson,
    UnsupportedVerdictSchema,
    VerdictHasNoRepro,
};

fn verdictField(value: std.json.Value, name: []const u8) error{InvalidVerdictJson}!std.json.Value {
    if (value != .object) return error.InvalidVerdictJson;
    return value.object.get(name) orelse error.InvalidVerdictJson;
}

pub fn replayVerdictJson(
    comptime Model: type,
    comptime Sut: type,
    comptime Action: type,
    allocator: std.mem.Allocator,
    verdict_json: []const u8,
    side: VerdictSide,
    base_config: shadow.ShadowConfig,
) VerdictReplayError!VerdictReplay {
    return replayVerdictJsonWithDiag(Model, Sut, Action, allocator, verdict_json, side, base_config, null);
}

pub fn replayVerdictJsonWithDiag(
    comptime Model: type,
    comptime Sut: type,
    comptime Action: type,
    allocator: std.mem.Allocator,
    verdict_json: []const u8,
    side: VerdictSide,
    base_config: shadow.ShadowConfig,
    diag_out: ?*trace.DecodeDiagnostic,
) VerdictReplayError!VerdictReplay {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, verdict_json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidVerdictJson,
    };
    defer parsed.deinit();
    const root = parsed.value;

    const schema = try verdictField(root, "schema");
    if (schema != .string) return error.InvalidVerdictJson;
    if (!std.mem.eql(u8, schema.string, harness_verdict_schema)) return error.UnsupportedVerdictSchema;

    const repro = try verdictField(root, switch (side) {
        .planted => "planted_repro",
        .clean => "clean_repro",
    });
    if (repro == .null) return error.VerdictHasNoRepro;
    const sbtr = try verdictField(try verdictField(repro, "trace"), "sbtr_base64");
    if (sbtr == .null) return error.VerdictHasNoRepro;
    if (sbtr != .string) return error.InvalidVerdictJson;
    const config = try shadow.applyShadowConfigJson(base_config, try verdictField(repro, "shadow_config"));
    const recorded = try verdictField(repro, "signature");

    const summary = try shadow.ShadowRunner(Model, Sut, Action).replaySbtrBase64WithDiag(allocator, sbtr.string, config, diag_out);
    return .{
        .summary = summary,
        .reproduced = if (summary.signature()) |sig| sig.matchesJson(recorded) else false,
    };
}

pub fn HarnessResult(comptime CleanModel: type, comptime Action: type) type {
    const CleanState = if (@hasDecl(CleanModel, "State")) CleanModel.State else CleanModel;
    return struct {
        const Self = @This();

        harness_name: []const u8,
        verdict: HarnessVerdict,
        inconclusive_reason: HarnessInconclusiveReason = .none,
        planted_bug_killed: bool = false,
        planted_failure_seed: ?u64 = null,
        planted_original_len: usize = 0,
        planted_shrunk_len: usize = 0,
        planted_signature: ?shadow.FailureSignature = null,
        planted_shrunk_steps: []trace.TraceStep(Action) = &.{},
        planted_repro: ?ReproInfo = null,
        clean_seeds_run: usize = 0,
        clean_steps_executed: usize = 0,
        clean_expected_rejections: usize = 0,
        clean_oom_injections: usize = 0,
        clean_faults: shadow.FaultCoverage = .{},
        clean_failure_seed: ?u64 = null,
        clean_original_len: usize = 0,
        clean_shrunk_len: usize = 0,
        clean_failure: ?shadow.FailureInfo = null,
        clean_shrunk_steps: []trace.TraceStep(Action) = &.{},
        clean_repro: ?ReproInfo = null,
        rejection_rate_bps: u16 = 0,
        action_has_fuzz_bounds: bool = actionHasFuzzBounds(Action),
        properties: shadow.PropertyTracker(CleanModel) = .{},
        sensitivity: ?shadow.SensitivityReport(CleanState) = null,
        hint: []const u8 = "",
        owned_planted_sig: ?OwnedSignature = null,
        owned_clean_failure: ?OwnedFailureInfo = null,
        owned_sensitivity_baseline_failure: ?OwnedFailureInfo = null,
        owned_sensitivity_rerun_error: ?OwnedFailureInfo = null,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            if (self.planted_shrunk_steps.len > 0) {
                allocator.free(self.planted_shrunk_steps);
                self.planted_shrunk_steps = &.{};
            }
            if (self.clean_shrunk_steps.len > 0) {
                allocator.free(self.clean_shrunk_steps);
                self.clean_shrunk_steps = &.{};
            }
            if (self.planted_repro) |*repro| {
                repro.deinit(allocator);
                self.planted_repro = null;
            }
            if (self.clean_repro) |*repro| {
                repro.deinit(allocator);
                self.clean_repro = null;
            }
            if (self.owned_planted_sig) |*owned| {
                owned.deinit(allocator);
                self.owned_planted_sig = null;
                self.planted_signature = null;
            }
            if (self.owned_clean_failure) |*owned| {
                owned.deinit(allocator);
                self.owned_clean_failure = null;
                self.clean_failure = null;
            }
            if (self.owned_sensitivity_baseline_failure) |*owned| {
                owned.deinit(allocator);
                self.owned_sensitivity_baseline_failure = null;
                if (self.sensitivity) |*sens| sens.baseline_failure = null;
            }
            if (self.owned_sensitivity_rerun_error) |*owned| {
                owned.deinit(allocator);
                self.owned_sensitivity_rerun_error = null;
                if (self.sensitivity) |*sens| sens.rerun_error = null;
            }
        }

        pub fn expectSurvived(self: Self) error{ HarnessKilled, HarnessInconclusive }!void {
            return switch (self.verdict) {
                .survived => {},
                .killed => error.HarnessKilled,
                .inconclusive => error.HarnessInconclusive,
            };
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "harness={s} verdict={s} reason={s} planted_killed={any} planted_shrunk={d}/{d} clean_seeds={d} clean_steps={d} rejections={d} ({d}bps)",
                .{
                    self.harness_name,
                    @tagName(self.verdict),
                    @tagName(self.inconclusive_reason),
                    self.planted_bug_killed,
                    self.planted_shrunk_len,
                    self.planted_original_len,
                    self.clean_seeds_run,
                    self.clean_steps_executed,
                    self.clean_expected_rejections,
                    self.rejection_rate_bps,
                },
            );
            if (self.clean_failure) |f| {
                try writer.print(" clean_failure=({f})", .{f});
            }
            if (self.hint.len > 0) {
                try writer.print(" hint=({s})", .{self.hint});
            }
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        fn writeReproText(
            writer: *std.Io.Writer,
            side: VerdictSide,
            seed: ?u64,
            signature: ?shadow.FailureSignature,
            repro: ?ReproInfo,
            original_len: usize,
            steps: []const trace.TraceStep(Action),
        ) std.Io.Writer.Error!void {
            const name = @tagName(side);
            if (seed) |s| try writer.print("  {s} seed={d}\n", .{ name, s });
            if (signature) |sig| try writer.print("  {s} signature: {f}\n", .{ name, sig });
            const info = repro orelse return;
            if (info.shrunk) {
                try writer.print("  {s} steps ({d} shrunk from {d}):\n", .{ name, steps.len, original_len });
            } else {
                try writer.print("  {s} steps ({d}, not shrunk: {s}):\n", .{ name, steps.len, info.shrink_error });
            }
            if (info.trigger_changed) {
                try writer.print("  warning: shrinking changed the {s} trigger to {q}\n", .{ name, info.signature.trigger_id });
            }
            for (steps, 0..) |step, i| {
                try writer.print("    [{d}] ", .{i});
                try trace.writeStepJson(Action, writer, step);
                try writer.writeByte('\n');
            }
            try writer.print("  {s} shadow_config: ", .{name});
            try shadow.writeShadowConfigJson(writer, info.shadow_config);
            try writer.print("\n  {s} sbtr_base64: ", .{name});
            trace.writeTraceBase64(Action, writer, steps) catch |err| switch (err) {
                error.WriteFailed => return error.WriteFailed,
                else => try writer.print("unavailable ({s})", .{@errorName(err)}),
            };
            try writer.writeByte('\n');
        }

        pub fn writeFailureReport(self: Self, writer: *std.Io.Writer, base_seed: u64) std.Io.Writer.Error!void {
            try writer.print("sinebar harness={s} verdict={s} reason={s} base_seed={d}\n", .{
                self.harness_name,
                @tagName(self.verdict),
                @tagName(self.inconclusive_reason),
                base_seed,
            });
            if (self.clean_failure) |f| {
                try writeReproText(
                    writer,
                    .clean,
                    self.clean_failure_seed,
                    f.signature,
                    self.clean_repro,
                    self.clean_original_len,
                    self.clean_shrunk_steps,
                );
                if (f.mismatch_detail.len > 0) try writer.print("  clean mismatch before shrinking: {s}\n", .{f.mismatch_detail});
            } else {
                try writeReproText(
                    writer,
                    .planted,
                    self.planted_failure_seed,
                    self.planted_signature,
                    self.planted_repro,
                    self.planted_original_len,
                    self.planted_shrunk_steps,
                );
            }
            switch (self.inconclusive_reason) {
                .unsatisfied_properties => if (self.properties.unreachedProperty()) |name| {
                    try writer.print("  unreached property: {s}\n", .{name});
                },
                .blind_projection_fields, .never_varied_fields => if (self.sensitivity) |sens| {
                    try writer.writeAll("  sensitivity: ");
                    try sens.writeSummary(writer);
                    try writer.writeByte('\n');
                },
                .excessive_rejections => try writer.print(
                    "  rejections: {d}/{d} steps ({d}bps)\n",
                    .{ self.clean_expected_rejections, self.clean_steps_executed, self.rejection_rate_bps },
                ),
                else => {},
            }
            if (self.hint.len > 0) try writer.print("  hint: {s}\n", .{self.hint});
        }

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            const opts = @import("sinebar_audit_options");
            const profile_name = @tagName(opts.audit_profile);

            try writer.writeAll("{\"schema\":\"" ++ harness_verdict_schema ++ "\",\"harness\":");
            try trace.writeJsonString(writer, self.harness_name);
            try writer.writeAll(",\"verdict\":");
            try trace.writeJsonString(writer, @tagName(self.verdict));
            try writer.writeAll(",\"inconclusive_reason\":");
            try trace.writeJsonString(writer, @tagName(self.inconclusive_reason));
            try writer.writeAll(",\"profile\":");
            try trace.writeJsonString(writer, profile_name);
            try writer.print(
                ",\"planted_bug_killed\":{any},\"planted_failure_seed\":",
                .{self.planted_bug_killed},
            );
            try writeOptSeedJson(writer, self.planted_failure_seed);
            try writer.print(
                ",\"planted_original_len\":{d},\"planted_shrunk_len\":{d},\"planted_signature\":",
                .{ self.planted_original_len, self.planted_shrunk_len },
            );
            if (self.planted_signature) |sig| {
                try sig.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"planted_repro\":");
            try writeReproJson(Action, writer, self.planted_repro, self.planted_shrunk_steps);
            try writer.print(
                ",\"clean_seeds_run\":{d},\"clean_steps_executed\":{d},\"clean_expected_rejections\":{d},\"clean_oom_injections\":{d},\"rejection_rate_bps\":{d},\"action_has_fuzz_bounds\":{any},\"clean_faults\":",
                .{
                    self.clean_seeds_run,
                    self.clean_steps_executed,
                    self.clean_expected_rejections,
                    self.clean_oom_injections,
                    self.rejection_rate_bps,
                    self.action_has_fuzz_bounds,
                },
            );
            try self.clean_faults.writeJson(writer);
            try writer.writeAll(",\"clean_failure_seed\":");
            try writeOptSeedJson(writer, self.clean_failure_seed);
            try writer.print(
                ",\"clean_original_len\":{d},\"clean_shrunk_len\":{d},\"clean_failure\":",
                .{ self.clean_original_len, self.clean_shrunk_len },
            );
            if (self.clean_failure) |f| {
                try f.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"clean_repro\":");
            try writeReproJson(Action, writer, self.clean_repro, self.clean_shrunk_steps);
            try writer.writeAll(",\"properties\":");
            try self.properties.writeJson(writer);
            try writer.writeAll(",\"sensitivity\":");
            if (self.sensitivity) |sens| {
                try sens.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"hint\":");
            try trace.writeJsonString(writer, self.hint);
            try writer.writeByte('}');
        }
    };
}

fn plantedMatchesExpected(sig: shadow.FailureSignature, config: HarnessConfig) bool {
    if (config.planted_expected_kind) |expected_kind| {
        if (sig.failure_kind != expected_kind) return false;
    }
    if (config.planted_expected_invariant) |expected_inv| {
        if (!std.mem.eql(u8, sig.failed_invariant_id, expected_inv)) return false;
    }
    return true;
}

fn plantedStartupIsExpected(config: HarnessConfig) bool {
    return config.planted_expect_startup_failure or config.planted_expected_kind == .startup_error;
}

fn emitResultReport(
    comptime CleanModel: type,
    comptime Action: type,
    allocator: std.mem.Allocator,
    config: HarnessConfig,
    result: HarnessResult(CleanModel, Action),
) HarnessError!void {
    if (!config.emit_report) return;
    const fmt = config.report_format_override orelse activeReportFormat();

    if (config.report_writer) |writer| {
        switch (fmt) {
            .json => {
                try result.writeJson(writer);
                try writer.writeByte('\n');
            },
            .text => {
                try result.writeSummary(writer);
                try writer.writeByte('\n');
                if (result.verdict != .survived) try result.writeFailureReport(writer, config.base_seed);
            },
        }
        return;
    }

    if (fmt == .text and result.verdict == .survived) return;

    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    switch (fmt) {
        .json => {
            result.writeJson(&out.writer) catch return error.OutOfMemory;
            out.writer.writeByte('\n') catch return error.OutOfMemory;
        },
        .text => result.writeFailureReport(&out.writer, config.base_seed) catch return error.OutOfMemory,
    }
    emitReport(out.written());
}

pub fn verifyHarness(
    comptime CleanModel: type,
    comptime CleanSut: type,
    comptime PlantedModel: type,
    comptime PlantedSut: type,
    comptime Action: type,
    allocator: std.mem.Allocator,
    config: HarnessConfig,
    gen_ctx: anytype,
    comptime nextStep: fn (
        ctx: @TypeOf(gen_ctx),
        prng: *std.Random.SplitMix64,
        step_idx: usize,
    ) trace.TraceStep(Action),
) HarnessError!HarnessResult(CleanModel, Action) {
    const CleanRunner = shadow.ShadowRunner(CleanModel, CleanSut, Action);
    const PlantedRunner = shadow.ShadowRunner(PlantedModel, PlantedSut, Action);
    const Step = trace.TraceStep(Action);

    const planted_seeds = config.planted_seeds orelse defaultSeedCount();
    const clean_seeds = config.clean_seeds orelse defaultSeedCount();
    const planted_shadow_cfg = config.planted_shadow_config orelse config.shadow_config;

    var result: HarnessResult(CleanModel, Action) = .{
        .harness_name = config.name,
        .verdict = .inconclusive,
    };
    errdefer result.deinit(allocator);

    const steps_buf = try allocator.alloc(Step, config.steps_per_seed);
    defer allocator.free(steps_buf);

    var planted_found = false;
    var planted_startup_rejected = false;
    var seed_idx: usize = 0;
    while (seed_idx < planted_seeds) : (seed_idx += 1) {
        const seed = config.base_seed +% @as(u64, @intCast(seed_idx));
        var prng = std.Random.SplitMix64.init(seed);
        for (0..config.steps_per_seed) |i| {
            steps_buf[i] = nextStep(gen_ctx, &prng, i);
        }

        const summary = PlantedRunner.runTrace(steps_buf, planted_shadow_cfg).withSeeds(seed, planted_shadow_cfg.seed);
        if (!summary.passed) {
            const failure = summary.failure orelse continue;
            const sig = failure.signature;
            if (failure.initial_state_failure and !plantedStartupIsExpected(config)) {
                if (!planted_startup_rejected) {
                    planted_startup_rejected = true;
                    result.planted_failure_seed = seed;
                    result.owned_planted_sig = try OwnedSignature.clone(allocator, sig);
                    result.planted_signature = result.owned_planted_sig.?.sig;
                    result.planted_repro = .{
                        .signature = try sig.dupe(allocator),
                        .shadow_config = planted_shadow_cfg,
                        .shrunk = true,
                    };
                }
                continue;
            }
            if (!plantedMatchesExpected(sig, config)) continue;

            if (result.owned_planted_sig) |*rejected| {
                rejected.deinit(allocator);
                result.owned_planted_sig = null;
                result.planted_signature = null;
                if (result.planted_repro) |*repro| repro.deinit(allocator);
                result.planted_repro = null;
            }
            planted_found = true;
            result.planted_bug_killed = true;
            result.planted_failure_seed = seed;
            const prefix_len = @min(summary.steps_executed, steps_buf.len);
            result.planted_original_len = prefix_len;

            const owned_sig = try OwnedSignature.clone(allocator, sig);
            result.owned_planted_sig = owned_sig;
            result.planted_signature = result.owned_planted_sig.?.sig;

            const failing_prefix = steps_buf[0..prefix_len];
            var shrunk = PlantedRunner.shrinkFailure(
                allocator,
                failing_prefix,
                result.planted_signature.?,
                planted_shadow_cfg,
                config.shrink_config,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    result.planted_shrunk_steps = try allocator.dupe(Step, failing_prefix);
                    result.planted_shrunk_len = prefix_len;
                    result.planted_repro = .{
                        .signature = try result.planted_signature.?.dupe(allocator),
                        .shadow_config = planted_shadow_cfg,
                        .shrink_error = @errorName(err),
                    };
                    result.verdict = .inconclusive;
                    result.inconclusive_reason = .planted_bug_shrink_failed;
                    result.hint = "planted bug failed to reproduce cleanly during shrinking; check for nondeterminism";
                    try emitResultReport(CleanModel, Action, allocator, config, result);
                    return result;
                },
            };
            result.planted_shrunk_len = shrunk.shrunk_len;
            result.planted_shrunk_steps = shrunk.steps;
            result.planted_repro = takeShrunkRepro(&shrunk, planted_shadow_cfg);
            shrunk.steps = &.{};
            shrunk.deinit(allocator);
            break;
        }
    }

    if (!planted_found and config.steps_per_seed > 0) {
        result.verdict = .inconclusive;
        if (planted_startup_rejected) {
            result.inconclusive_reason = .planted_startup_failure;
            result.hint = "planted SUT failed before its first step, so no step-level bug was detected; fix PlantedSut.init or its initial projection, or set planted_expect_startup_failure if the startup failure is the planted bug";
        } else {
            result.inconclusive_reason = .planted_bug_survived;
            result.hint = "planted bug survived all verification seeds; strengthen invariants, projection, or step generator";
        }
        try emitResultReport(CleanModel, Action, allocator, config, result);
        return result;
    }

    if (clean_seeds == 0 or config.steps_per_seed == 0) {
        result.verdict = .inconclusive;
        result.inconclusive_reason = .insufficient_clean_budget;
        result.hint = "clean_seeds and steps_per_seed must both be greater than zero to certify survived";
        try emitResultReport(CleanModel, Action, allocator, config, result);
        return result;
    }

    const CleanState = if (@hasDecl(CleanModel, "State")) CleanModel.State else CleanModel;
    const CleanObserver = struct {
        properties: *shadow.PropertyTracker(CleanModel),
        variation: shadow.FieldVariationTracker(CleanState) = .{},

        pub fn observe(self: *@This(), state: *const CleanState) void {
            self.properties.observe(state);
            self.variation.observe(state);
        }
    };
    var observer: CleanObserver = .{ .properties = &result.properties };

    var sample_trace: ?[]Step = null;
    defer if (sample_trace) |st| allocator.free(st);

    seed_idx = 0;
    while (seed_idx < clean_seeds) : (seed_idx += 1) {
        const seed = config.base_seed +% @as(u64, @intCast(seed_idx));
        var prng = std.Random.SplitMix64.init(seed);
        for (0..config.steps_per_seed) |i| {
            steps_buf[i] = nextStep(gen_ctx, &prng, i);
        }

        const summary = CleanRunner.runTraceWithObserver(steps_buf, config.shadow_config, &observer)
            .withSeeds(seed, config.shadow_config.seed);
        result.clean_seeds_run += 1;
        result.clean_steps_executed += summary.steps_executed;
        result.clean_expected_rejections += summary.expected_rejections;
        result.clean_oom_injections += summary.oom_injections;
        addFaultCoverage(&result.clean_faults, summary.faults);

        if (!summary.passed) {
            result.verdict = .killed;
            result.clean_failure_seed = seed;
            const prefix_len = @min(summary.steps_executed, steps_buf.len);
            result.clean_original_len = prefix_len;
            result.rejection_rate_bps = computeRejectionRateBps(
                result.clean_expected_rejections,
                result.clean_steps_executed,
            );

            if (summary.failure) |f| {
                const owned_f = try OwnedFailureInfo.clone(allocator, f);
                result.owned_clean_failure = owned_f;
                result.clean_failure = result.owned_clean_failure.?.info;
                if (std.mem.eql(u8, f.signature.failed_invariant_id, "sut_clock_mutation")) {
                    result.hint = sut_clock_mutation_hint;
                }

                const failing_prefix = steps_buf[0..prefix_len];
                if (CleanRunner.shrinkFailure(
                    allocator,
                    failing_prefix,
                    result.clean_failure.?.signature,
                    config.shadow_config,
                    config.shrink_config,
                )) |shrunk_val| {
                    var shrunk = shrunk_val;
                    result.clean_shrunk_len = shrunk.shrunk_len;
                    result.clean_shrunk_steps = shrunk.steps;
                    result.clean_repro = takeShrunkRepro(&shrunk, config.shadow_config);
                    if (result.clean_repro.?.trigger_changed and result.hint.len == 0) {
                        result.hint = trigger_changed_hint;
                    }
                    shrunk.steps = &.{};
                    shrunk.deinit(allocator);
                } else |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        result.clean_shrunk_steps = try allocator.dupe(Step, failing_prefix);
                        result.clean_shrunk_len = prefix_len;
                        result.clean_repro = .{
                            .signature = try result.clean_failure.?.signature.dupe(allocator),
                            .shadow_config = config.shadow_config,
                            .shrink_error = @errorName(err),
                        };
                        if (result.hint.len == 0) {
                            result.hint = "clean failure did not reproduce during shrinking; the embedded trace is the unshrunk failing prefix, check for nondeterminism";
                        }
                    },
                }
            }

            try emitResultReport(CleanModel, Action, allocator, config, result);
            return result;
        }

        if (sample_trace == null and config.audit_sensitivity and steps_buf.len > 0) {
            sample_trace = try allocator.dupe(Step, steps_buf);
        }
    }

    if (result.clean_steps_executed == 0) {
        result.verdict = .inconclusive;
        result.inconclusive_reason = .insufficient_clean_budget;
        result.hint = "zero clean steps were executed; increase clean_seeds and steps_per_seed to certify survived";
        try emitResultReport(CleanModel, Action, allocator, config, result);
        return result;
    }

    result.rejection_rate_bps = computeRejectionRateBps(
        result.clean_expected_rejections,
        result.clean_steps_executed,
    );

    if (config.audit_sensitivity) {
        const audit_steps: []const Step = if (sample_trace) |st| st else &.{};
        var sens = CleanRunner.auditSensitivityWithConfig(
            audit_steps,
            config.shadow_config,
            config.sensitivity_config,
        );
        if (sens.baseline_failure) |bf| {
            result.owned_sensitivity_baseline_failure = try OwnedFailureInfo.clone(allocator, bf);
            sens.baseline_failure = result.owned_sensitivity_baseline_failure.?.info;
        }
        if (sens.rerun_error) |re| {
            result.owned_sensitivity_rerun_error = try OwnedFailureInfo.clone(allocator, re);
            sens.rerun_error = result.owned_sensitivity_rerun_error.?.info;
        }
        observer.variation.applyTo(&sens);
        result.sensitivity = sens;
    }

    if (config.require_all_properties and shadow.PropertyTracker(CleanModel).total > 0) {
        if (result.properties.unreachedProperty() != null) {
            result.verdict = .inconclusive;
            result.inconclusive_reason = .unsatisfied_properties;
            result.hint = "not all sometimes_*/reachable_* property milestones were reached across clean seeds; broaden generator or seed budget";
            try emitResultReport(CleanModel, Action, allocator, config, result);
            return result;
        }
    }

    if (config.check_rejection_rate and
        result.clean_steps_executed >= config.min_rejection_audit_steps and
        result.rejection_rate_bps > config.max_rejection_rate_bps)
    {
        result.verdict = .inconclusive;
        result.inconclusive_reason = .excessive_rejections;
        result.hint = if (result.action_has_fuzz_bounds)
            "action rejection rate exceeded max_rejection_rate_bps; tighten Action.fuzz_bounds or step generator distribution so traces reach deep states"
        else
            "action rejection rate exceeded max_rejection_rate_bps; declare pub const fuzz_bounds on Action (or tighten step generation) so traces reach deep states";
        try emitResultReport(CleanModel, Action, allocator, config, result);
        return result;
    }

    if (config.audit_sensitivity and config.require_sensitive_projection) {
        if (result.sensitivity) |sens| {
            if (!sens.baseline_passed or sens.undetected_fields > 0 or sens.incomplete or sens.rerun_error != null) {
                result.verdict = .inconclusive;
                result.inconclusive_reason = .blind_projection_fields;
                result.hint = "the comparator coverage audit perturbed a projected field and no check failed; wire the field into the compared state or an invariant";
                try emitResultReport(CleanModel, Action, allocator, config, result);
                return result;
            }
        }
    }

    if (result.sensitivity) |sens| {
        if (sens.never_varied_fields > 0) {
            result.hint = never_varied_hint;
            if (config.require_varying_fields) {
                result.verdict = .inconclusive;
                result.inconclusive_reason = .never_varied_fields;
                try emitResultReport(CleanModel, Action, allocator, config, result);
                return result;
            }
        }
    }

    result.verdict = .survived;
    result.inconclusive_reason = .none;
    try emitResultReport(CleanModel, Action, allocator, config, result);
    return result;
}

pub fn verifyFuzzHarness(
    comptime CleanModel: type,
    comptime CleanSut: type,
    comptime PlantedModel: type,
    comptime PlantedSut: type,
    comptime Action: type,
    allocator: std.mem.Allocator,
    config: HarnessConfig,
) HarnessError!HarnessResult(CleanModel, Action) {
    const Step = trace.TraceStep(Action);
    const FuzzGen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) Step {
            var raw: [64]u8 = undefined;
            var i: usize = 0;
            while (i < raw.len) : (i += 8) {
                const word = prng.next();
                std.mem.writeInt(u64, raw[i..][0..8], word, .little);
            }
            var single: [1]Step = undefined;
            const decoded = trace.decodeFuzzBytes(Action, &raw, &single);
            if (decoded.len > 0) return decoded[0];
            var zero_raw: [64]u8 = @splat(0);
            const fallback = trace.decodeFuzzBytes(Action, &zero_raw, &single);
            return fallback[0];
        }
    };
    return verifyHarness(
        CleanModel,
        CleanSut,
        PlantedModel,
        PlantedSut,
        Action,
        allocator,
        config,
        {},
        FuzzGen.next,
    );
}

test {
    _ = @import("shadow_harness_tests.zig");
}
