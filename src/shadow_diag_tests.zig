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

    const res_model_inv = Runner.runTrace(&.{Runner.Step.init(.{ .trigger_model_inv = 9 })}, .{});
    try std.testing.expect(!res_model_inv.passed);
    try std.testing.expectEqual(FailureOrigin.model, res_model_inv.failure.?.signature.origin);
    try std.testing.expectEqualStrings("model_inv_bucket_9", res_model_inv.failure.?.signature.failed_invariant_id);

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

    const r_arr = Runner.runTrace(&.{Runner.Step.init(.bad_array_field)}, .{});
    try std.testing.expect(!r_arr.passed);
    try std.testing.expectEqualStrings("shots.tombstoned", r_arr.failure.?.signature.failed_invariant_id);
    try std.testing.expectEqualStrings("shots[3].tombstoned: expected=false projected=true", r_arr.failure.?.mismatch_detail);

    const r_opt = Runner.runTrace(&.{Runner.Step.init(.bad_optional_presence)}, .{});
    try std.testing.expect(!r_opt.passed);
    try std.testing.expectEqualStrings("opt_slot", r_opt.failure.?.signature.failed_invariant_id);
    try std.testing.expect(std.mem.startsWith(u8, r_opt.failure.?.mismatch_detail, "opt_slot: expected="));
    try std.testing.expect(std.mem.endsWith(u8, r_opt.failure.?.mismatch_detail, " projected=null"));

    const r_upay = Runner.runTrace(&.{Runner.Step.init(.bad_union_payload)}, .{});
    try std.testing.expect(!r_upay.passed);
    try std.testing.expectEqualStrings("payload.count: expected=10 projected=42", r_upay.failure.?.mismatch_detail);

    const r_utag = Runner.runTrace(&.{Runner.Step.init(.bad_union_tag)}, .{});
    try std.testing.expect(!r_utag.passed);
    try std.testing.expect(std.mem.startsWith(u8, r_utag.failure.?.mismatch_detail, "payload: expected="));

    var tiny_buf: [20]u8 = undefined;
    const r_trunc = Runner.runTrace(&.{Runner.Step.init(.bad_array_field)}, .{ .detail_buffer = &tiny_buf });
    try std.testing.expect(!r_trunc.passed);
    try std.testing.expectEqual(@as(usize, 20), r_trunc.failure.?.mismatch_detail.len);
    try std.testing.expect(std.mem.endsWith(u8, r_trunc.failure.?.mismatch_detail, "..."));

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

test "ShadowRunner mismatch_detail handles non-formattable canonicalView states, overlapping scratch buffers, and wide f128 floats" {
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
        Runner4.Step.withFault(.send_stream, env.StepFaultPlan.withChannelStreamFault(.write, .rst, 0, 0)),
        Runner4.Step.init(.toggle_gate),
        Runner4.Step.withFault(
            .send_stream,
            env.StepFaultPlan.withChannelStreamFault(.write, .rst, 0, 0).andMonoDelta(50),
        ),
        Runner4.Step.withFault(.send_stream, env.StepFaultPlan.withChannelStreamFault(.read, .rst, 0, 0)),
        Runner4.Step.withFault(.sync_disk, env.StepFaultPlan.withDiskFault(.fsync_err, 0, 0)),
        Runner4.Step.withFault(
            .alloc_and_stream,
            env.StepFaultPlan.withOom(0).andChannelStreamFault(.write, .rst, 0, 0),
        ),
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

test "shadow: RunSummary and SeededRunResult surface action_seed, shadow_seed, writeSummary, and writeJson" {
    const Action = enum(u8) { inc };
    const Model = struct {
        pub const State = struct { n: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, _: Action) void {
            state.n += 1;
        }
    };
    const Sut = struct {
        n: u32 = 0,
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: Action) void {
            self.n += 1;
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return .{ .n = self.n };
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.inc);
        }
        fn nextGuided(_: void, _: *std.Random.SplitMix64, _: *const Model.State, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.inc);
        }
    };

    var seeded = try Runner.runSeeded(std.testing.allocator, 0x1111, 3, .{ .seed = 0x2222 }, {}, Gen.next);
    defer seeded.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 0x1111), seeded.action_seed);
    try std.testing.expectEqual(@as(u64, 0x2222), seeded.shadow_seed);
    try std.testing.expectEqual(@as(?u64, 0x1111), seeded.summary.action_seed);
    try std.testing.expectEqual(@as(?u64, 0x2222), seeded.summary.shadow_seed);

    var guided = try Runner.runGuided(std.testing.allocator, 0x3333, 2, .{ .seed = 0x4444 }, {}, Gen.nextGuided);
    defer guided.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 0x3333), guided.action_seed);
    try std.testing.expectEqual(@as(u64, 0x4444), guided.shadow_seed);
    try std.testing.expectEqual(@as(?u64, 0x3333), guided.summary.action_seed);
    try std.testing.expectEqual(@as(?u64, 0x4444), guided.summary.shadow_seed);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try seeded.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u64, 0x1111), try std.fmt.parseInt(u64, parsed.value.object.get("action_seed").?.string, 10));
    try std.testing.expectEqual(@as(u64, 0x2222), try std.fmt.parseInt(u64, parsed.value.object.get("shadow_seed").?.string, 10));
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("trace_len").?.integer);
    const sum_obj = parsed.value.object.get("summary").?.object;
    try std.testing.expect(sum_obj.get("passed").?.bool);
    try std.testing.expectEqual(@as(u64, 0x1111), try std.fmt.parseInt(u64, sum_obj.get("action_seed").?.string, 10));
    try std.testing.expectEqual(@as(u64, 0x2222), try std.fmt.parseInt(u64, sum_obj.get("shadow_seed").?.string, 10));

    const rebuilt: shadow.SeededRunResult(Action) = .{ .summary = seeded.summary, .steps = seeded.steps };
    var rebuilt_buf: [1024]u8 = undefined;
    var rw = std.Io.Writer.fixed(&rebuilt_buf);
    try rebuilt.writeJson(&rw);
    const rebuilt_parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, rw.buffered(), .{});
    defer rebuilt_parsed.deinit();
    try std.testing.expectEqual(@as(u64, 0x1111), try std.fmt.parseInt(u64, rebuilt_parsed.value.object.get("action_seed").?.string, 10));
    try std.testing.expectEqual(@as(u64, 0x2222), try std.fmt.parseInt(u64, rebuilt_parsed.value.object.get("shadow_seed").?.string, 10));
    const rebuilt_sum = rebuilt_parsed.value.object.get("summary").?.object;
    try std.testing.expectEqualStrings(
        rebuilt_parsed.value.object.get("action_seed").?.string,
        rebuilt_sum.get("action_seed").?.string,
    );
    try std.testing.expectEqualStrings(
        rebuilt_parsed.value.object.get("shadow_seed").?.string,
        rebuilt_sum.get("shadow_seed").?.string,
    );

    const default_cfg: ShadowConfig = .{};
    const tr = Runner.runTrace(&.{trace.TraceStep(Action).init(.inc)}, default_cfg);
    try std.testing.expectEqual(@as(?u64, null), tr.action_seed);
    try std.testing.expectEqual(@as(?u64, default_cfg.seed), tr.shadow_seed);
    var tr_buf: [512]u8 = undefined;
    var trw = std.Io.Writer.fixed(&tr_buf);
    try tr.writeJson(&trw);
    const tr_parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, trw.buffered(), .{});
    defer tr_parsed.deinit();
    try std.testing.expect(tr_parsed.value.object.get("action_seed").? == .null);
    try std.testing.expectEqual(
        default_cfg.seed,
        try std.fmt.parseInt(u64, tr_parsed.value.object.get("shadow_seed").?.string, 10),
    );
}

test "shadow: FailureInfo and failing RunSummary writeSummary and writeJson handle escapes and high-bit seeds" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { fail_step };
    const Model = struct {
        pub const State = struct { x: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, _: Action) void {
            state.x += 1;
        }
    };
    const BuggySut = struct {
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: *env.Env, _: Action) void {}
        pub fn projectToModel(_: *const @This()) Model.State {
            return .{ .x = 99 };
        }
    };

    const Runner = ShadowRunner(Model, BuggySut, Action);
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: usize) trace.TraceStep(Action) {
            return trace.TraceStep(Action).init(.fail_step);
        }
    };

    const high_action_seed: u64 = 0xffff_ffff_ffff_fffe;
    const high_shadow_seed: u64 = 0x8000_0000_0000_0001;
    var res = try Runner.runSeeded(alloc, high_action_seed, 4, .{ .seed = high_shadow_seed }, {}, Gen.next);
    defer res.deinit(alloc);

    try std.testing.expect(!res.summary.passed);
    try std.testing.expect(res.summary.failure != null);
    try std.testing.expectEqual(high_action_seed, res.action_seed);
    try std.testing.expectEqual(high_shadow_seed, res.shadow_seed);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "passed=false") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "action_seed=18446744073709551614") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "shadow_seed=9223372036854775809") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "trace_len=0") != null);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(
        high_action_seed,
        try std.fmt.parseInt(u64, parsed.value.object.get("action_seed").?.string, 10),
    );
    try std.testing.expectEqual(
        high_shadow_seed,
        try std.fmt.parseInt(u64, parsed.value.object.get("shadow_seed").?.string, 10),
    );
    const sum_obj = parsed.value.object.get("summary").?.object;
    try std.testing.expect(!sum_obj.get("passed").?.bool);
    try std.testing.expectEqual(
        high_action_seed,
        try std.fmt.parseInt(u64, sum_obj.get("action_seed").?.string, 10),
    );
    try std.testing.expectEqual(
        high_shadow_seed,
        try std.fmt.parseInt(u64, sum_obj.get("shadow_seed").?.string, 10),
    );
    const fail_obj = sum_obj.get("failure").?.object;
    try std.testing.expect(fail_obj.get("initial_state_failure").?.bool);
    try std.testing.expect(fail_obj.get("mismatch_detail").?.string.len > 0);
}

test "ShadowRunner.auditSensitivity detects every top-level field across rich canonical types" {
    const Mode = enum(u8) { idle = 0, active = 1 };
    const Nested = struct {
        epoch: u32 = 1,
        ready: bool = true,
    };
    const Tagged = union(enum) {
        none,
        code: u16,
    };
    const RichState = struct {
        flag: bool = false,
        count: u32 = 5,
        bit: i1 = 0,
        ratio: f64 = 0.0,
        mode: Mode = .idle,
        opt: ?u16 = null,
        buf: [3]u8 = .{ 1, 2, 3 },
        nested: Nested = .{},
        tagged: Tagged = .none,
        unit: void = {},
        zero_bits: u0 = 0,
    };
    const Action = enum(u8) { step_ok };

    const Model = struct {
        pub const State = RichState;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.count += 1;
            s.flag = !s.flag;
        }
    };
    const Sut = struct {
        state: RichState = .{},
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: Action) void {
            self.state.count += 1;
            self.state.flag = !self.state.flag;
        }
        pub fn projectToModel(self: *const @This()) RichState {
            return self.state;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);
    const steps = [_]Runner.Step{Runner.Step.init(.step_ok)};
    const report = Runner.auditSensitivity(&steps, .{});

    try report.expectAllDetected();
    try std.testing.expect(report.baseline_passed);
    try std.testing.expect(report.all_detected);
    try std.testing.expectEqual(@as(usize, 11), report.total_fields);
    try std.testing.expectEqual(@as(usize, 9), report.checked_fields);
    try std.testing.expectEqual(@as(usize, 9), report.detected_fields);
    try std.testing.expectEqual(@as(usize, 0), report.undetected_fields);
    try std.testing.expectEqual(@as(usize, 2), report.skipped_fields);

    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, report.fields[0].status);
    try std.testing.expectEqualStrings("flag", report.fields[0].detectedId());
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, report.fields[1].status);
    try std.testing.expectEqualStrings("count", report.fields[1].detectedId());
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.skipped_unperturbable, report.fields[9].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.skipped_unperturbable, report.fields[10].status);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try report.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "all_detected=true") != null);

    var json_buf: [2048]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try report.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("all_detected").?.bool);
    try std.testing.expectEqual(@as(i64, 9), parsed.value.object.get("detected_fields").?.integer);
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("skipped_fields").?.integer);
}

test "ShadowRunner.auditSensitivity flags dead top-level and deep nested projection fields" {
    const Meta = struct {
        observed: u32 = 10,
        dead_nested: u32 = 20,
    };
    const LeakyState = struct {
        visible: u32 = 1,
        ignored_epoch: u64 = 7,
        meta: Meta = .{},

        pub const sensitivity_allow_raw_perturbation = true;
        pub const View = struct {
            visible: u32,
            meta_observed: u32,
        };
        pub fn canonicalView(self: *const @This()) View {
            return .{
                .visible = self.visible,
                .meta_observed = self.meta.observed,
            };
        }
    };
    const Action = enum(u8) { tick };
    const Model = struct {
        pub const State = LeakyState;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.visible += 1;
        }
    };
    const Sut = struct {
        state: LeakyState = .{},
        pub fn init(_: *env.Env) @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: *env.Env, _: Action) void {
            self.state.visible += 1;
        }
        pub fn projectToModel(self: *const @This()) LeakyState {
            return self.state;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);
    const steps = [_]Runner.Step{Runner.Step.init(.tick)};

    const smoke_rep = Runner.auditSensitivityWithConfig(&steps, .{}, .{ .deep_nested = false });
    try std.testing.expect(smoke_rep.baseline_passed);
    try std.testing.expect(!smoke_rep.all_detected);
    try std.testing.expectError(error.UnobservedProjectionField, smoke_rep.expectAllDetected());
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, smoke_rep.fields[0].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, smoke_rep.fields[1].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, smoke_rep.fields[2].status);

    const deep_rep = Runner.auditSensitivityWithConfig(&steps, .{}, .{ .deep_nested = true });
    try std.testing.expect(deep_rep.baseline_passed);
    try std.testing.expect(!deep_rep.all_detected);
    try std.testing.expectEqual(@as(usize, 2), deep_rep.undetected_fields);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, deep_rep.fields[1].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, deep_rep.fields[2].status);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try deep_rep.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "undetected_fields=[ignored_epoch, meta]") != null);
}

test "ShadowRunner.auditSensitivity flags vacuous zero-check harnesses, failing baselines, and non-struct states" {
    const Action = enum(u8) { inc };
    const ScalarModel = struct {
        pub const State = u32;
        pub fn init() u32 {
            return 0;
        }
        pub fn step(s: *u32, _: Action) void {
            s.* += 1;
        }
    };
    const GoodSut = struct {
        v: u32 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.v += 1;
        }
        pub fn projectToModel(self: *const @This()) u32 {
            return self.v;
        }
    };
    const BadSut = struct {
        v: u32 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.v += 2;
        }
        pub fn projectToModel(self: *const @This()) u32 {
            return self.v;
        }
    };

    const GoodRunner = ShadowRunner(ScalarModel, GoodSut, Action);
    const steps = [_]GoodRunner.Step{GoodRunner.Step.init(.inc)};

    const ok_rep = GoodRunner.auditSensitivity(&steps, .{});
    try ok_rep.expectAllDetected();
    try std.testing.expectEqualStrings("<root>", ok_rep.fields[0].name);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, ok_rep.fields[0].status);

    const vacuous_rep = GoodRunner.auditSensitivity(&.{}, .{ .check_initial_state = false });
    try std.testing.expect(vacuous_rep.baseline_passed);
    try std.testing.expect(!vacuous_rep.all_detected);
    try std.testing.expectError(error.UnobservedProjectionField, vacuous_rep.expectAllDetected());
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, vacuous_rep.fields[0].status);

    const BadRunner = ShadowRunner(ScalarModel, BadSut, Action);
    const bad_rep = BadRunner.auditSensitivity(&steps, .{});
    try std.testing.expect(!bad_rep.baseline_passed);
    try std.testing.expect(bad_rep.baseline_failure != null);
    try std.testing.expectError(error.BaselineFailed, bad_rep.expectAllDetected());
}

test "ShadowRunner.auditSensitivity keeps sibling leaf indices stable across null optionals and handles sentinel arrays" {
    const OptSibling = struct {
        opt_a: ?u32 = null,
        dead_b: u32 = 42,
    };
    const EdgeState = struct {
        pair: OptSibling = .{},
        label: [3:0]u8 = .{ 'a', 'b', 'c' },

        pub const sensitivity_allow_raw_perturbation = true;
        pub const View = struct {
            opt_a: ?u32,
            label: [3:0]u8,
        };
        pub fn canonicalView(self: *const @This()) View {
            return .{
                .opt_a = self.pair.opt_a,
                .label = self.label,
            };
        }
    };
    const Action = enum(u8) { noop };
    const Model = struct {
        pub const State = EdgeState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const Sut = struct {
        state: EdgeState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(self: *const @This()) EdgeState {
            return self.state;
        }
    };

    const Runner = ShadowRunner(Model, Sut, Action);
    const steps = [_]Runner.Step{Runner.Step.init(.noop)};
    const rep = Runner.auditSensitivityWithConfig(&steps, .{}, .{ .deep_nested = true });
    try std.testing.expect(rep.baseline_passed);
    try std.testing.expect(!rep.all_detected);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, rep.fields[0].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, rep.fields[1].status);
}

test "ShadowRunner.auditSensitivity fails closed on unaudited canonicalView and supports perturbForSensitivity" {
    const UnsafeViewState = struct {
        items: [4]u8 = .{ 1, 2, 3, 4 },
        len: usize = 4,

        pub fn canonicalView(self: *const @This()) []const u8 {
            return self.items[0..self.len];
        }
    };
    const Action = enum(u8) { noop };
    const UnsafeModel = struct {
        pub const State = UnsafeViewState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const UnsafeSut = struct {
        state: UnsafeViewState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(self: *const @This()) UnsafeViewState {
            return self.state;
        }
    };

    const UnsafeRunner = ShadowRunner(UnsafeModel, UnsafeSut, Action);
    const unsafe_rep = UnsafeRunner.auditSensitivity(&.{UnsafeRunner.Step.init(.noop)}, .{});
    try std.testing.expect(unsafe_rep.baseline_passed);
    try std.testing.expect(unsafe_rep.incomplete);
    try std.testing.expect(!unsafe_rep.all_detected);
    try std.testing.expectEqual(@as(usize, 2), unsafe_rep.skipped_fields);
    try std.testing.expectError(error.AuditIncomplete, unsafe_rep.expectAllDetected());

    const SafeViewState = struct {
        items: [4]u8 = .{ 1, 2, 3, 4 },
        len: usize = 4,

        pub fn canonicalView(self: *const @This()) []const u8 {
            return self.items[0..self.len];
        }

        pub fn perturbForSensitivity(self: *@This(), field_index: usize) bool {
            switch (field_index) {
                0 => {
                    if (self.len == 0) return false;
                    self.items[0] ^= 1;
                    return true;
                },
                1 => {
                    self.len = if (self.len > 0) self.len - 1 else 1;
                    return true;
                },
                else => return false,
            }
        }
    };
    const SafeModel = struct {
        pub const State = SafeViewState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const SafeSut = struct {
        state: SafeViewState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(self: *const @This()) SafeViewState {
            return self.state;
        }
    };

    const SafeRunner = ShadowRunner(SafeModel, SafeSut, Action);
    const safe_rep = SafeRunner.auditSensitivity(&.{SafeRunner.Step.init(.noop)}, .{});
    try safe_rep.expectAllDetected();
    try std.testing.expect(!safe_rep.incomplete);
    try std.testing.expectEqual(@as(usize, 2), safe_rep.detected_fields);
}

test "ShadowRunner.auditSensitivity handles deep interior arrays, leaf-cap incompleteness, vectors, errors, zero-checked states, unrelated rerun errors, and reentrancy" {
    const Action = enum(u8) { tick };

    const MidDropState = struct {
        pub const sensitivity_allow_raw_perturbation = true;
        arr: [3]u8 = .{ 10, 20, 30 },

        pub const View = struct { first: u8, last: u8 };
        pub fn canonicalView(self: *const @This()) View {
            return .{ .first = self.arr[0], .last = self.arr[2] };
        }
    };
    const MidModel = struct {
        pub const State = MidDropState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const MidSut = struct {
        state: MidDropState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(self: *const @This()) MidDropState {
            return self.state;
        }
    };
    const MidRunner = ShadowRunner(MidModel, MidSut, Action);
    const mid_rep = MidRunner.auditSensitivityWithConfig(&.{MidRunner.Step.init(.tick)}, .{}, .{ .deep_nested = true });
    try std.testing.expect(!mid_rep.all_detected);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, mid_rep.fields[0].status);

    const cap_rep = MidRunner.auditSensitivityWithConfig(
        &.{MidRunner.Step.init(.tick)},
        .{},
        .{ .deep_nested = true, .max_deep_leaves_per_field = 1 },
    );
    try std.testing.expect(cap_rep.incomplete);
    try std.testing.expect(!cap_rep.all_detected);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, cap_rep.fields[0].status);
    try std.testing.expectError(error.AuditIncomplete, cap_rep.expectAllDetected());

    const zero_cap_rep = MidRunner.auditSensitivityWithConfig(
        &.{MidRunner.Step.init(.tick)},
        .{},
        .{ .deep_nested = true, .max_deep_leaves_per_field = 0 },
    );
    try std.testing.expect(zero_cap_rep.incomplete);
    try std.testing.expect(!zero_cap_rep.all_detected);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.not_run, zero_cap_rep.fields[0].status);
    try std.testing.expectError(error.AuditIncomplete, zero_cap_rep.expectAllDetected());

    const VecErr = error{ Alpha, Beta };
    const VecErrState = struct {
        lanes: @Vector(2, u8) = .{ 1, 2 },
        err_code: VecErr = error.Alpha,
        result: VecErr!u16 = 7,
    };
    const VecModel = struct {
        pub const State = VecErrState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const VecSut = struct {
        state: VecErrState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(self: *const @This()) VecErrState {
            return self.state;
        }
    };
    const VecRunner = ShadowRunner(VecModel, VecSut, Action);
    const vec_rep = VecRunner.auditSensitivityWithConfig(&.{VecRunner.Step.init(.tick)}, .{}, .{ .deep_nested = true });
    try vec_rep.expectAllDetected();
    try std.testing.expectEqual(@as(usize, 3), vec_rep.detected_fields);

    const EmptyModel = struct {
        pub const State = struct { u: void = {}, z: u0 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const EmptySut = struct {
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(_: *const @This()) EmptyModel.State {
            return .{};
        }
    };
    const EmptyRunner = ShadowRunner(EmptyModel, EmptySut, Action);
    const empty_rep = EmptyRunner.auditSensitivity(&.{}, .{ .check_initial_state = false });
    try std.testing.expect(empty_rep.incomplete);
    try std.testing.expect(!empty_rep.all_detected);
    try std.testing.expectError(error.AuditIncomplete, empty_rep.expectAllDetected());

    const AllocState = struct {
        pub const sensitivity_allow_raw_perturbation = true;
        observed: u32 = 1,
        ignored: u32 = 2,
        pub fn canonicalView(self: *const @This()) u32 {
            return self.observed;
        }
    };
    const AllocModel = struct {
        pub const State = AllocState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const AllocSut = struct {
        alloc: std.mem.Allocator,
        state: AllocState = .{},
        pub fn init(a: std.mem.Allocator) @This() {
            return .{ .alloc = a };
        }
        pub fn step(self: *@This(), _: *env.Env, _: Action) error{OutOfMemory}!void {
            const b1 = try self.alloc.alloc(u8, 8);
            const b2 = try self.alloc.alloc(u8, 8);
            self.alloc.free(b1);
            self.alloc.free(b2);
        }
        pub fn projectToModel(self: *const @This()) AllocState {
            return self.state;
        }
    };
    var small_buf: [20]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&small_buf);
    const AllocRunner = ShadowRunner(AllocModel, AllocSut, Action);
    const alloc_rep = AllocRunner.auditSensitivity(
        &.{AllocRunner.Step.init(.tick)},
        .{ .backing_allocator = fba.allocator(), .check_initial_state = false },
    );
    try std.testing.expect(alloc_rep.baseline_passed);
    try std.testing.expect(alloc_rep.incomplete);
    try std.testing.expect(!alloc_rep.all_detected);
    try std.testing.expect(alloc_rep.rerun_error != null);
    try std.testing.expectError(error.AuditIncomplete, alloc_rep.expectAllDetected());

    const InnerModel = struct {
        pub const State = u32;
        pub fn init() u32 {
            return 0;
        }
        pub fn step(_: *u32, _: Action) void {}
    };
    const InnerSut = struct {
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) void {}
        pub fn projectToModel(_: *const @This()) u32 {
            return 0;
        }
    };
    const InnerRunner = ShadowRunner(InnerModel, InnerSut, Action);
    const OuterState = struct {
        pub const sensitivity_allow_raw_perturbation = true;
        observed: u32 = 1,
        dead: u32 = 2,
        pub fn canonicalView(self: *const @This()) u32 {
            return self.observed;
        }
    };
    const OuterModel = struct {
        pub const State = OuterState;
        pub fn init() State {
            return .{};
        }
        pub fn step(_: *State, _: Action) void {}
    };
    const OuterSut = struct {
        state: OuterState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(_: *@This(), _: Action) error{InnerAuditFailed}!void {
            const inner_rep = InnerRunner.auditSensitivity(&.{InnerRunner.Step.init(.tick)}, .{});
            inner_rep.expectAllDetected() catch return error.InnerAuditFailed;
        }
        pub fn projectToModel(self: *const @This()) OuterState {
            return self.state;
        }
    };
    const OuterRunner = ShadowRunner(OuterModel, OuterSut, Action);
    const outer_rep = OuterRunner.auditSensitivity(&.{OuterRunner.Step.init(.tick)}, .{ .check_initial_state = false });
    try std.testing.expect(outer_rep.baseline_passed);
    try std.testing.expect(!outer_rep.all_detected);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, outer_rep.fields[0].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, outer_rep.fields[1].status);
}

test "ShadowRunner.auditSensitivity avoids zero-synthesizing hook-only canonicalView payloads and isolates deep tagged-union variants" {
    const Action = enum(u8) { switch_to_b };

    const NonEmptyView = struct {
        items: [4]u8 = .{ 7, 8, 9, 10 },
        len: usize = 1,

        pub fn canonicalView(self: *const @This()) []const u8 {
            std.debug.assert(self.len >= 1 and self.len <= self.items.len);
            return self.items[0..self.len];
        }

        pub fn perturbForSensitivity(self: *@This(), field_index: usize) bool {
            switch (field_index) {
                0 => {
                    self.items[0] ^= 1;
                    return true;
                },
                1 => {
                    self.len = if (self.len > 1) self.len - 1 else 2;
                    return true;
                },
                else => return false,
            }
        }
    };
    const WrapState = struct {
        maybe_view: ?NonEmptyView = null,
        counter: u32 = 1,
    };
    const WrapModel = struct {
        pub const State = WrapState;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.counter += 1;
        }
    };
    const WrapSut = struct {
        state: WrapState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.state.counter += 1;
        }
        pub fn projectToModel(self: *const @This()) WrapState {
            return self.state;
        }
    };
    const WrapRunner = ShadowRunner(WrapModel, WrapSut, Action);
    const wrap_rep = WrapRunner.auditSensitivity(&.{WrapRunner.Step.init(.switch_to_b)}, .{});
    try wrap_rep.expectAllDetected();
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.skipped_unperturbable, wrap_rep.fields[0].status);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.detected, wrap_rep.fields[1].status);

    const Variant = union(enum) {
        a: bool,
        b: bool,
    };
    const UnionState = struct {
        pub const sensitivity_allow_raw_perturbation = true;
        v: Variant = .{ .a = false },

        pub const View = union(enum) {
            a: bool,
            b_tag_only: void,
        };
        pub fn canonicalView(self: *const @This()) View {
            return switch (self.v) {
                .a => |val| .{ .a = val },
                .b => .b_tag_only,
            };
        }
    };
    const UnionModel = struct {
        pub const State = UnionState;
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, _: Action) void {
            s.v = .{ .b = true };
        }
    };
    const UnionSut = struct {
        state: UnionState = .{},
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), _: Action) void {
            self.state.v = .{ .b = true };
        }
        pub fn projectToModel(self: *const @This()) UnionState {
            return self.state;
        }
    };
    const UnionRunner = ShadowRunner(UnionModel, UnionSut, Action);
    const union_rep = UnionRunner.auditSensitivityWithConfig(
        &.{UnionRunner.Step.init(.switch_to_b)},
        .{},
        .{ .deep_nested = true },
    );
    try std.testing.expect(union_rep.baseline_passed);
    try std.testing.expect(!union_rep.all_detected);
    try std.testing.expectEqual(shadow.FieldSensitivityStatus.undetected, union_rep.fields[0].status);
    try std.testing.expectError(error.UnobservedProjectionField, union_rep.expectAllDetected());
}

const TriggerFixture = struct {
    const Action = union(enum) { noop, diverge: u8 };
    const Model = struct {
        pub const State = struct { count: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .noop => {},
                .diverge => |v| state.count = v,
            }
        }
        pub fn mismatchId(expected: *const State, projected: *const State, buf: []u8) []const u8 {
            return std.fmt.bufPrint(buf, "channel:{d}!={d}", .{ expected.count, projected.count }) catch "count";
        }
    };

    fn Sut(comptime trigger: []const u8) type {
        return struct {
            count: u8 = 0,
            pub fn init(_: *env.Env) @This() {
                return .{};
            }
            pub fn step(self: *@This(), _: *env.Env, action: Action) void {
                switch (action) {
                    .noop => {},
                    .diverge => |v| self.count = v +% 1,
                }
            }
            pub fn projectToModel(self: *const @This()) Model.State {
                return .{ .count = self.count };
            }
            pub fn failureTriggerId(_: *const @This()) []const u8 {
                return trigger;
            }
        };
    }
};

test "a trigger buffer that overlaps the other diagnostic buffers cannot overwrite them" {
    const F = TriggerFixture;
    const Runner = ShadowRunner(F.Model, F.Sut("trigger_text_that_would_overwrite"), F.Action);
    const steps = [_]Runner.Step{ .init(.noop), .init(.{ .diverge = 4 }) };
    var id_buf: [128]u8 = undefined;
    var detail_buf: [128]u8 = undefined;
    var separate: [64]u8 = undefined;
    for ([_][]u8{ &id_buf, id_buf[4..], &detail_buf, detail_buf[8..40], &separate }) |trigger_buf| {
        const res = Runner.runTrace(&steps, .{
            .id_buffer = &id_buf,
            .detail_buffer = &detail_buf,
            .trigger_buffer = trigger_buf,
        });
        const failure = res.failure.?;
        try std.testing.expectEqualStrings("channel:4!=5", failure.signature.failed_invariant_id);
        try std.testing.expectEqualStrings("count: expected=4 projected=5", failure.mismatch_detail);
        try std.testing.expectEqualStrings("trigger_text_that_would_overwrite", failure.signature.trigger_id);
        try std.testing.expectEqual(
            @as([*]const u8, trigger_buf.ptr) == @as([*]const u8, &separate),
            failure.signature.trigger_id.ptr == @as([*]const u8, &separate),
        );
    }
}

test "a long trigger is cut at a UTF-8 boundary and still matches its JSON on replay" {
    const F = TriggerFixture;
    const ascii: [127]u8 = @splat('a');
    const Runner = ShadowRunner(F.Model, F.Sut(ascii ++ "\u{e9}tail"), F.Action);
    const steps = [_]Runner.Step{.init(.{ .diverge = 4 })};
    const sig = Runner.runTrace(&steps, .{}).signature().?;
    try std.testing.expectEqualStrings(&ascii, sig.trigger_id);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try sig.writeJson(&out.writer);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
    defer parsed.deinit();
    try std.testing.expect(Runner.runTrace(&steps, .{}).signature().?.matchesJson(parsed.value));

    var buf: [6]u8 = undefined;
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "abcdefgh", "abcdef" },
        .{ "abcdef", "abcdef" },
        .{ "abcd\u{e9}", "abcd\u{e9}" },
        .{ "abc\u{1f600}", "abc" },
        .{ "\xff\xfe\xfd\x80\x80\x80\x80", "\xff\xfe\xfd\x80\x80\x80" },
    };
    inline for (cases) |case| {
        const CaseRunner = ShadowRunner(F.Model, F.Sut(case[0]), F.Action);
        const res = CaseRunner.runTrace(&.{.init(.{ .diverge = 4 })}, .{ .trigger_buffer = &buf });
        try std.testing.expectEqualStrings(case[1], res.signature().?.trigger_id);
    }
}

test "guided runs tag failures with the same trigger as a replay" {
    const F = TriggerFixture;
    const Gen = struct {
        fn next(_: void, _: *std.Random.SplitMix64, _: *const F.Model.State, idx: usize) trace.TraceStep(F.Action) {
            return if (idx == 2) .init(.{ .diverge = 4 }) else .init(.noop);
        }
    };
    inline for (.{ .{ "", "diverge" }, .{ "sut_trigger", "sut_trigger" } }) |case| {
        const Runner = ShadowRunner(F.Model, F.Sut(case[0]), F.Action);
        const config: ShadowConfig = .{ .failing_action_trigger = true };
        var guided = try Runner.runGuided(std.testing.allocator, 1, 8, config, {}, Gen.next);
        defer guided.deinit(std.testing.allocator);
        const guided_sig = guided.summary.signature().?;
        try std.testing.expectEqualStrings(case[1], guided_sig.trigger_id);
        try std.testing.expect(guided_sig.eql(Runner.runTrace(guided.steps, config).signature().?));
    }
}

test "shrinking keeps the trigger when its buffer overlaps the detail buffer" {
    const F = TriggerFixture;
    const Runner = ShadowRunner(F.Model, F.Sut("sut_trigger"), F.Action);
    const steps = [_]Runner.Step{ .init(.noop), .init(.{ .diverge = 4 }) };
    var detail_buf: [64]u8 = undefined;
    const config: ShadowConfig = .{ .detail_buffer = &detail_buf, .trigger_buffer = detail_buf[0..6] };
    const original = Runner.runTrace(&steps, config).signature().?;
    try std.testing.expectEqualStrings("sut_trigger", original.trigger_id);

    var res = try Runner.shrinkFailure(std.testing.allocator, &steps, original, config, .{});
    defer res.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), res.steps.len);
    try std.testing.expectEqualStrings("sut_trigger", Runner.shrinkOracle(config, res.steps).?.trigger_id);
}
