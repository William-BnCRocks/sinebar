const std = @import("std");
const builtin = @import("builtin");
const hash = @import("hash.zig");
const trace = @import("trace.zig");
const shrink = @import("shrink.zig");

pub const sbpp_magic: [4]u8 = "SBPP".*;
pub const sbpp_protocol_version: u16 = 1;
pub const max_frame_payload_bytes: u32 = 4 * 1024 * 1024;
pub const frame_header_bytes: usize = 5;
pub const hello_payload_bytes: usize = 14;
pub const ack_start_payload_bytes: usize = 4;
pub const step_result_payload_bytes: usize = 13;

/// Comparison tolerance for `DifferentialOracle` and `valuesMatch`.
pub const Tolerance = union(enum) {
    /// Exact bit-pattern equality for floats and canonical equality for all
    /// other types.
    bit_exact,
    /// Unit-in-the-last-place (ULP) bound for IEEE-754 `f32`/`f64` values,
    /// with canonical equality for all non-float fields.
    ulp: struct {
        max_ulps: u64 = 1,
        allow_nan_equal: bool = true,
        signed_zero_equal: bool = true,
    },
};

fn orderedFloatBits32(v: f32) u32 {
    const bits: u32 = @bitCast(v);
    if ((bits & 0x8000_0000) != 0) {
        return 0x8000_0000 - (bits & 0x7fff_ffff);
    }
    return 0x8000_0000 + bits;
}

fn orderedFloatBits64(v: f64) u64 {
    const bits: u64 = @bitCast(v);
    if ((bits & 0x8000_0000_0000_0000) != 0) {
        return 0x8000_0000_0000_0000 - (bits & 0x7fff_ffff_ffff_ffff);
    }
    return 0x8000_0000_0000_0000 + bits;
}

/// Returns the IEEE-754 ULP distance between `a` and `b`, or `null` if either
/// value is `NaN`, if one is infinite and the other is finite, or if they are
/// opposite-signed infinities. `-0.0` and `+0.0` have distance `0`.
pub fn ulpDistanceF32(a: f32, b: f32) ?u32 {
    if (std.math.isNan(a) or std.math.isNan(b)) return null;
    if (std.math.isInf(a) or std.math.isInf(b)) {
        if (a == b) return 0;
        return null;
    }
    const oa = orderedFloatBits32(a);
    const ob = orderedFloatBits32(b);
    return if (oa >= ob) oa - ob else ob - oa;
}

/// Returns the IEEE-754 ULP distance between `a` and `b`, or `null` if either
/// value is `NaN`, if one is infinite and the other is finite, or if they are
/// opposite-signed infinities. `-0.0` and `+0.0` have distance `0`.
pub fn ulpDistanceF64(a: f64, b: f64) ?u64 {
    if (std.math.isNan(a) or std.math.isNan(b)) return null;
    if (std.math.isInf(a) or std.math.isInf(b)) {
        if (a == b) return 0;
        return null;
    }
    const oa = orderedFloatBits64(a);
    const ob = orderedFloatBits64(b);
    return if (oa >= ob) oa - ob else ob - oa;
}

fn floatMatchWithUlp(comptime F: type, a: F, b: F, tol: Tolerance, max_ulp_out: *u64) bool {
    switch (tol) {
        .bit_exact => {
            const IntT = @Int(.unsigned, @typeInfo(F).float.bits);
            return @as(IntT, @bitCast(a)) == @as(IntT, @bitCast(b));
        },
        .ulp => |u| {
            if (std.math.isNan(a) and std.math.isNan(b)) return u.allow_nan_equal;
            if (std.math.isNan(a) or std.math.isNan(b)) return false;
            if (a == 0 and b == 0 and !u.signed_zero_equal) {
                const IntT = @Int(.unsigned, @typeInfo(F).float.bits);
                return @as(IntT, @bitCast(a)) == @as(IntT, @bitCast(b));
            }
            const dist: u64 = switch (F) {
                f32 => @as(u64, ulpDistanceF32(a, b) orelse return false),
                f64 => ulpDistanceF64(a, b) orelse return false,
                else => {
                    const IntT = @Int(.unsigned, @typeInfo(F).float.bits);
                    return @as(IntT, @bitCast(a)) == @as(IntT, @bitCast(b));
                },
            };
            if (dist > max_ulp_out.*) max_ulp_out.* = dist;
            return dist <= u.max_ulps;
        },
    }
}

fn invokeCanonicalViewValue(comptime T: type, ptr: *const T) @typeInfo(@TypeOf(T.canonicalView)).@"fn".return_type.? {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView)).@"fn";
    if (fn_info.param_types.len != 1) {
        @compileError("diff: canonicalView on " ++ @typeName(T) ++ " must take 1 parameter");
    }
    const ParamT = fn_info.param_types[0] orelse @compileError("diff: canonicalView must take a concrete parameter");
    if (ParamT == *const T) return T.canonicalView(ptr);
    if (ParamT == T) return T.canonicalView(ptr.*);
    @compileError("diff: canonicalView parameter must be *const " ++ @typeName(T) ++ " or " ++ @typeName(T));
}

fn valuesMatchTracked(comptime T: type, a: T, b: T, tol: Tolerance, max_ulp_out: *u64) bool {
    switch (@typeInfo(T)) {
        .void => return true,
        .bool, .int => return a == b,
        .@"enum" => {
            if (comptime @hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalViewValue(T, &a);
                const vb = invokeCanonicalViewValue(T, &b);
                return valuesMatchTracked(@TypeOf(va), va, vb, tol, max_ulp_out);
            }
            return a == b;
        },
        .float => return floatMatchWithUlp(T, a, b, tol, max_ulp_out),
        .optional => |opt| {
            if (a == null and b == null) return true;
            if (a == null or b == null) return false;
            return valuesMatchTracked(opt.child, a.?, b.?, tol, max_ulp_out);
        },
        .array => |arr| {
            for (0..arr.len) |i| {
                if (!valuesMatchTracked(arr.child, a[i], b[i], tol, max_ulp_out)) return false;
            }
            return true;
        },
        .pointer => |ptr| {
            if (ptr.size == .slice) {
                if (a.len != b.len) return false;
                for (a, b) |ea, eb| {
                    if (!valuesMatchTracked(ptr.child, ea, eb, tol, max_ulp_out)) return false;
                }
                return true;
            }
            @compileError("diff: unsupported non-slice pointer type: " ++ @typeName(T));
        },
        .@"struct" => |st| {
            if (comptime @hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalViewValue(T, &a);
                const vb = invokeCanonicalViewValue(T, &b);
                return valuesMatchTracked(@TypeOf(va), va, vb, tol, max_ulp_out);
            }
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                const fa: FieldT = @field(a, fname);
                const fb: FieldT = @field(b, fname);
                if (!valuesMatchTracked(FieldT, fa, fb, tol, max_ulp_out)) return false;
            }
            return true;
        },
        .@"union" => |un| {
            if (comptime @hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalViewValue(T, &a);
                const vb = invokeCanonicalViewValue(T, &b);
                return valuesMatchTracked(@TypeOf(va), va, vb, tol, max_ulp_out);
            }
            if (un.tag_type == null) {
                @compileError("diff: untagged union is not supported: " ++ @typeName(T));
            }
            const tag_a = std.meta.activeTag(a);
            const tag_b = std.meta.activeTag(b);
            if (tag_a != tag_b) return false;
            inline for (un.field_names, un.field_types) |fname, FieldT| {
                if (tag_a == @field(un.tag_type.?, fname)) {
                    const pa: FieldT = @field(a, fname);
                    const pb: FieldT = @field(b, fname);
                    return valuesMatchTracked(FieldT, pa, pb, tol, max_ulp_out);
                }
            }
            return true;
        },
        else => @compileError("diff: unsupported type for valuesMatch: " ++ @typeName(T)),
    }
}

/// Compares two values `a` and `b` under `tol` (bit-exact or ULP-bounded for
/// IEEE-754 floats, recursively across structs, arrays, slices, optionals,
/// tagged unions, and `canonicalView()` hooks).
pub fn valuesMatch(comptime T: type, a: T, b: T, tol: Tolerance) bool {
    var observed: u64 = 0;
    return valuesMatchTracked(T, a, b, tol, &observed);
}

/// In-process differential oracle comparing a reference implementation against
/// a candidate implementation over inputs or output slices.
pub fn DifferentialOracle(comptime Input: type, comptime Output: type) type {
    return struct {
        pub const DiffFailure = struct {
            index: usize,
            max_ulp_observed: u64 = 0,
            reference: Output,
            candidate: Output,
        };

        pub const CompareResult = struct {
            passed: bool,
            compared_count: usize,
            max_ulp_observed: u64 = 0,
            failure: ?DiffFailure = null,
        };

        pub fn compareOne(reference: Output, candidate: Output, tol: Tolerance) bool {
            return valuesMatch(Output, reference, candidate, tol);
        }

        pub fn comparePair(
            input: Input,
            comptime refFn: fn (Input) Output,
            comptime candFn: fn (Input) Output,
            tol: Tolerance,
        ) bool {
            return compareOne(refFn(input), candFn(input), tol);
        }

        pub fn compareBatch(
            inputs: []const Input,
            comptime refFn: fn (Input) Output,
            comptime candFn: fn (Input) Output,
            tol: Tolerance,
        ) CompareResult {
            var max_ulp: u64 = 0;
            for (inputs, 0..) |input, idx| {
                const ref_val = refFn(input);
                const cand_val = candFn(input);
                var item_ulp: u64 = 0;
                const ok = valuesMatchTracked(Output, ref_val, cand_val, tol, &item_ulp);
                if (item_ulp > max_ulp) max_ulp = item_ulp;
                if (!ok) {
                    return .{
                        .passed = false,
                        .compared_count = idx + 1,
                        .max_ulp_observed = max_ulp,
                        .failure = .{
                            .index = idx,
                            .max_ulp_observed = item_ulp,
                            .reference = ref_val,
                            .candidate = cand_val,
                        },
                    };
                }
            }
            return .{
                .passed = true,
                .compared_count = inputs.len,
                .max_ulp_observed = max_ulp,
            };
        }
    };
}

pub fn SliceCompareResult(comptime Elem: type) type {
    return struct {
        passed: bool,
        compared_count: usize,
        length_mismatch: bool = false,
        max_ulp_observed: u64 = 0,
        mismatch_index: ?usize = null,
        reference: ?Elem = null,
        candidate: ?Elem = null,
    };
}

/// Element-wise differential comparison over two slices (e.g. pixel buffers or
/// scanlines), returning the first mismatching index and observed ULP delta.
pub fn compareSlices(
    comptime Elem: type,
    reference: []const Elem,
    candidate: []const Elem,
    tol: Tolerance,
) SliceCompareResult(Elem) {
    const shared_len = @min(reference.len, candidate.len);
    const len_mismatch = reference.len != candidate.len;
    var max_ulp: u64 = 0;
    for (reference[0..shared_len], candidate[0..shared_len], 0..) |ref_el, cand_el, idx| {
        var item_ulp: u64 = 0;
        const ok = valuesMatchTracked(Elem, ref_el, cand_el, tol, &item_ulp);
        if (item_ulp > max_ulp) max_ulp = item_ulp;
        if (!ok) {
            return .{
                .passed = false,
                .compared_count = idx + 1,
                .length_mismatch = len_mismatch,
                .max_ulp_observed = max_ulp,
                .mismatch_index = idx,
                .reference = ref_el,
                .candidate = cand_el,
            };
        }
    }
    if (len_mismatch) {
        return .{
            .passed = false,
            .compared_count = shared_len,
            .length_mismatch = true,
            .max_ulp_observed = max_ulp,
            .mismatch_index = shared_len,
        };
    }
    return .{
        .passed = true,
        .compared_count = reference.len,
        .max_ulp_observed = max_ulp,
    };
}

// -----------------------------------------------------------------------------
// SBPP (sinebar-pipe/1) — Crash-Safe Length-Prefixed Pipe Protocol
// -----------------------------------------------------------------------------

pub const FrameType = enum(u8) {
    hello = 1,
    step = 2,
    ack_start = 3,
    step_result = 4,
};

pub const StepOutcome = enum(u8) {
    ok = 0,
    expected_err = 1,
    invariant_fail = 2,
};

pub const StepResultPayload = struct {
    outcome: StepOutcome = .ok,
    observable_digest: u64 = 0,
};

pub const StepDigest = struct {
    outcome: StepOutcome,
    observable_digest: u64,

    pub fn eql(a: StepDigest, b: StepDigest) bool {
        return a.outcome == b.outcome and a.observable_digest == b.observable_digest;
    }
};

pub const ChildConfig = struct {
    argv: []const []const u8,
    startup_timeout_ms: u64 = 5_000,
    step_timeout_ms: u64 = 5_000,
};

pub const RunStatus = enum {
    passed,
    startup_error,
    crash,
    timeout,
    invariant_fail,
    protocol_error,
};

const exit_code_names: [256][]const u8 = blk: {
    @setEvalBranchQuota(100_000);
    var table: [256][]const u8 = undefined;
    for (0..256) |i| {
        table[i] = std.fmt.comptimePrint("exit_{d}", .{i});
    }
    break :blk table;
};

const signal_code_names: [128][]const u8 = blk: {
    @setEvalBranchQuota(50_000);
    var table: [128][]const u8 = undefined;
    for (0..128) |i| {
        table[i] = std.fmt.comptimePrint("sig_{d}", .{i});
    }
    break :blk table;
};

const stopped_code_names: [128][]const u8 = blk: {
    @setEvalBranchQuota(50_000);
    var table: [128][]const u8 = undefined;
    for (0..128) |i| {
        table[i] = std.fmt.comptimePrint("stopped_{d}", .{i});
    }
    break :blk table;
};

fn crashTermErrorCode(term: ?std.process.Child.Term, fallback: []const u8) []const u8 {
    if (term) |t| {
        return switch (t) {
            .signal => |sig| blk: {
                const raw = @backingInt(sig);
                if (raw >= 0 and raw < signal_code_names.len) {
                    break :blk signal_code_names[@intCast(raw)];
                }
                break :blk "sig_other";
            },
            .stopped => |sig| blk: {
                const raw = @backingInt(sig);
                if (raw >= 0 and raw < stopped_code_names.len) {
                    break :blk stopped_code_names[@intCast(raw)];
                }
                break :blk "stopped_other";
            },
            .exited => |code| if (code == 0) fallback else exit_code_names[code],
            .unknown => |code| if (code == 0)
                fallback
            else if (code < exit_code_names.len)
                exit_code_names[code]
            else
                "exit_nonzero_wide",
        };
    }
    return fallback;
}

fn crashTermRawCode(term: ?std.process.Child.Term) ?u32 {
    if (term) |t| {
        return switch (t) {
            .exited => |code| if (code == 0) null else @as(u32, code),
            .unknown => |code| if (code == 0) null else code,
            .signal, .stopped => null,
        };
    }
    return null;
}

fn isHostStartupError(detail: []const u8) bool {
    return std.mem.eql(u8, detail, "spawn_failed") or
        std.mem.eql(u8, detail, "missing_child_id") or
        std.mem.eql(u8, detail, "job_create_failed") or
        std.mem.eql(u8, detail, "job_assign_failed") or
        std.mem.eql(u8, detail, "resume_failed") or
        std.mem.eql(u8, detail, "watchdog_spawn_failed") or
        std.mem.eql(u8, detail, "missing_stdin_pipe") or
        std.mem.eql(u8, detail, "missing_stdout_pipe") or
        std.mem.eql(u8, detail, "hello_read_io_error") or
        std.mem.eql(u8, detail, "wait_failed") or
        std.mem.eql(u8, detail, "shutdown_drain_io_error");
}

pub const ChildRunResult = struct {
    status: RunStatus,
    steps_executed: usize = 0,
    failed_step_index: ?usize = null,
    ack_received: bool = false,
    term: ?std.process.Child.Term = null,
    error_detail: []const u8 = "",
    digests: []StepDigest = &.{},

    pub fn deinit(self: *ChildRunResult, allocator: std.mem.Allocator) void {
        if (self.digests.len > 0) {
            allocator.free(self.digests);
            self.digests = &.{};
        }
    }

    pub fn signature(self: ChildRunResult) ?shrink.FailureSignature {
        return switch (self.status) {
            .passed => null,
            .startup_error => .{
                .failure_kind = .startup_error,
                .origin = if (isHostStartupError(self.error_detail)) .runner else .sut,
                .failed_invariant_id = if (isHostStartupError(self.error_detail))
                    "sbpp_host_startup_error"
                else
                    "sbpp_child_startup_error",
                .error_code = self.error_detail,
            },
            .crash => .{
                .failure_kind = .crash,
                .origin = .sut,
                .failed_invariant_id = if (std.mem.eql(u8, self.error_detail, "nonzero_exit_on_shutdown"))
                    "sbpp_shutdown_crash"
                else if (self.ack_received)
                    "sbpp_step_crash"
                else
                    "sbpp_pre_ack_crash",
                .error_code = crashTermErrorCode(self.term, self.error_detail),
                .exit_code = crashTermRawCode(self.term),
            },
            .timeout => .{
                .failure_kind = .timeout,
                .origin = .sut,
                .failed_invariant_id = if (std.mem.eql(u8, self.error_detail, "shutdown_timeout"))
                    "sbpp_shutdown_timeout"
                else if (self.ack_received)
                    "sbpp_step_timeout"
                else
                    "sbpp_pre_ack_timeout",
                .error_code = self.error_detail,
            },
            .invariant_fail => .{
                .failure_kind = .invariant_violation,
                .origin = .sut,
                .failed_invariant_id = "sbpp_invariant_fail",
            },
            .protocol_error => .{
                .failure_kind = .custom,
                .origin = .runner,
                .failed_invariant_id = "sbpp_protocol_error",
                .error_code = self.error_detail,
            },
        };
    }
};

pub const DiffStatus = enum {
    passed,
    ref_failed,
    cand_failed,
    digest_mismatch,
    outcome_mismatch,
};

pub const CrossBinaryResult = struct {
    status: DiffStatus,
    failed_step_index: ?usize = null,
    ref_result: ChildRunResult,
    cand_result: ChildRunResult,
    ref_digest: ?StepDigest = null,
    cand_digest: ?StepDigest = null,

    pub fn deinit(self: *CrossBinaryResult, allocator: std.mem.Allocator) void {
        self.ref_result.deinit(allocator);
        self.cand_result.deinit(allocator);
    }

    pub fn signature(self: CrossBinaryResult) ?shrink.FailureSignature {
        return switch (self.status) {
            .passed => null,
            .ref_failed => blk: {
                var sig = self.ref_result.signature() orelse break :blk null;
                if (sig.origin == .runner) {
                    sig.failed_invariant_id = switch (self.ref_result.status) {
                        .startup_error => "ref_runner_startup_error",
                        else => "ref_runner_protocol_error",
                    };
                } else {
                    sig.origin = .model;
                }
                break :blk sig;
            },
            .cand_failed => blk: {
                var sig = self.cand_result.signature() orelse break :blk null;
                if (sig.origin == .runner) {
                    sig.failed_invariant_id = switch (self.cand_result.status) {
                        .startup_error => "cand_runner_startup_error",
                        else => "cand_runner_protocol_error",
                    };
                } else {
                    sig.origin = .sut;
                }
                break :blk sig;
            },
            .digest_mismatch => .{
                .failure_kind = .digest_mismatch,
                .origin = .sut,
                .failed_invariant_id = "sbpp_digest_mismatch",
            },
            .outcome_mismatch => .{
                .failure_kind = .error_mismatch,
                .origin = .sut,
                .failed_invariant_id = "sbpp_outcome_mismatch",
                .expected_error_code = if (self.ref_digest) |d| @tagName(d.outcome) else "",
                .error_code = if (self.cand_digest) |d| @tagName(d.outcome) else "",
            },
        };
    }

    /// Returns a behavioral `FailureSignature` for cross-binary shrinking.
    ///
    /// For `.digest_mismatch`, distinguishes regressions by the failing step's
    /// action tag (when `Action` is an enum or tagged union) plus the reference
    /// and candidate step outcomes, instead of collapsing every digest mismatch
    /// into the generic `"sbpp_digest_mismatch"` signature. All other statuses
    /// delegate to `signature()`.
    pub fn behavioralSignature(
        self: CrossBinaryResult,
        comptime Action: type,
        steps: []const trace.TraceStep(Action),
    ) ?shrink.FailureSignature {
        if (self.status != .digest_mismatch) return self.signature();
        const invariant_id: []const u8 = blk: {
            const idx = self.failed_step_index orelse break :blk "sbpp_digest_mismatch";
            if (idx >= steps.len) break :blk "sbpp_digest_mismatch";
            switch (@typeInfo(Action)) {
                .@"enum" => break :blk std.enums.tagName(Action, steps[idx].action) orelse "sbpp_digest_mismatch",
                .@"union" => |u| {
                    if (u.tag_type) |TagT| {
                        break :blk std.enums.tagName(TagT, std.meta.activeTag(steps[idx].action)) orelse "sbpp_digest_mismatch";
                    }
                    break :blk "sbpp_digest_mismatch";
                },
                else => break :blk "sbpp_digest_mismatch",
            }
        };
        return .{
            .failure_kind = .digest_mismatch,
            .origin = .sut,
            .failed_invariant_id = invariant_id,
            .expected_error_code = if (self.ref_digest) |d| @tagName(d.outcome) else "",
            .error_code = if (self.cand_digest) |d| @tagName(d.outcome) else "",
        };
    }
};

const ReadExactStatus = enum {
    ok,
    eof,
    truncated,
    io_error,
    timed_out,
};

const PollPipeStatus = enum {
    readable,
    eof,
    timed_out,
    io_error,
};

const win_pipe = if (builtin.os.tag == .windows) struct {
    extern "kernel32" fn PeekNamedPipe(
        hNamedPipe: std.os.windows.HANDLE,
        lpBuffer: ?*anyopaque,
        nBufferSize: std.os.windows.DWORD,
        lpBytesRead: ?*std.os.windows.DWORD,
        lpTotalBytesAvail: ?*std.os.windows.DWORD,
        lpBytesLeftThisMessage: ?*std.os.windows.DWORD,
    ) callconv(.winapi) std.os.windows.BOOL;

    extern "kernel32" fn CreateJobObjectW(
        lpJobAttributes: ?*anyopaque,
        lpName: ?[*:0]const u16,
    ) callconv(.winapi) ?std.os.windows.HANDLE;

    extern "kernel32" fn AssignProcessToJobObject(
        hJob: std.os.windows.HANDLE,
        hProcess: std.os.windows.HANDLE,
    ) callconv(.winapi) std.os.windows.BOOL;

    extern "kernel32" fn TerminateJobObject(
        hJob: std.os.windows.HANDLE,
        uExitCode: std.os.windows.UINT,
    ) callconv(.winapi) std.os.windows.BOOL;

    extern "kernel32" fn ResumeThread(
        hThread: std.os.windows.HANDLE,
    ) callconv(.winapi) std.os.windows.DWORD;

    extern "kernel32" fn GetExitCodeProcess(
        hProcess: std.os.windows.HANDLE,
        lpExitCode: *std.os.windows.DWORD,
    ) callconv(.winapi) std.os.windows.BOOL;

    extern "kernel32" fn CancelIoEx(
        hFile: std.os.windows.HANDLE,
        lpOverlapped: ?*anyopaque,
    ) callconv(.winapi) std.os.windows.BOOL;
} else struct {};

const JobHandle = if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void;

fn computeDeadline(io: std.Io, timeout_ms: u64) std.Io.Timestamp {
    const clamped_ns = std.math.mul(u64, timeout_ms, std.time.ns_per_ms) catch std.math.maxInt(u64);
    const now = std.Io.Clock.awake.now(io);
    return now.addDuration(.fromNanoseconds(@intCast(clamped_ns)));
}

fn remainingDeadlineNs(io: std.Io, deadline: std.Io.Timestamp) i96 {
    return deadline.nanoseconds - std.Io.Clock.awake.now(io).nanoseconds;
}

/// Waits until `file` has data available to read, reaches EOF/HUP, or passes
/// `deadline` on `.awake` clock — independently of child process exit so an
/// inherited grandchild stdout writer cannot stall parent timeout handling.
fn waitPipeReadableDeadline(
    file: std.Io.File,
    io: std.Io,
    deadline: std.Io.Timestamp,
) PollPipeStatus {
    switch (builtin.os.tag) {
        .windows => {
            while (true) {
                const rem_ns = remainingDeadlineNs(io, deadline);
                if (rem_ns <= 0) return .timed_out;
                var avail: std.os.windows.DWORD = 0;
                if (win_pipe.PeekNamedPipe(file.handle, null, 0, null, &avail, null) == .FALSE) {
                    return if (std.os.windows.GetLastError() == .BROKEN_PIPE) .eof else .io_error;
                }
                if (avail > 0) return .readable;
                const sleep_ns: i96 = @min(rem_ns, @as(i96, 2 * std.time.ns_per_ms));
                io.sleep(.fromNanoseconds(sleep_ns), .awake) catch {};
            }
        },
        .wasi => {
            if (remainingDeadlineNs(io, deadline) <= 0) return .timed_out;
            return .readable;
        },
        else => {
            while (true) {
                const rem_ns = remainingDeadlineNs(io, deadline);
                if (rem_ns <= 0) return .timed_out;
                const rem_ms_i96 = @divTrunc(rem_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                const clamped_ms: i32 = if (rem_ms_i96 > std.math.maxInt(i32))
                    std.math.maxInt(i32)
                else if (rem_ms_i96 < 1)
                    1
                else
                    @intCast(rem_ms_i96);

                var fds = [_]std.posix.pollfd{.{
                    .fd = file.handle,
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                }};
                const ready = std.posix.poll(&fds, clamped_ms) catch return .io_error;
                if (ready == 0) {
                    if (remainingDeadlineNs(io, deadline) <= 0) return .timed_out;
                    continue;
                }
                if ((fds[0].revents & std.posix.POLL.IN) != 0) return .readable;
                if ((fds[0].revents & std.posix.POLL.HUP) != 0) return .eof;
                if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) return .io_error;
            }
        },
    }
}

fn readExactFile(file: std.Io.File, io: std.Io, out: []u8) ReadExactStatus {
    return readExactFileOptDeadline(file, io, out, null);
}

fn readExactFileOptDeadline(
    file: std.Io.File,
    io: std.Io,
    out: []u8,
    deadline: ?std.Io.Timestamp,
) ReadExactStatus {
    var total: usize = 0;
    while (total < out.len) {
        if (deadline) |dl| {
            switch (waitPipeReadableDeadline(file, io, dl)) {
                .readable => {},
                .eof => return if (total == 0) .eof else .truncated,
                .timed_out => return .timed_out,
                .io_error => return .io_error,
            }
        }
        var bufs = [_][]u8{out[total..]};
        const n = file.readStreaming(io, &bufs) catch |err| switch (err) {
            error.EndOfStream => return if (total == 0) .eof else .truncated,
            else => return .io_error,
        };
        if (n == 0) {
            return if (total == 0) .eof else .truncated;
        }
        total += n;
    }
    return .ok;
}

const PollWriteStatus = enum {
    writable,
    broken_pipe,
    timed_out,
    io_error,
};

const WriteDeadlineStatus = enum {
    ok,
    frame_too_large,
    broken_pipe,
    timed_out,
    io_error,
};

/// Waits until `file` can accept a non-blocking pipe write chunk, detects a
/// broken pipe, or passes `deadline` on `.awake` clock.
fn waitPipeWritableDeadline(
    file: std.Io.File,
    io: std.Io,
    deadline: std.Io.Timestamp,
) PollWriteStatus {
    switch (builtin.os.tag) {
        .windows, .wasi => {
            if (remainingDeadlineNs(io, deadline) <= 0) return .timed_out;
            return .writable;
        },
        else => {
            while (true) {
                const rem_ns = remainingDeadlineNs(io, deadline);
                if (rem_ns <= 0) return .timed_out;
                const rem_ms_i96 = @divTrunc(rem_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                const clamped_ms: i32 = if (rem_ms_i96 > std.math.maxInt(i32))
                    std.math.maxInt(i32)
                else if (rem_ms_i96 < 1)
                    1
                else
                    @intCast(rem_ms_i96);

                var fds = [_]std.posix.pollfd{.{
                    .fd = file.handle,
                    .events = std.posix.POLL.OUT,
                    .revents = 0,
                }};
                const ready = std.posix.poll(&fds, clamped_ms) catch return .io_error;
                if (ready == 0) {
                    if (remainingDeadlineNs(io, deadline) <= 0) return .timed_out;
                    continue;
                }
                if ((fds[0].revents & std.posix.POLL.NVAL) != 0) return .io_error;
                if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP)) != 0) return .broken_pipe;
                if ((fds[0].revents & std.posix.POLL.OUT) != 0) return .writable;
            }
        },
    }
}

/// Writes `data` in bounded chunks while honoring `deadline` so an unread pipe
/// held open by a grandchild helper cannot stall parent timeout handling.
fn writeAllFileDeadline(
    file: std.Io.File,
    io: std.Io,
    data: []const u8,
    deadline: std.Io.Timestamp,
) WriteDeadlineStatus {
    // POSIX guarantees `PIPE_BUF >= 512` bytes are writable without blocking
    // whenever `poll(POLL.OUT)` reports readiness. On Windows, bounded 4 KiB
    // chunks combined with StepWatchdog's `CancelIoEx` + `TerminateJobObject`
    // ensure blocked writes abort promptly on deadline expiry.
    const chunk_cap: usize = if (builtin.os.tag == .windows) 4096 else 512;
    var written: usize = 0;
    while (written < data.len) {
        switch (waitPipeWritableDeadline(file, io, deadline)) {
            .writable => {},
            .broken_pipe => return .broken_pipe,
            .timed_out => return .timed_out,
            .io_error => return .io_error,
        }
        const chunk_len = if (builtin.os.tag == .wasi)
            data.len - written
        else
            @min(data.len - written, chunk_cap);
        const n = file.writeStreaming(io, &.{}, &.{data[written .. written + chunk_len]}, 1) catch |err| {
            if (builtin.os.tag == .windows and remainingDeadlineNs(io, deadline) <= 0) {
                return .timed_out;
            }
            return switch (err) {
                error.BrokenPipe => .broken_pipe,
                error.Canceled => if (remainingDeadlineNs(io, deadline) <= 0) .timed_out else .io_error,
                else => .io_error,
            };
        };
        if (n == 0) return .io_error;
        written += n;
    }
    return .ok;
}

pub const FrameHeader = struct {
    frame_type: FrameType,
    payload_len: u32,
};

pub fn encodeFrameHeader(frame_type: FrameType, payload_len: u32) [frame_header_bytes]u8 {
    var header: [frame_header_bytes]u8 = undefined;
    header[0] = @backingInt(frame_type);
    std.mem.writeInt(u32, header[1..5], payload_len, .little);
    return header;
}

pub fn decodeFrameHeader(header: *const [frame_header_bytes]u8) ?FrameHeader {
    const frame_type = parseFrameTypeByte(header[0]) orelse return null;
    const payload_len = std.mem.readInt(u32, header[1..5], .little);
    return .{
        .frame_type = frame_type,
        .payload_len = payload_len,
    };
}

fn writeFrameDeadline(
    file: std.Io.File,
    io: std.Io,
    frame_type: FrameType,
    payload: []const u8,
    deadline: std.Io.Timestamp,
) WriteDeadlineStatus {
    if (payload.len > max_frame_payload_bytes) return .frame_too_large;
    const header = encodeFrameHeader(frame_type, @intCast(payload.len));
    const hdr_status = writeAllFileDeadline(file, io, &header, deadline);
    if (hdr_status != .ok) return hdr_status;
    if (payload.len > 0) {
        return writeAllFileDeadline(file, io, payload, deadline);
    }
    return .ok;
}

fn writeFrame(file: std.Io.File, io: std.Io, frame_type: FrameType, payload: []const u8) !void {
    if (payload.len > max_frame_payload_bytes) return error.FrameTooLarge;
    const header = encodeFrameHeader(frame_type, @intCast(payload.len));
    try file.writeStreamingAll(io, &header);
    if (payload.len > 0) {
        try file.writeStreamingAll(io, payload);
    }
}

const RawFrame = struct {
    frame_type: FrameType,
    payload: []u8,
};

const ReadFrameResult = union(enum) {
    frame: RawFrame,
    eof,
    truncated,
    io_error,
    timed_out,
    invalid_frame_type,
    frame_too_large,
    out_of_memory,
};

const ReadFixedFrameStatus = enum {
    ok,
    eof,
    truncated,
    io_error,
    timed_out,
    invalid_frame_type,
    frame_too_large,
    unexpected_frame_type,
    unexpected_payload_len,
};

fn parseFrameTypeByte(byte: u8) ?FrameType {
    return switch (byte) {
        @backingInt(FrameType.hello) => .hello,
        @backingInt(FrameType.step) => .step,
        @backingInt(FrameType.ack_start) => .ack_start,
        @backingInt(FrameType.step_result) => .step_result,
        else => null,
    };
}

/// Reads a fixed-size protocol frame from the child under `deadline`, rejecting
/// mismatched frame types or impossible payload lengths from the 5-byte header
/// before allocating or reading any payload bytes.
fn readFixedFrameDeadline(
    file: std.Io.File,
    io: std.Io,
    expected_type: FrameType,
    comptime expected_len: usize,
    out_payload: *[expected_len]u8,
    deadline: std.Io.Timestamp,
) ReadFixedFrameStatus {
    return readFixedFrameOptDeadline(file, io, expected_type, expected_len, out_payload, deadline);
}

fn readFixedFrameOptDeadline(
    file: std.Io.File,
    io: std.Io,
    expected_type: FrameType,
    comptime expected_len: usize,
    out_payload: *[expected_len]u8,
    deadline: ?std.Io.Timestamp,
) ReadFixedFrameStatus {
    var header: [frame_header_bytes]u8 = undefined;
    switch (readExactFileOptDeadline(file, io, &header, deadline)) {
        .ok => {},
        .eof => return .eof,
        .truncated => return .truncated,
        .io_error => return .io_error,
        .timed_out => return .timed_out,
    }
    const parsed_hdr = decodeFrameHeader(&header) orelse return .invalid_frame_type;
    const frame_type = parsed_hdr.frame_type;
    const payload_len = parsed_hdr.payload_len;
    if (payload_len > max_frame_payload_bytes) return .frame_too_large;
    if (frame_type != expected_type) return .unexpected_frame_type;
    if (payload_len != expected_len) return .unexpected_payload_len;

    if (expected_len > 0) {
        switch (readExactFileOptDeadline(file, io, out_payload, deadline)) {
            .ok => {},
            .eof, .truncated => return .truncated,
            .io_error => return .io_error,
            .timed_out => return .timed_out,
        }
    }
    return .ok;
}

fn readFrameAlloc(file: std.Io.File, io: std.Io, allocator: std.mem.Allocator) ReadFrameResult {
    var header: [frame_header_bytes]u8 = undefined;
    switch (readExactFile(file, io, &header)) {
        .ok => {},
        .eof => return .eof,
        .truncated => return .truncated,
        .io_error => return .io_error,
        .timed_out => return .timed_out,
    }
    const parsed_hdr = decodeFrameHeader(&header) orelse return .invalid_frame_type;
    const frame_type = parsed_hdr.frame_type;
    const payload_len = parsed_hdr.payload_len;
    if (payload_len > max_frame_payload_bytes) return .frame_too_large;

    const payload = allocator.alloc(u8, payload_len) catch return .out_of_memory;
    if (payload_len > 0) {
        switch (readExactFile(file, io, payload)) {
            .ok => {},
            .eof, .truncated => {
                allocator.free(payload);
                return .truncated;
            },
            .io_error => {
                allocator.free(payload);
                return .io_error;
            },
            .timed_out => {
                allocator.free(payload);
                return .timed_out;
            },
        }
    }
    return .{ .frame = .{ .frame_type = frame_type, .payload = payload } };
}

pub fn encodeHelloPayload(schema_hash: u64) [hello_payload_bytes]u8 {
    var buf: [hello_payload_bytes]u8 = undefined;
    @memcpy(buf[0..4], &sbpp_magic);
    std.mem.writeInt(u16, buf[4..6], sbpp_protocol_version, .little);
    std.mem.writeInt(u64, buf[6..14], schema_hash, .little);
    return buf;
}

pub fn validateHelloPayload(payload: []const u8, expected_schema_hash: u64) ?[]const u8 {
    if (payload.len != hello_payload_bytes) return "invalid_hello_length";
    if (!std.mem.eql(u8, payload[0..4], &sbpp_magic)) return "bad_hello_magic";
    const ver = std.mem.readInt(u16, payload[4..6], .little);
    if (ver != sbpp_protocol_version) return "unsupported_protocol_version";
    const got_hash = std.mem.readInt(u64, payload[6..14], .little);
    if (got_hash != expected_schema_hash) return "schema_hash_mismatch";
    return null;
}

pub fn encodeStepPayloadInto(
    comptime Action: type,
    step_idx: u32,
    step: trace.TraceStep(Action),
    out: []u8,
) trace.TraceError![]const u8 {
    if (out.len < 4) return error.BufferTooSmall;
    std.mem.writeInt(u32, out[0..4], step_idx, .little);
    const encoded = try trace.encodeStepInto(Action, step, out[4..]);
    return out[0 .. 4 + encoded.len];
}

pub fn DecodedStepPayload(comptime Action: type) type {
    return struct {
        step_index: u32,
        step: trace.TraceStep(Action),
    };
}

pub fn decodeStepPayload(comptime Action: type, payload: []const u8) !DecodedStepPayload(Action) {
    if (payload.len < 4) return error.CorruptStepFrame;
    const step_idx = std.mem.readInt(u32, payload[0..4], .little);
    const step = try trace.decodeStep(Action, payload[4..]);
    return .{
        .step_index = step_idx,
        .step = step,
    };
}

pub fn encodeAckStartPayload(step_idx: u32) [ack_start_payload_bytes]u8 {
    var buf: [ack_start_payload_bytes]u8 = undefined;
    std.mem.writeInt(u32, &buf, step_idx, .little);
    return buf;
}

pub fn decodeAckStartPayload(payload: *const [ack_start_payload_bytes]u8) u32 {
    return std.mem.readInt(u32, payload[0..4], .little);
}

pub const DecodedStepResult = struct {
    step_index: u32,
    result: StepResultPayload,
};

pub fn encodeStepResultPayload(step_idx: u32, res: StepResultPayload) [step_result_payload_bytes]u8 {
    var buf: [step_result_payload_bytes]u8 = undefined;
    std.mem.writeInt(u32, buf[0..4], step_idx, .little);
    buf[4] = @backingInt(res.outcome);
    std.mem.writeInt(u64, buf[5..13], res.observable_digest, .little);
    return buf;
}

pub fn decodeStepResultPayload(payload: *const [step_result_payload_bytes]u8) ?DecodedStepResult {
    const step_idx = std.mem.readInt(u32, payload[0..4], .little);
    const outcome: StepOutcome = switch (payload[4]) {
        @backingInt(StepOutcome.ok) => .ok,
        @backingInt(StepOutcome.expected_err) => .expected_err,
        @backingInt(StepOutcome.invariant_fail) => .invariant_fail,
        else => return null,
    };
    const digest = std.mem.readInt(u64, payload[5..13], .little);
    return .{
        .step_index = step_idx,
        .result = .{
            .outcome = outcome,
            .observable_digest = digest,
        },
    };
}

fn forceTerminateChildId(child_id: std.process.Child.Id, job: JobHandle) void {
    switch (builtin.os.tag) {
        .windows => {
            if (job) |j| {
                _ = win_pipe.TerminateJobObject(j, 1);
            }
            _ = std.os.windows.ntdll.NtTerminateProcess(child_id, @fromBackingInt(1));
        },
        .wasi => {},
        else => {
            // Child runs in its own process group (`pgid = child_id`), so
            // killing `-child_id` terminates both the worker and any descendants.
            std.posix.kill(-child_id, .KILL) catch {};
            std.posix.kill(child_id, .KILL) catch {};
        },
    }
}

/// Persistent single-child watchdog that terminates the child process via OS
/// signal/handle if a startup handshake, step, or shutdown exceeds its
/// absolute deadline, without mutating the parent's `std.process.Child` struct
/// or pipe handles. The parent ALWAYS calls `stop()` (joining this thread)
/// before calling `child.wait(io)` or `child.kill(io)` so `child_id` is never
/// reaped or closed while the watchdog is alive.
const StepWatchdog = struct {
    io: std.Io,
    child_id: std.process.Child.Id,
    job: JobHandle = if (builtin.os.tag == .windows) null else {},
    stdin_handle: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void = if (builtin.os.tag == .windows) null else {},
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    armed: bool = false,
    immediate_fire: bool = false,
    deadline: std.Io.Timestamp = .{ .nanoseconds = 0 },
    epoch: u64 = 0,
    shutdown: bool = false,
    timed_out: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn setStdinHandle(self: *StepWatchdog, handle: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void) void {
        if (builtin.os.tag == .windows) {
            self.mutex.lockUncancelable(self.io);
            self.stdin_handle = handle;
            self.mutex.unlock(self.io);
        }
    }

    fn clearStdinHandle(self: *StepWatchdog) void {
        if (builtin.os.tag == .windows) {
            self.mutex.lockUncancelable(self.io);
            self.stdin_handle = null;
            self.mutex.unlock(self.io);
        }
    }

    fn start(self: *StepWatchdog) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn arm(self: *StepWatchdog, timeout_ms: u64) std.Io.Timestamp {
        const target = computeDeadline(self.io, timeout_ms);
        self.armAt(target, timeout_ms == 0);
        return target;
    }

    fn armAt(self: *StepWatchdog, target: std.Io.Timestamp, immediate: bool) void {
        self.mutex.lockUncancelable(self.io);
        self.armed = true;
        self.immediate_fire = immediate;
        self.deadline = target;
        self.epoch +%= 1;
        self.cond.signal(self.io);
        self.mutex.unlock(self.io);
    }

    /// Disarms the active deadline under the mutex and returns `true` if either
    /// the watchdog already fired OR the `.awake` clock had already reached or
    /// passed the armed deadline (eliminating any thread-scheduling race where a
    /// late frame arrives after the deadline before the watchdog reacquires the
    /// mutex).
    fn disarm(self: *StepWatchdog) bool {
        self.mutex.lockUncancelable(self.io);
        const expired = self.timed_out.load(.acquire) or (self.armed and (self.immediate_fire or remainingDeadlineNs(self.io, self.deadline) <= 0));
        self.armed = false;
        self.immediate_fire = false;
        self.epoch +%= 1;
        self.cond.signal(self.io);
        self.mutex.unlock(self.io);
        return expired;
    }

    fn stop(self: *StepWatchdog) void {
        if (self.thread) |t| {
            self.mutex.lockUncancelable(self.io);
            self.shutdown = true;
            self.armed = false;
            self.epoch +%= 1;
            self.cond.signal(self.io);
            self.mutex.unlock(self.io);
            t.join();
            self.thread = null;
        }
    }

    fn didTimeout(self: *const StepWatchdog) bool {
        return self.timed_out.load(.acquire);
    }

    fn run(self: *StepWatchdog) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        while (!self.shutdown) {
            if (!self.armed) {
                self.cond.waitUncancelable(self.io, &self.mutex);
                continue;
            }
            const armed_epoch = self.epoch;
            const armed_deadline = self.deadline;
            if (self.immediate_fire) {
                self.timed_out.store(true, .release);
                self.armed = false;
                if (builtin.os.tag == .windows) {
                    if (self.stdin_handle) |h| _ = win_pipe.CancelIoEx(h, null);
                }
                forceTerminateChildId(self.child_id, self.job);
                if (builtin.os.tag == .windows) {
                    if (self.stdin_handle) |h| _ = win_pipe.CancelIoEx(h, null);
                }
                return;
            }
            const timeout: std.Io.Timeout = .{
                .deadline = .{
                    .raw = armed_deadline,
                    .clock = .awake,
                },
            };
            self.cond.waitTimeout(self.io, &self.mutex, timeout) catch |err| switch (err) {
                error.Timeout => {
                    if (!self.shutdown and self.armed and self.epoch == armed_epoch) {
                        self.timed_out.store(true, .release);
                        self.armed = false;
                        if (builtin.os.tag == .windows) {
                            if (self.stdin_handle) |h| _ = win_pipe.CancelIoEx(h, null);
                        }
                        forceTerminateChildId(self.child_id, self.job);
                        if (builtin.os.tag == .windows) {
                            if (self.stdin_handle) |h| _ = win_pipe.CancelIoEx(h, null);
                        }
                        return;
                    }
                },
                error.Canceled => return,
            };
        }
    }
};

/// Child-side `SBPP` (`sinebar-pipe/1`) server loop.
///
/// Emits `HELLO` on startup, reads length-prefixed `STEP` frames from `stdin`,
/// writes and flushes `ACK_START` *before* invoking `onStep`, and writes
/// `STEP_RESULT` with the step's outcome tag and 64-bit observable digest.
pub fn SbppChild(comptime Action: type) type {
    comptime {
        if (!trace.isSerializableActionType(Action)) {
            @compileError("diff: Action must be a serializable value type: " ++ @typeName(Action));
        }
    }

    return struct {
        pub const Step = trace.TraceStep(Action);

        pub fn serve(
            io: std.Io,
            allocator: std.mem.Allocator,
            ctx: anytype,
            comptime onStep: fn (ctx: @TypeOf(ctx), step_idx: u32, step: Step) StepResultPayload,
        ) !void {
            const stdin_file = std.Io.File.stdin();
            const stdout_file = std.Io.File.stdout();

            const hello = encodeHelloPayload(trace.actionSchemaHash(Action));
            try writeFrame(stdout_file, io, .hello, &hello);

            while (true) {
                switch (readFrameAlloc(stdin_file, io, allocator)) {
                    .eof => return,
                    .frame => |raw| {
                        defer allocator.free(raw.payload);
                        if (raw.frame_type != .step) return error.UnexpectedFrameType;
                        const decoded = try decodeStepPayload(Action, raw.payload);
                        const step_idx = decoded.step_index;
                        const step = decoded.step;

                        // Flush ACK_START before running the step so a crash or
                        // hang pins the exact failing step index in the parent.
                        const ack_buf = encodeAckStartPayload(step_idx);
                        try writeFrame(stdout_file, io, .ack_start, &ack_buf);

                        const res = onStep(ctx, step_idx, step);

                        const res_buf = encodeStepResultPayload(step_idx, res);
                        try writeFrame(stdout_file, io, .step_result, &res_buf);
                    },
                    .truncated => return error.TruncatedFrame,
                    .io_error => return error.IoError,
                    .invalid_frame_type => return error.InvalidFrameType,
                    .frame_too_large => return error.FrameTooLarge,
                    .timed_out => return error.IoError,
                    .out_of_memory => return error.OutOfMemory,
                }
            }
        }
    };
}

/// Parent-side crash-safe `SBPP` (`sinebar-pipe/1`) driver for out-of-process
/// trace execution, watchdog-guarded hang detection, cross-binary differential
/// replay, and signature-locked shrinking.
var linux_fork_mutex: std.Io.Mutex = .init;

pub fn SbppDriver(comptime Action: type) type {
    comptime {
        if (!trace.isSerializableActionType(Action)) {
            @compileError("diff: Action must be a serializable value type: " ++ @typeName(Action));
        }
    }

    return struct {
        pub const Step = trace.TraceStep(Action);

        const max_step_frame_payload = 4 + trace.maxEncodedStepSize(Action);

        fn closeStdin(child: *std.process.Child, io: std.Io) void {
            if (child.stdin) |f| {
                f.close(io);
                child.stdin = null;
            }
        }

        /// Waits for the child to close `stdout` (signaling teardown completion)
        /// under the watchdog, then stops and joins the watchdog BEFORE reaping
        /// `child` via `child.wait(io)` or `child.kill(io)`. This eliminates any
        /// PID/HANDLE use-after-close race across POSIX and Windows.
        const ShutdownOutcome = struct {
            timed_out: bool,
            wait_failed: bool,
            drain_io_error: bool = false,
            drained_bytes: bool = false,
            term: ?std.process.Child.Term,
        };

        fn closeChildPipes(child: *std.process.Child, io: std.Io) void {
            if (child.stdin) |f| {
                f.close(io);
                child.stdin = null;
            }
            if (child.stdout) |f| {
                f.close(io);
                child.stdout = null;
            }
            if (child.stderr) |f| {
                f.close(io);
                child.stderr = null;
            }
        }

        fn posixStatusToTerm(status: u32) std.process.Child.Term {
            return if (std.posix.W.IFEXITED(status))
                .{ .exited = std.posix.W.EXITSTATUS(status) }
            else if (std.posix.W.IFSIGNALED(status))
                .{ .signal = std.posix.W.TERMSIG(status) }
            else if (std.posix.W.IFSTOPPED(status))
                .{ .stopped = std.posix.W.STOPSIG(status) }
            else
                .{ .unknown = status };
        }

        fn forceKillAndReapChild(child: *std.process.Child, job: JobHandle, io: std.Io) void {
            const id = child.id orelse return;
            switch (builtin.os.tag) {
                .windows => {
                    if (job) |j| {
                        _ = win_pipe.TerminateJobObject(j, 1);
                    }
                    child.kill(io);
                },
                .wasi => {
                    child.kill(io);
                },
                else => {
                    forceTerminateChildId(id, job);
                    var status: if (builtin.link_libc) c_int else i32 = 0;
                    while (true) {
                        const rc = std.posix.system.waitpid(id, &status, 0);
                        switch (std.posix.errno(rc)) {
                            .SUCCESS => break,
                            .INTR => continue,
                            else => break,
                        }
                    }
                    child.id = null;
                    closeChildPipes(child, io);
                },
            }
        }

        /// Waits for `child` to exit before `deadline` (after the watchdog
        /// thread has already been stopped and joined so `child.id` is owned
        /// exclusively by this thread). Returns `.timed_out = true` and kills
        /// the child if it does not exit in time (e.g. if it closed stdout and
        /// then hung during teardown).
        fn waitChildDeadline(
            child: *std.process.Child,
            job: JobHandle,
            io: std.Io,
            deadline: std.Io.Timestamp,
        ) ShutdownOutcome {
            const id = child.id orelse {
                return .{ .timed_out = false, .wait_failed = false, .term = null };
            };
            switch (builtin.os.tag) {
                .windows => {
                    while (true) {
                        const rem_ns = remainingDeadlineNs(io, deadline);
                        var wait_100ns: std.os.windows.LARGE_INTEGER = if (rem_ns <= 0)
                            0
                        else blk: {
                            const units_100ns = @divTrunc(rem_ns + 99, 100);
                            const clamped: i64 = if (units_100ns > std.math.maxInt(i64))
                                std.math.maxInt(i64)
                            else
                                @intCast(units_100ns);
                            break :blk -clamped;
                        };
                        const status = std.os.windows.ntdll.NtWaitForSingleObject(id, .FALSE, &wait_100ns);
                        switch (status) {
                            .WAIT_0 => {
                                var raw_exit: std.os.windows.DWORD = 0;
                                const got_exit = win_pipe.GetExitCodeProcess(id, &raw_exit) != .FALSE;
                                const waited_term = child.wait(io) catch {
                                    forceKillAndReapChild(child, job, io);
                                    return .{ .timed_out = false, .wait_failed = true, .term = null };
                                };
                                if (!got_exit) {
                                    return .{ .timed_out = false, .wait_failed = true, .term = null };
                                }
                                const term: std.process.Child.Term = if (raw_exit > std.math.maxInt(u8))
                                    .{ .unknown = raw_exit }
                                else if (raw_exit != 0)
                                    .{ .exited = @intCast(raw_exit) }
                                else
                                    waited_term;
                                return .{ .timed_out = false, .wait_failed = false, .term = term };
                            },
                            .TIMEOUT => {
                                if (remainingDeadlineNs(io, deadline) <= 0) {
                                    forceKillAndReapChild(child, job, io);
                                    return .{ .timed_out = true, .wait_failed = false, .term = null };
                                }
                            },
                            else => {
                                forceKillAndReapChild(child, job, io);
                                return .{ .timed_out = false, .wait_failed = true, .term = null };
                            },
                        }
                    }
                },
                .wasi => {
                    const term = child.wait(io) catch {
                        forceKillAndReapChild(child, job, io);
                        return .{ .timed_out = false, .wait_failed = true, .term = null };
                    };
                    return .{ .timed_out = false, .wait_failed = false, .term = term };
                },
                else => {
                    while (true) {
                        var status: if (builtin.link_libc) c_int else i32 = 0;
                        const rc = std.posix.system.waitpid(id, &status, std.posix.W.NOHANG);
                        switch (std.posix.errno(rc)) {
                            .SUCCESS => {
                                if (rc != 0) {
                                    child.id = null;
                                    closeChildPipes(child, io);
                                    return .{
                                        .timed_out = false,
                                        .wait_failed = false,
                                        .term = posixStatusToTerm(@bitCast(status)),
                                    };
                                }
                            },
                            .INTR => continue,
                            else => {
                                forceKillAndReapChild(child, job, io);
                                return .{ .timed_out = false, .wait_failed = true, .term = null };
                            },
                        }
                        const rem_ns = remainingDeadlineNs(io, deadline);
                        if (rem_ns <= 0) {
                            forceKillAndReapChild(child, job, io);
                            return .{ .timed_out = true, .wait_failed = false, .term = null };
                        }
                        const sleep_ns: i96 = @min(rem_ns, @as(i96, 2 * std.time.ns_per_ms));
                        io.sleep(.fromNanoseconds(sleep_ns), .awake) catch {};
                    }
                },
            }
        }

        fn drainAndReap(
            child: *std.process.Child,
            stdout_file: std.Io.File,
            watchdog: *StepWatchdog,
            watchdog_stopped: *bool,
            io: std.Io,
            timeout_ms: u64,
        ) ShutdownOutcome {
            const job = watchdog.job;
            watchdog.clearStdinHandle();
            closeStdin(child, io);
            const deadline = watchdog.arm(timeout_ms);
            var drain_timed_out = false;
            var drain_io_error = false;
            var drained_bytes = false;
            var drain_buf: [64]u8 = undefined;
            while (true) {
                switch (waitPipeReadableDeadline(stdout_file, io, deadline)) {
                    .readable => {
                        var bufs = [_][]u8{&drain_buf};
                        const n = stdout_file.readStreaming(io, &bufs) catch |err| switch (err) {
                            error.EndOfStream => break,
                            else => {
                                drain_io_error = true;
                                break;
                            },
                        };
                        if (n == 0) break;
                        drained_bytes = true;
                    },
                    .eof => break,
                    .io_error => {
                        drain_io_error = true;
                        break;
                    },
                    .timed_out => {
                        drain_timed_out = true;
                        break;
                    },
                }
            }
            const expired = watchdog.disarm();
            watchdog.stop();
            watchdog_stopped.* = true;

            if (drain_timed_out or expired or watchdog.didTimeout()) {
                forceKillAndReapChild(child, job, io);
                return .{
                    .timed_out = true,
                    .wait_failed = false,
                    .drain_io_error = drain_io_error,
                    .drained_bytes = drained_bytes,
                    .term = null,
                };
            }

            var outcome = waitChildDeadline(child, job, io, deadline);
            outcome.drain_io_error = drain_io_error;
            outcome.drained_bytes = drained_bytes;
            return outcome;
        }

        fn killAndReap(
            child: *std.process.Child,
            watchdog: *StepWatchdog,
            watchdog_stopped: *bool,
            io: std.Io,
        ) void {
            watchdog.clearStdinHandle();
            closeStdin(child, io);
            if (!watchdog_stopped.*) {
                watchdog.stop();
                watchdog_stopped.* = true;
            }
            forceKillAndReapChild(child, watchdog.job, io);
        }

        /// Executes `steps` against a child process speaking `SBPP` (`sinebar-pipe/1`).
        ///
        /// Classifies `startup_error`, `crash`, `timeout`, `invariant_fail`,
        /// `protocol_error`, and `passed`. When `record_digests` is `true`,
        /// caller must call `result.deinit(allocator)`.
        fn spawnLinuxWorker(
            io: std.Io,
            allocator: std.mem.Allocator,
            argv: []const []const u8,
            startup_deadline: std.Io.Timestamp,
        ) error{ OutOfMemory, SpawnFailed, StartupTimeout }!std.process.Child {
            if (builtin.os.tag != .linux) unreachable;
            if (argv.len == 0 or argv[0].len == 0) return error.SpawnFailed;

            const linux = std.os.linux;
            var arena_state = std.heap.ArenaAllocator.init(allocator);
            defer arena_state.deinit();
            const arena = arena_state.allocator();

            const argv_z = try arena.allocSentinel(?[*:0]const u8, argv.len, null);
            for (argv, 0..) |arg, i| {
                argv_z[i] = (try arena.dupeSentinel(u8, arg, 0)).ptr;
            }

            const default_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
            var path_env: []const u8 = default_path;
            var envp_ptr: [*:null]const ?[*:0]const u8 = undefined;

            if (builtin.link_libc) {
                envp_ptr = @ptrCast(std.c.environ);
                var i: usize = 0;
                while (std.c.environ[i]) |entry| : (i += 1) {
                    const s = std.mem.span(entry);
                    if (std.mem.startsWith(u8, s, "PATH=")) {
                        path_env = s["PATH=".len..];
                        break;
                    }
                }
            } else {
                var env_bytes: std.ArrayList(u8) = .empty;
                const ef = std.Io.Dir.openFileAbsolute(io, "/proc/self/environ", .{}) catch return error.SpawnFailed;
                defer ef.close(io);
                var tmp: [4096]u8 = undefined;
                while (true) {
                    var bufs = [_][]u8{&tmp};
                    const n = ef.readStreaming(io, &bufs) catch |err| switch (err) {
                        error.EndOfStream => break,
                        else => return error.SpawnFailed,
                    };
                    if (n == 0) break;
                    try env_bytes.appendSlice(arena, tmp[0..n]);
                }
                // Ensure trailing NUL if non-empty.
                if (env_bytes.items.len > 0 and env_bytes.items[env_bytes.items.len - 1] != 0) {
                    try env_bytes.append(arena, 0);
                }
                var env_ptrs: std.ArrayList(?[*:0]const u8) = .empty;
                var start: usize = 0;
                for (env_bytes.items, 0..) |b, idx| {
                    if (b == 0) {
                        if (idx > start) {
                            const entry: [*:0]const u8 = @ptrCast(env_bytes.items.ptr + start);
                            const slice = env_bytes.items[start..idx];
                            if (std.mem.startsWith(u8, slice, "PATH=")) {
                                path_env = slice["PATH=".len..];
                            }
                            try env_ptrs.append(arena, entry);
                        }
                        start = idx + 1;
                    }
                }
                try env_ptrs.append(arena, null);
                envp_ptr = @ptrCast(env_ptrs.items.ptr);
            }

            var stdin_pipe: [2]linux.fd_t = .{ -1, -1 };
            var stdout_pipe: [2]linux.fd_t = .{ -1, -1 };
            var err_pipe: [2]linux.fd_t = .{ -1, -1 };
            var dev_null: linux.fd_t = -1;

            const closeIfOpen = struct {
                fn f(fd: *linux.fd_t) void {
                    if (fd.* >= 0) {
                        _ = linux.close(fd.*);
                        fd.* = -1;
                    }
                }
            }.f;

            errdefer {
                closeIfOpen(&stdin_pipe[0]);
                closeIfOpen(&stdin_pipe[1]);
                closeIfOpen(&stdout_pipe[0]);
                closeIfOpen(&stdout_pipe[1]);
                closeIfOpen(&err_pipe[0]);
                closeIfOpen(&err_pipe[1]);
                closeIfOpen(&dev_null);
            }

            if (linux.errno(linux.pipe2(&stdin_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.SpawnFailed;
            if (linux.errno(linux.pipe2(&stdout_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.SpawnFailed;

            const null_rc = linux.open("/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
            if (linux.errno(null_rc) != .SUCCESS) return error.SpawnFailed;
            dev_null = @intCast(null_rc);

            // Serialize err_pipe creation + fork + parent err_pipe[1] close so concurrent
            // launches in the same process never inherit another launch's err_pipe writer.
            linux_fork_mutex.lockUncancelable(io);
            var fork_locked = true;
            errdefer if (fork_locked) linux_fork_mutex.unlock(io);

            if (linux.errno(linux.pipe2(&err_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.SpawnFailed;

            const fork_rc = linux.fork();
            if (linux.errno(fork_rc) != .SUCCESS) return error.SpawnFailed;
            const pid: linux.pid_t = @intCast(fork_rc);

            if (pid == 0) {
                // Child process: isolate process group, wire stdio, and exec.
                const bail = struct {
                    fn f(ep: linux.fd_t) noreturn {
                        const marker = [_]u8{1};
                        _ = linux.write(ep, &marker, 1);
                        linux.exit_group(127);
                    }
                }.f;

                var c_err = err_pipe[1];
                var c_stdin = stdin_pipe[0];
                var c_stdout = stdout_pipe[1];
                var c_null = dev_null;

                // Relocate any child-side fd < 3 so dup2 onto 0/1/2 never
                // clobbers another pipe or becomes a no-op that retains CLOEXEC.
                const moveAboveStdio = struct {
                    fn f(fd: *linux.fd_t) bool {
                        if (fd.* >= 3) return true;
                        const dup_rc = linux.fcntl(fd.*, std.posix.F.DUPFD_CLOEXEC, @as(usize, 3));
                        if (linux.errno(dup_rc) != .SUCCESS) return false;
                        _ = linux.close(fd.*);
                        fd.* = @intCast(dup_rc);
                        return true;
                    }
                }.f;

                if (!moveAboveStdio(&c_err)) bail(c_err);
                if (!moveAboveStdio(&c_stdin)) bail(c_err);
                if (!moveAboveStdio(&c_stdout)) bail(c_err);
                if (!moveAboveStdio(&c_null)) bail(c_err);

                if (linux.errno(linux.setpgid(0, 0)) != .SUCCESS) bail(c_err);
                if (linux.errno(linux.dup2(c_stdin, 0)) != .SUCCESS) bail(c_err);
                if (linux.errno(linux.dup2(c_stdout, 1)) != .SUCCESS) bail(c_err);
                if (linux.errno(linux.dup2(c_null, 2)) != .SUCCESS) bail(c_err);

                const arg0 = argv[0];
                if (std.mem.indexOfScalar(u8, arg0, '/') != null) {
                    _ = linux.execve(argv_z[0].?, argv_z.ptr, envp_ptr);
                } else {
                    var path_buf: [std.posix.PATH_MAX]u8 = undefined;
                    var it = std.mem.splitScalar(u8, path_env, ':');
                    while (it.next()) |raw_dir| {
                        const dir = if (raw_dir.len == 0) "." else raw_dir;
                        const full_len = dir.len + 1 + arg0.len;
                        if (full_len + 1 > path_buf.len) continue;
                        @memcpy(path_buf[0..dir.len], dir);
                        path_buf[dir.len] = '/';
                        @memcpy(path_buf[dir.len + 1 .. full_len], arg0);
                        path_buf[full_len] = 0;
                        const full_z: [*:0]const u8 = @ptrCast(path_buf[0..full_len :0].ptr);
                        const rc = linux.execve(full_z, argv_z.ptr, envp_ptr);
                        switch (linux.errno(rc)) {
                            .NOENT, .NOTDIR, .ACCES => continue,
                            else => break,
                        }
                    }
                }
                bail(c_err);
            }

            // Parent process: close child-only fds immediately, then release fork lock.
            closeIfOpen(&err_pipe[1]);
            linux_fork_mutex.unlock(io);
            fork_locked = false;
            closeIfOpen(&stdin_pipe[0]);
            closeIfOpen(&stdout_pipe[1]);
            closeIfOpen(&dev_null);

            // Check err_pipe under startup_deadline: EOF means execve succeeded
            // (CLOEXEC closed write end); any byte means execve failed.
            var err_byte: [1]u8 = undefined;
            var exec_failed = false;
            var exec_timed_out = false;
            while (true) {
                const rem_ns = remainingDeadlineNs(io, startup_deadline);
                if (rem_ns <= 0) {
                    exec_timed_out = true;
                    break;
                }
                const timeout_ms: i32 = @intCast(@min(@max(@divTrunc(rem_ns + 999_999, 1_000_000), 1), std.math.maxInt(i32)));
                var fds = [_]std.posix.pollfd{.{
                    .fd = err_pipe[0],
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                }};
                const prc = linux.poll(&fds, 1, timeout_ms);
                switch (linux.errno(prc)) {
                    .SUCCESS => {
                        if (prc == 0) {
                            exec_timed_out = true;
                            break;
                        }
                        const rc = linux.read(err_pipe[0], &err_byte, 1);
                        switch (linux.errno(rc)) {
                            .SUCCESS => {
                                if (rc > 0) exec_failed = true;
                                break;
                            },
                            .INTR => continue,
                            else => {
                                exec_failed = true;
                                break;
                            },
                        }
                    },
                    .INTR => continue,
                    else => {
                        exec_failed = true;
                        break;
                    },
                }
            }
            closeIfOpen(&err_pipe[0]);

            if (exec_failed or exec_timed_out) {
                closeIfOpen(&stdin_pipe[1]);
                closeIfOpen(&stdout_pipe[0]);
                _ = linux.kill(-pid, std.posix.SIG.KILL);
                _ = linux.kill(pid, std.posix.SIG.KILL);
                var status: i32 = 0;
                while (true) {
                    const rc = linux.waitpid(pid, &status, 0);
                    switch (linux.errno(rc)) {
                        .SUCCESS => break,
                        .INTR => continue,
                        else => break,
                    }
                }
                return if (exec_timed_out) error.StartupTimeout else error.SpawnFailed;
            }

            const parent_stdin_fd = stdin_pipe[1];
            const parent_stdout_fd = stdout_pipe[0];
            stdin_pipe[1] = -1;
            stdout_pipe[0] = -1;

            return .{
                .id = pid,
                .thread_handle = {},
                .stdin = .{ .handle = parent_stdin_fd, .flags = .{ .nonblocking = false } },
                .stdout = .{ .handle = parent_stdout_fd, .flags = .{ .nonblocking = false } },
                .stderr = null,
                .request_resource_usage_statistics = false,
            };
        }

        pub fn runTrace(
            io: std.Io,
            allocator: std.mem.Allocator,
            steps: []const Step,
            cfg: ChildConfig,
            record_digests: bool,
        ) error{OutOfMemory}!ChildRunResult {
            if (cfg.argv.len == 0 or cfg.argv[0].len == 0) {
                return .{
                    .status = .startup_error,
                    .error_detail = "spawn_failed",
                };
            }
            const launch_deadline = computeDeadline(io, cfg.startup_timeout_ms);
            var child = if (builtin.os.tag == .linux)
                spawnLinuxWorker(io, allocator, cfg.argv, launch_deadline) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.SpawnFailed => return .{
                        .status = .startup_error,
                        .error_detail = "spawn_failed",
                    },
                    error.StartupTimeout => return .{
                        .status = .startup_error,
                        .error_detail = "startup_timeout",
                    },
                }
            else
                std.process.spawn(io, .{
                    .argv = cfg.argv,
                    .stdin = .pipe,
                    .stdout = .pipe,
                    .stderr = .ignore,
                    .pgid = if (builtin.os.tag == .windows or builtin.os.tag == .wasi) null else 0,
                    .start_suspended = builtin.os.tag == .windows,
                }) catch |err| {
                    if (err == error.OutOfMemory) return error.OutOfMemory;
                    return .{
                        .status = .startup_error,
                        .error_detail = "spawn_failed",
                    };
                };

            const child_id = child.id orelse {
                forceKillAndReapChild(&child, if (builtin.os.tag == .windows) null else {}, io);
                return .{
                    .status = .startup_error,
                    .error_detail = "missing_child_id",
                };
            };

            var job: JobHandle = if (builtin.os.tag == .windows) blk: {
                const jh = win_pipe.CreateJobObjectW(null, null) orelse {
                    forceKillAndReapChild(&child, null, io);
                    return .{
                        .status = .startup_error,
                        .error_detail = "job_create_failed",
                    };
                };
                if (win_pipe.AssignProcessToJobObject(jh, child_id) == .FALSE) {
                    std.os.windows.CloseHandle(jh);
                    forceKillAndReapChild(&child, null, io);
                    return .{
                        .status = .startup_error,
                        .error_detail = "job_assign_failed",
                    };
                }
                if (win_pipe.ResumeThread(child.thread_handle) == std.math.maxInt(std.os.windows.DWORD)) {
                    forceKillAndReapChild(&child, jh, io);
                    std.os.windows.CloseHandle(jh);
                    return .{
                        .status = .startup_error,
                        .error_detail = "resume_failed",
                    };
                }
                break :blk jh;
            } else {};
            defer if (builtin.os.tag == .windows) {
                if (job) |jh| {
                    _ = win_pipe.TerminateJobObject(jh, 1);
                    std.os.windows.CloseHandle(jh);
                    job = null;
                }
            };

            var watchdog: StepWatchdog = .{
                .io = io,
                .child_id = child_id,
                .job = job,
            };
            watchdog.start() catch {
                forceKillAndReapChild(&child, job, io);
                return .{
                    .status = .startup_error,
                    .error_detail = "watchdog_spawn_failed",
                };
            };
            var watchdog_stopped = false;
            defer {
                watchdog.clearStdinHandle();
                if (!watchdog_stopped) watchdog.stop();
                if (child.id != null) forceKillAndReapChild(&child, job, io);
            }

            const stdin_file = child.stdin orelse {
                killAndReap(&child, &watchdog, &watchdog_stopped, io);
                return .{
                    .status = .startup_error,
                    .error_detail = "missing_stdin_pipe",
                };
            };
            if (builtin.os.tag == .windows) {
                watchdog.setStdinHandle(stdin_file.handle);
            }
            const stdout_file = child.stdout orelse {
                killAndReap(&child, &watchdog, &watchdog_stopped, io);
                return .{
                    .status = .startup_error,
                    .error_detail = "missing_stdout_pipe",
                };
            };

            // 1. Handshake: read and validate HELLO under remaining startup_timeout_ms.
            const hello_rem_ns = remainingDeadlineNs(io, launch_deadline);
            if (hello_rem_ns <= 0) {
                killAndReap(&child, &watchdog, &watchdog_stopped, io);
                return .{
                    .status = .startup_error,
                    .error_detail = "startup_timeout",
                };
            }
            const startup_deadline = launch_deadline;
            watchdog.armAt(startup_deadline, cfg.startup_timeout_ms == 0);
            var hello_payload: [hello_payload_bytes]u8 = undefined;
            const hello_res = readFixedFrameDeadline(
                stdout_file,
                io,
                .hello,
                hello_payload_bytes,
                &hello_payload,
                startup_deadline,
            );
            const hello_expired = watchdog.disarm();

            switch (hello_res) {
                .ok => {
                    if (hello_expired or watchdog.didTimeout()) {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        return .{
                            .status = .startup_error,
                            .error_detail = "startup_timeout",
                        };
                    }
                    if (validateHelloPayload(&hello_payload, trace.actionSchemaHash(Action))) |detail| {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        return .{
                            .status = .startup_error,
                            .error_detail = detail,
                        };
                    }
                },
                .timed_out => {
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    return .{
                        .status = .startup_error,
                        .error_detail = "startup_timeout",
                    };
                },
                .unexpected_frame_type => {
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    return .{
                        .status = .startup_error,
                        .error_detail = "expected_hello_frame",
                    };
                },
                .unexpected_payload_len => {
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    return .{
                        .status = .startup_error,
                        .error_detail = "invalid_hello_length",
                    };
                },
                .io_error => {
                    const timed_out = hello_expired or watchdog.didTimeout();
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    if (timed_out) {
                        return .{
                            .status = .startup_error,
                            .error_detail = "startup_timeout",
                        };
                    }
                    return .{
                        .status = .protocol_error,
                        .error_detail = "hello_read_io_error",
                    };
                },
                else => {
                    const timed_out = hello_expired or watchdog.didTimeout();
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    return .{
                        .status = .startup_error,
                        .error_detail = if (timed_out) "startup_timeout" else "hello_read_failed",
                    };
                },
            }

            var digests: []StepDigest = &.{};
            if (record_digests and steps.len > 0) {
                digests = try allocator.alloc(StepDigest, steps.len);
            }
            errdefer if (digests.len > 0) allocator.free(digests);

            const step_buf = try allocator.alloc(u8, max_step_frame_payload);
            defer allocator.free(step_buf);

            // 2. Step loop: send STEP -> await ACK_START -> await STEP_RESULT.
            for (steps, 0..) |step, idx| {
                if (idx > std.math.maxInt(u32)) {
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    if (digests.len > 0) allocator.free(digests);
                    return .{
                        .status = .protocol_error,
                        .steps_executed = idx,
                        .failed_step_index = idx,
                        .error_detail = "step_index_overflow",
                    };
                }
                const step_idx: u32 = @intCast(idx);
                const frame_payload = encodeStepPayloadInto(Action, step_idx, step, step_buf) catch {
                    killAndReap(&child, &watchdog, &watchdog_stopped, io);
                    if (digests.len > 0) allocator.free(digests);
                    return .{
                        .status = .protocol_error,
                        .steps_executed = idx,
                        .failed_step_index = idx,
                        .error_detail = "step_encode_failed",
                    };
                };

                const step_deadline = watchdog.arm(cfg.step_timeout_ms);
                switch (writeFrameDeadline(stdin_file, io, .step, frame_payload, step_deadline)) {
                    .ok => {},
                    .frame_too_large => {
                        _ = watchdog.disarm();
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .protocol_error,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = "frame_too_large",
                        };
                    },
                    .timed_out => {
                        _ = watchdog.disarm();
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .timeout,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = "step_write_timeout",
                        };
                    },
                    .io_error => {
                        const write_expired = watchdog.disarm();
                        const timed_out = write_expired or watchdog.didTimeout();
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = if (timed_out) .timeout else .protocol_error,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = if (timed_out) "step_write_timeout" else "step_write_io_error",
                        };
                    },
                    .broken_pipe => {
                        const write_expired = watchdog.disarm();
                        const timed_out = write_expired or watchdog.didTimeout();
                        const shut = if (timed_out) blk: {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            break :blk ShutdownOutcome{ .timed_out = true, .wait_failed = false, .term = null };
                        } else drainAndReap(&child, stdout_file, &watchdog, &watchdog_stopped, io, cfg.step_timeout_ms);
                        if (digests.len > 0) allocator.free(digests);
                        if (timed_out or shut.timed_out) {
                            return .{
                                .status = .timeout,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .term = shut.term,
                                .error_detail = "step_write_timeout",
                            };
                        }
                        if (shut.wait_failed or shut.drain_io_error) {
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .term = shut.term,
                                .error_detail = if (shut.wait_failed) "wait_failed" else "shutdown_drain_io_error",
                            };
                        }
                        if (if (shut.term) |t| t.success() else false) {
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .term = shut.term,
                                .error_detail = "unexpected_eof_on_step_write",
                            };
                        }
                        return .{
                            .status = .crash,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .term = shut.term,
                            .error_detail = "step_write_broken_pipe",
                        };
                    },
                }

                // 2a. Await ACK_START(step_idx)
                var ack_payload: [ack_start_payload_bytes]u8 = undefined;
                const ack_res = readFixedFrameDeadline(
                    stdout_file,
                    io,
                    .ack_start,
                    ack_start_payload_bytes,
                    &ack_payload,
                    step_deadline,
                );
                switch (ack_res) {
                    .ok => {
                        // Validate ACK_START before deciding the timeout phase so a
                        // complete, valid ACK received right as the deadline fires
                        // is classified as acknowledged (`step_timeout`) while
                        // malformed ACKs remain unacknowledged protocol errors.
                        const ack_idx = decodeAckStartPayload(&ack_payload);
                        if (ack_idx != step_idx) {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            if (digests.len > 0) allocator.free(digests);
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .error_detail = "ack_step_index_mismatch",
                            };
                        }
                        if (watchdog.didTimeout() or remainingDeadlineNs(io, step_deadline) <= 0) {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            if (digests.len > 0) allocator.free(digests);
                            return .{
                                .status = .timeout,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .error_detail = "step_timeout",
                            };
                        }
                    },
                    .timed_out => {
                        _ = watchdog.disarm();
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .timeout,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = "pre_ack_timeout",
                        };
                    },
                    .invalid_frame_type, .frame_too_large => {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .protocol_error,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = "malformed_ack_frame",
                        };
                    },
                    .unexpected_frame_type, .unexpected_payload_len => {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .protocol_error,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = "expected_ack_start",
                        };
                    },
                    .io_error => {
                        const ack_expired = watchdog.disarm();
                        const timed_out = ack_expired or watchdog.didTimeout();
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = if (timed_out) .timeout else .protocol_error,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .error_detail = if (timed_out) "pre_ack_timeout" else "ack_read_io_error",
                        };
                    },
                    .eof, .truncated => {
                        const ack_expired = watchdog.disarm();
                        const timed_out = ack_expired or watchdog.didTimeout();
                        const shut = if (timed_out) blk: {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            break :blk ShutdownOutcome{ .timed_out = true, .wait_failed = false, .term = null };
                        } else drainAndReap(&child, stdout_file, &watchdog, &watchdog_stopped, io, cfg.step_timeout_ms);
                        if (digests.len > 0) allocator.free(digests);
                        if (timed_out or shut.timed_out) {
                            return .{
                                .status = .timeout,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .term = shut.term,
                                .error_detail = "pre_ack_timeout",
                            };
                        }
                        if (shut.wait_failed or shut.drain_io_error) {
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .term = shut.term,
                                .error_detail = if (shut.wait_failed) "wait_failed" else "shutdown_drain_io_error",
                            };
                        }
                        if (if (shut.term) |t| t.success() else false) {
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx,
                                .failed_step_index = idx,
                                .ack_received = false,
                                .term = shut.term,
                                .error_detail = if (ack_res == .truncated)
                                    "truncated_ack_frame"
                                else
                                    "unexpected_eof_before_ack",
                            };
                        }
                        return .{
                            .status = .crash,
                            .steps_executed = idx,
                            .failed_step_index = idx,
                            .ack_received = false,
                            .term = shut.term,
                            .error_detail = "pre_ack_crash",
                        };
                    },
                }

                // 2b. Await STEP_RESULT(step_idx)
                var res_payload: [step_result_payload_bytes]u8 = undefined;
                const res_frame = readFixedFrameDeadline(
                    stdout_file,
                    io,
                    .step_result,
                    step_result_payload_bytes,
                    &res_payload,
                    step_deadline,
                );
                const res_expired = watchdog.disarm();
                switch (res_frame) {
                    .ok => {
                        if (res_expired or watchdog.didTimeout()) {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            if (digests.len > 0) allocator.free(digests);
                            return .{
                                .status = .timeout,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .error_detail = "step_timeout",
                            };
                        }
                        const decoded_res = decodeStepResultPayload(&res_payload) orelse {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            if (digests.len > 0) allocator.free(digests);
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .error_detail = "invalid_outcome_tag",
                            };
                        };
                        if (decoded_res.step_index != step_idx) {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            if (digests.len > 0) allocator.free(digests);
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .error_detail = "result_step_index_mismatch",
                            };
                        }
                        const outcome = decoded_res.result.outcome;
                        const digest = decoded_res.result.observable_digest;
                        if (digests.len > 0) {
                            digests[idx] = .{ .outcome = outcome, .observable_digest = digest };
                        }
                        if (outcome == .invariant_fail) {
                            const shut = drainAndReap(&child, stdout_file, &watchdog, &watchdog_stopped, io, cfg.step_timeout_ms);
                            if (digests.len > 0) {
                                allocator.free(digests);
                                digests = &.{};
                            }
                            return .{
                                .status = .invariant_fail,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .term = shut.term,
                            };
                        }
                    },
                    .timed_out => {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .timeout,
                            .steps_executed = idx + 1,
                            .failed_step_index = idx,
                            .ack_received = true,
                            .error_detail = "step_timeout",
                        };
                    },
                    .invalid_frame_type, .frame_too_large => {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .protocol_error,
                            .steps_executed = idx + 1,
                            .failed_step_index = idx,
                            .ack_received = true,
                            .error_detail = "malformed_result_frame",
                        };
                    },
                    .unexpected_frame_type, .unexpected_payload_len => {
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = .protocol_error,
                            .steps_executed = idx + 1,
                            .failed_step_index = idx,
                            .ack_received = true,
                            .error_detail = "expected_step_result",
                        };
                    },
                    .io_error => {
                        const timed_out = res_expired or watchdog.didTimeout();
                        killAndReap(&child, &watchdog, &watchdog_stopped, io);
                        if (digests.len > 0) allocator.free(digests);
                        return .{
                            .status = if (timed_out) .timeout else .protocol_error,
                            .steps_executed = idx + 1,
                            .failed_step_index = idx,
                            .ack_received = true,
                            .error_detail = if (timed_out) "step_timeout" else "result_read_io_error",
                        };
                    },
                    .eof, .truncated => {
                        const timed_out = res_expired or watchdog.didTimeout();
                        const shut = if (timed_out) blk: {
                            killAndReap(&child, &watchdog, &watchdog_stopped, io);
                            break :blk ShutdownOutcome{ .timed_out = true, .wait_failed = false, .term = null };
                        } else drainAndReap(&child, stdout_file, &watchdog, &watchdog_stopped, io, cfg.step_timeout_ms);
                        if (digests.len > 0) allocator.free(digests);
                        if (timed_out or shut.timed_out) {
                            return .{
                                .status = .timeout,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .term = shut.term,
                                .error_detail = "step_timeout",
                            };
                        }
                        if (shut.wait_failed or shut.drain_io_error) {
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .term = shut.term,
                                .error_detail = if (shut.wait_failed) "wait_failed" else "shutdown_drain_io_error",
                            };
                        }
                        if (if (shut.term) |t| t.success() else false) {
                            return .{
                                .status = .protocol_error,
                                .steps_executed = idx + 1,
                                .failed_step_index = idx,
                                .ack_received = true,
                                .term = shut.term,
                                .error_detail = if (res_frame == .truncated)
                                    "truncated_result_frame"
                                else
                                    "unexpected_eof_before_result",
                            };
                        }
                        return .{
                            .status = .crash,
                            .steps_executed = idx + 1,
                            .failed_step_index = idx,
                            .ack_received = true,
                            .term = shut.term,
                            .error_detail = "step_crash",
                        };
                    },
                }
            }

            // 3. Clean shutdown: close stdin, wait for stdout EOF under watchdog,
            //    stop/join watchdog, then reap child with child.wait(io).
            const shut = drainAndReap(&child, stdout_file, &watchdog, &watchdog_stopped, io, cfg.step_timeout_ms);
            const last_step_index: ?usize = if (steps.len > 0) steps.len - 1 else null;
            const had_steps = steps.len > 0;
            if (shut.timed_out) {
                if (digests.len > 0) allocator.free(digests);
                return .{
                    .status = .timeout,
                    .steps_executed = steps.len,
                    .failed_step_index = last_step_index,
                    .ack_received = had_steps,
                    .term = shut.term,
                    .error_detail = "shutdown_timeout",
                };
            }
            if (shut.wait_failed) {
                if (digests.len > 0) allocator.free(digests);
                return .{
                    .status = .protocol_error,
                    .steps_executed = steps.len,
                    .failed_step_index = last_step_index,
                    .ack_received = had_steps,
                    .error_detail = "wait_failed",
                };
            }
            if (shut.drain_io_error) {
                if (digests.len > 0) allocator.free(digests);
                return .{
                    .status = .protocol_error,
                    .steps_executed = steps.len,
                    .failed_step_index = last_step_index,
                    .ack_received = had_steps,
                    .term = shut.term,
                    .error_detail = "shutdown_drain_io_error",
                };
            }
            if (shut.term) |t| {
                if (!t.success()) {
                    if (digests.len > 0) allocator.free(digests);
                    return .{
                        .status = .crash,
                        .steps_executed = steps.len,
                        .failed_step_index = last_step_index,
                        .ack_received = had_steps,
                        .term = t,
                        .error_detail = "nonzero_exit_on_shutdown",
                    };
                }
            }
            if (shut.drained_bytes) {
                if (digests.len > 0) allocator.free(digests);
                return .{
                    .status = .protocol_error,
                    .steps_executed = steps.len,
                    .failed_step_index = last_step_index,
                    .ack_received = had_steps,
                    .term = shut.term,
                    .error_detail = "unexpected_trailing_stdout",
                };
            }

            return .{
                .status = .passed,
                .steps_executed = steps.len,
                .term = shut.term,
                .digests = digests,
            };
        }

        /// Replays `steps` against two independent `SBPP` child binaries and
        /// compares both execution status and per-step `(outcome, observable_digest)`.
        pub fn compareChildren(
            io: std.Io,
            allocator: std.mem.Allocator,
            steps: []const Step,
            ref_cfg: ChildConfig,
            cand_cfg: ChildConfig,
        ) error{OutOfMemory}!CrossBinaryResult {
            var ref_res = try runTrace(io, allocator, steps, ref_cfg, true);
            errdefer ref_res.deinit(allocator);
            var cand_res = try runTrace(io, allocator, steps, cand_cfg, true);
            errdefer cand_res.deinit(allocator);

            if (ref_res.status != .passed) {
                return .{
                    .status = .ref_failed,
                    .failed_step_index = ref_res.failed_step_index,
                    .ref_result = ref_res,
                    .cand_result = cand_res,
                };
            }
            if (cand_res.status != .passed) {
                return .{
                    .status = .cand_failed,
                    .failed_step_index = cand_res.failed_step_index,
                    .ref_result = ref_res,
                    .cand_result = cand_res,
                };
            }

            for (ref_res.digests, cand_res.digests, 0..) |rd, cd, idx| {
                if (rd.outcome != cd.outcome) {
                    return .{
                        .status = .outcome_mismatch,
                        .failed_step_index = idx,
                        .ref_result = ref_res,
                        .cand_result = cand_res,
                        .ref_digest = rd,
                        .cand_digest = cd,
                    };
                }
                if (rd.observable_digest != cd.observable_digest) {
                    return .{
                        .status = .digest_mismatch,
                        .failed_step_index = idx,
                        .ref_result = ref_res,
                        .cand_result = cand_res,
                        .ref_digest = rd,
                        .cand_digest = cd,
                    };
                }
            }

            return .{
                .status = .passed,
                .ref_result = ref_res,
                .cand_result = cand_res,
            };
        }

        const SingleChildShrinkCtx = struct {
            io: std.Io,
            allocator: std.mem.Allocator,
            cfg: ChildConfig,
        };

        fn singleChildOracle(ctx: SingleChildShrinkCtx, steps: []const Step) error{OutOfMemory}!?shrink.FailureSignature {
            var res = try runTrace(ctx.io, ctx.allocator, steps, ctx.cfg, false);
            defer res.deinit(ctx.allocator);
            return res.signature();
        }

        /// Signature-locked shrinking for an out-of-process `SBPP` child
        /// failure (crash, timeout, startup_error, or invariant_fail).
        pub fn shrinkChildFailure(
            io: std.Io,
            allocator: std.mem.Allocator,
            original_steps: []const Step,
            expected_signature: ?shrink.FailureSignature,
            cfg: ChildConfig,
            shrink_config: shrink.ShrinkConfig,
        ) anyerror!shrink.ShrinkResult(Action) {
            return shrink.shrinkTrace(
                Action,
                allocator,
                original_steps,
                expected_signature,
                shrink_config,
                SingleChildShrinkCtx{ .io = io, .allocator = allocator, .cfg = cfg },
                singleChildOracle,
            );
        }

        const CrossBinaryShrinkCtx = struct {
            io: std.Io,
            allocator: std.mem.Allocator,
            ref_cfg: ChildConfig,
            cand_cfg: ChildConfig,
        };

        fn crossBinaryOracle(ctx: CrossBinaryShrinkCtx, steps: []const Step) error{OutOfMemory}!?shrink.FailureSignature {
            var res = try compareChildren(ctx.io, ctx.allocator, steps, ctx.ref_cfg, ctx.cand_cfg);
            defer res.deinit(ctx.allocator);
            return res.signature();
        }

        /// Signature-locked shrinking for cross-binary `SBPP` differential
        /// failures (`digest_mismatch`, `outcome_mismatch`, or child crashes)
        /// using `CrossBinaryResult.signature()`.
        ///
        /// When multiple steps in a trace can trigger `.digest_mismatch` and
        /// shrinking must stay locked onto a specific regression, use
        /// `shrinkCrossBinaryFailureWithClassifier` (for example with
        /// `behavioralClassifier`).
        pub fn shrinkCrossBinaryFailure(
            io: std.Io,
            allocator: std.mem.Allocator,
            original_steps: []const Step,
            expected_signature: ?shrink.FailureSignature,
            ref_cfg: ChildConfig,
            cand_cfg: ChildConfig,
            shrink_config: shrink.ShrinkConfig,
        ) anyerror!shrink.ShrinkResult(Action) {
            return shrink.shrinkTrace(
                Action,
                allocator,
                original_steps,
                expected_signature,
                shrink_config,
                CrossBinaryShrinkCtx{
                    .io = io,
                    .allocator = allocator,
                    .ref_cfg = ref_cfg,
                    .cand_cfg = cand_cfg,
                },
                crossBinaryOracle,
            );
        }

        fn CrossBinaryClassifiedShrinkCtx(comptime ClassifierCtx: type) type {
            return struct {
                io: std.Io,
                allocator: std.mem.Allocator,
                ref_cfg: ChildConfig,
                cand_cfg: ChildConfig,
                classifier_ctx: ClassifierCtx,
            };
        }

        /// Ready-to-pass 2-argument behavioral classifier for
        /// `shrinkCrossBinaryFailureWithClassifier`, delegating directly to
        /// `CrossBinaryResult.behavioralSignature(Action, steps)`.
        pub fn behavioralClassifier(
            steps: []const Step,
            result: *const CrossBinaryResult,
        ) ?shrink.FailureSignature {
            return result.behavioralSignature(Action, steps);
        }

        fn invokeClassifier(
            comptime ClassifierCtx: type,
            comptime classifier: anytype,
            ctx: ClassifierCtx,
            steps: []const Step,
            result: *const CrossBinaryResult,
        ) anyerror!?shrink.FailureSignature {
            const fn_info = switch (@typeInfo(@TypeOf(classifier))) {
                .@"fn" => |f| f,
                .pointer => |ptr| switch (@typeInfo(ptr.child)) {
                    .@"fn" => |f| f,
                    else => @compileError("diff: classifier must be a function or function pointer"),
                },
                else => @compileError("diff: classifier must be a function or function pointer"),
            };
            const raw = if (fn_info.param_types.len == 2)
                classifier(steps, result)
            else if (fn_info.param_types.len == 3)
                classifier(ctx, steps, result)
            else
                @compileError("diff: classifier must accept (steps, result) or (ctx, steps, result)");

            return switch (@typeInfo(@TypeOf(raw))) {
                .error_union => try raw,
                else => raw,
            };
        }

        /// Signature-locked shrinking for cross-binary `SBPP` differential
        /// failures with a caller-supplied behavioral classifier.
        ///
        /// `classifier` must be a function (or comptime function pointer)
        /// accepting either `(steps: []const Step, result: *const CrossBinaryResult)`
        /// or `(classifier_ctx, steps: []const Step, result: *const CrossBinaryResult)`
        /// and returning `?shrink.FailureSignature` (or an error union of it).
        /// Any non-static string slices inside the returned `FailureSignature`
        /// must point into immutable/interned storage behind a pointer or slice
        /// in `classifier_ctx` that outlives the entire
        /// `shrinkCrossBinaryFailureWithClassifier` call and is not overwritten
        /// by subsequent classifier invocations (never return slices into a
        /// by-value `classifier_ctx` local copy). Returning `null` treats the
        /// candidate trace as not reproducing the target failure.
        pub fn shrinkCrossBinaryFailureWithClassifier(
            io: std.Io,
            allocator: std.mem.Allocator,
            original_steps: []const Step,
            expected_signature: ?shrink.FailureSignature,
            ref_cfg: ChildConfig,
            cand_cfg: ChildConfig,
            shrink_config: shrink.ShrinkConfig,
            classifier_ctx: anytype,
            comptime classifier: anytype,
        ) anyerror!shrink.ShrinkResult(Action) {
            const ClassifierCtx = @TypeOf(classifier_ctx);
            const Ctx = CrossBinaryClassifiedShrinkCtx(ClassifierCtx);
            const Oracle = struct {
                fn run(ctx: Ctx, steps: []const Step) anyerror!?shrink.FailureSignature {
                    var res = try compareChildren(ctx.io, ctx.allocator, steps, ctx.ref_cfg, ctx.cand_cfg);
                    defer res.deinit(ctx.allocator);
                    return try invokeClassifier(ClassifierCtx, classifier, ctx.classifier_ctx, steps, &res);
                }
            };
            return shrink.shrinkTrace(
                Action,
                allocator,
                original_steps,
                expected_signature,
                shrink_config,
                Ctx{
                    .io = io,
                    .allocator = allocator,
                    .ref_cfg = ref_cfg,
                    .cand_cfg = cand_cfg,
                    .classifier_ctx = classifier_ctx,
                },
                Oracle.run,
            );
        }
    };
}

test "ulpDistanceF32 and ulpDistanceF64 handle signed zeros, subnormals, infinities, and NaN" {
    try std.testing.expectEqual(@as(?u32, 0), ulpDistanceF32(-0.0, 0.0));
    try std.testing.expectEqual(@as(?u64, 0), ulpDistanceF64(-0.0, 0.0));

    const one_f32: f32 = 1.0;
    const next_f32: f32 = @bitCast(@as(u32, @bitCast(one_f32)) + 1);
    const next2_f32: f32 = @bitCast(@as(u32, @bitCast(one_f32)) + 2);
    try std.testing.expectEqual(@as(?u32, 1), ulpDistanceF32(one_f32, next_f32));
    try std.testing.expectEqual(@as(?u32, 2), ulpDistanceF32(one_f32, next2_f32));

    const min_sub_f32: f32 = @bitCast(@as(u32, 1));
    const neg_sub_f32: f32 = @bitCast(@as(u32, 0x8000_0001));
    try std.testing.expectEqual(@as(?u32, 2), ulpDistanceF32(neg_sub_f32, min_sub_f32));

    const pos_inf_f32 = std.math.inf(f32);
    const neg_inf_f32 = -std.math.inf(f32);
    try std.testing.expectEqual(@as(?u32, 0), ulpDistanceF32(pos_inf_f32, pos_inf_f32));
    try std.testing.expectEqual(@as(?u32, null), ulpDistanceF32(pos_inf_f32, neg_inf_f32));
    try std.testing.expectEqual(@as(?u32, null), ulpDistanceF32(pos_inf_f32, 1.0));
    try std.testing.expectEqual(@as(?u32, null), ulpDistanceF32(std.math.nan(f32), 1.0));

    const one_f64: f64 = 1.0;
    const next3_f64: f64 = @bitCast(@as(u64, @bitCast(one_f64)) + 3);
    try std.testing.expectEqual(@as(?u64, 3), ulpDistanceF64(one_f64, next3_f64));
    try std.testing.expectEqual(@as(?u64, null), ulpDistanceF64(std.math.nan(f64), std.math.nan(f64)));
}

test "DifferentialOracle, compareSlices, and valuesMatch honor bit_exact, ULP, canonicalView, packed structs, and unions" {
    const Sample = struct {
        id: u32,
        weight: f32,
    };

    const ref_fn = struct {
        fn run(x: u32) Sample {
            return .{ .id = x, .weight = @floatFromInt(x) };
        }
    }.run;

    const cand_1ulp_fn = struct {
        fn run(x: u32) Sample {
            const base: f32 = @floatFromInt(x);
            const bumped: f32 = if (x == 5) @bitCast(@as(u32, @bitCast(base)) + 1) else base;
            return .{ .id = x, .weight = bumped };
        }
    }.run;

    const Oracle = DifferentialOracle(u32, Sample);
    const inputs = [_]u32{ 1, 2, 3, 4, 5, 6 };

    const exact_res = Oracle.compareBatch(&inputs, ref_fn, cand_1ulp_fn, .bit_exact);
    try std.testing.expect(!exact_res.passed);
    try std.testing.expectEqual(@as(usize, 4), exact_res.failure.?.index);

    const ulp_res = Oracle.compareBatch(&inputs, ref_fn, cand_1ulp_fn, .{ .ulp = .{ .max_ulps = 1 } });
    try std.testing.expect(ulp_res.passed);
    try std.testing.expectEqual(@as(u64, 1), ulp_res.max_ulp_observed);

    // Signed zero handling
    try std.testing.expect(!valuesMatch(f32, -0.0, 0.0, .bit_exact));
    try std.testing.expect(valuesMatch(f32, -0.0, 0.0, .{ .ulp = .{ .max_ulps = 0, .signed_zero_equal = true } }));
    try std.testing.expect(!valuesMatch(f32, -0.0, 0.0, .{ .ulp = .{ .max_ulps = 0, .signed_zero_equal = false } }));

    // canonicalView respects ULP tolerance
    const Viewed = struct {
        raw: f32,
        scratch: u32,
        pub fn canonicalView(self: *const @This()) f32 {
            return self.raw;
        }
    };
    const v1: Viewed = .{ .raw = 1.0, .scratch = 10 };
    const v2: Viewed = .{ .raw = @bitCast(@as(u32, @bitCast(@as(f32, 1.0))) + 1), .scratch = 99 };
    try std.testing.expect(!valuesMatch(Viewed, v1, v2, .bit_exact));
    try std.testing.expect(valuesMatch(Viewed, v1, v2, .{ .ulp = .{ .max_ulps = 1 } }));

    // Packed struct, optional, and tagged union
    const Packed = packed struct { flag: bool, val: u7 };
    try std.testing.expect(valuesMatch(Packed, .{ .flag = true, .val = 5 }, .{ .flag = true, .val = 5 }, .bit_exact));
    try std.testing.expect(!valuesMatch(Packed, .{ .flag = true, .val = 5 }, .{ .flag = false, .val = 5 }, .bit_exact));

    const Tagged = union(enum) { none, f: f32 };
    const t1: Tagged = .{ .f = 1.0 };
    const t2: Tagged = .{ .f = @bitCast(@as(u32, @bitCast(@as(f32, 1.0))) + 1) };
    try std.testing.expect(valuesMatch(?Tagged, t1, t2, .{ .ulp = .{ .max_ulps = 1 } }));
    try std.testing.expect(!valuesMatch(?Tagged, t1, null, .{ .ulp = .{ .max_ulps = 1 } }));

    // Slice comparison
    const a = [_]f32{ 0.5, 1.0, 2.0 };
    const b = [_]f32{ 0.5, @bitCast(@as(u32, @bitCast(@as(f32, 1.0))) + 2), 2.0 };
    const s_fail = compareSlices(f32, &a, &b, .{ .ulp = .{ .max_ulps = 1 } });
    try std.testing.expect(!s_fail.passed);
    try std.testing.expectEqual(@as(?usize, 1), s_fail.mismatch_index);
    try std.testing.expectEqual(@as(u64, 2), s_fail.max_ulp_observed);

    const s_ok = compareSlices(f32, &a, &b, .{ .ulp = .{ .max_ulps = 2 } });
    try std.testing.expect(s_ok.passed);
    try std.testing.expectEqual(@as(u64, 2), s_ok.max_ulp_observed);
}

test "SBPP HELLO validation and CrossBinaryResult signature separation" {
    const good = encodeHelloPayload(0x1234_5678_9abc_def0);
    try std.testing.expectEqual(@as(?[]const u8, null), validateHelloPayload(&good, 0x1234_5678_9abc_def0));
    try std.testing.expectEqualStrings("schema_hash_mismatch", validateHelloPayload(&good, 0xdead_beef).?);

    var bad_magic = good;
    bad_magic[0] = 'X';
    try std.testing.expectEqualStrings("bad_hello_magic", validateHelloPayload(&bad_magic, 0x1234_5678_9abc_def0).?);

    var bad_ver = good;
    std.mem.writeInt(u16, bad_ver[4..6], 99, .little);
    try std.testing.expectEqualStrings("unsupported_protocol_version", validateHelloPayload(&bad_ver, 0x1234_5678_9abc_def0).?);

    try std.testing.expectEqualStrings("invalid_hello_length", validateHelloPayload(good[0..8], 0x1234_5678_9abc_def0).?);

    // ref_failed vs cand_failed produce distinct FailureSignatures (model vs sut origin).
    const crash_res: ChildRunResult = .{
        .status = .crash,
        .ack_received = true,
        .error_detail = "step_crash",
    };
    const ok_res: ChildRunResult = .{ .status = .passed };
    const ref_fail: CrossBinaryResult = .{ .status = .ref_failed, .ref_result = crash_res, .cand_result = ok_res };
    const cand_fail: CrossBinaryResult = .{ .status = .cand_failed, .ref_result = ok_res, .cand_result = crash_res };
    try std.testing.expect(!ref_fail.signature().?.eql(cand_fail.signature().?));

    // outcome_mismatch distinguishes direction (ok vs expected_err).
    const om_a: CrossBinaryResult = .{
        .status = .outcome_mismatch,
        .ref_result = ok_res,
        .cand_result = ok_res,
        .ref_digest = .{ .outcome = .ok, .observable_digest = 1 },
        .cand_digest = .{ .outcome = .expected_err, .observable_digest = 1 },
    };
    const om_b: CrossBinaryResult = .{
        .status = .outcome_mismatch,
        .ref_result = ok_res,
        .cand_result = ok_res,
        .ref_digest = .{ .outcome = .expected_err, .observable_digest = 1 },
        .cand_digest = .{ .outcome = .ok, .observable_digest = 1 },
    };
    try std.testing.expect(!om_a.signature().?.eql(om_b.signature().?));
}

test "diff: compareSlices checks shared prefix before reporting length_mismatch" {
    const a = [_]u32{ 1, 2 };
    const b = [_]u32{ 9, 2, 3 };
    const r1 = compareSlices(u32, &a, &b, .bit_exact);
    try std.testing.expect(!r1.passed);
    try std.testing.expect(r1.length_mismatch);
    try std.testing.expectEqual(@as(?usize, 0), r1.mismatch_index);
    try std.testing.expectEqual(@as(usize, 1), r1.compared_count);
    try std.testing.expectEqual(@as(?u32, 1), r1.reference);
    try std.testing.expectEqual(@as(?u32, 9), r1.candidate);

    const c = [_]u32{ 1, 2, 3 };
    const r2 = compareSlices(u32, &a, &c, .bit_exact);
    try std.testing.expect(!r2.passed);
    try std.testing.expect(r2.length_mismatch);
    try std.testing.expectEqual(@as(?usize, 2), r2.mismatch_index);
    try std.testing.expectEqual(@as(usize, 2), r2.compared_count);
    try std.testing.expectEqual(@as(?u32, null), r2.reference);
}

test "diff: CrossBinaryResult.signature preserves runner origin on host/protocol errors" {
    const runner_res: ChildRunResult = .{
        .status = .protocol_error,
        .error_detail = "frame_too_large",
    };
    const ok_res: ChildRunResult = .{ .status = .passed };
    const ref_runner: CrossBinaryResult = .{
        .status = .ref_failed,
        .ref_result = runner_res,
        .cand_result = ok_res,
    };
    const cand_runner: CrossBinaryResult = .{
        .status = .cand_failed,
        .ref_result = ok_res,
        .cand_result = runner_res,
    };
    try std.testing.expectEqual(shrink.FailureOrigin.runner, ref_runner.signature().?.origin);
    try std.testing.expectEqual(shrink.FailureOrigin.runner, cand_runner.signature().?.origin);

    const crash_res: ChildRunResult = .{
        .status = .crash,
        .ack_received = true,
        .error_detail = "step_crash",
    };
    const ref_crash: CrossBinaryResult = .{
        .status = .ref_failed,
        .ref_result = crash_res,
        .cand_result = ok_res,
    };
    const cand_crash: CrossBinaryResult = .{
        .status = .cand_failed,
        .ref_result = ok_res,
        .cand_result = crash_res,
    };
    try std.testing.expectEqual(shrink.FailureOrigin.model, ref_crash.signature().?.origin);
    try std.testing.expectEqual(shrink.FailureOrigin.sut, cand_crash.signature().?.origin);
}

test "diff: readFixedFrameDeadline rejects mismatched header before reading payload" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Write only a 5-byte header claiming an ACK_START frame with a bogus 4096-byte payload
    // and zero payload bytes following. readFixedFrameDeadline must reject on header alone.
    {
        var f = try tmp.dir.createFile(io, "bad_len.bin", .{});
        defer f.close(io);
        var hdr: [frame_header_bytes]u8 = undefined;
        hdr[0] = @backingInt(FrameType.ack_start);
        std.mem.writeInt(u32, hdr[1..5], 4096, .little);
        try f.writeStreamingAll(io, &hdr);
    }
    {
        var f = try tmp.dir.openFile(io, "bad_len.bin", .{});
        defer f.close(io);
        var out: [ack_start_payload_bytes]u8 = undefined;
        const st = readFixedFrameOptDeadline(f, io, .ack_start, ack_start_payload_bytes, &out, null);
        try std.testing.expectEqual(ReadFixedFrameStatus.unexpected_payload_len, st);
    }

    // Write only a 5-byte header with wrong frame type (.step_result when .ack_start expected).
    {
        var f = try tmp.dir.createFile(io, "bad_type.bin", .{});
        defer f.close(io);
        var hdr: [frame_header_bytes]u8 = undefined;
        hdr[0] = @backingInt(FrameType.step_result);
        std.mem.writeInt(u32, hdr[1..5], step_result_payload_bytes, .little);
        try f.writeStreamingAll(io, &hdr);
    }
    {
        var f = try tmp.dir.openFile(io, "bad_type.bin", .{});
        defer f.close(io);
        var out: [ack_start_payload_bytes]u8 = undefined;
        const st = readFixedFrameOptDeadline(f, io, .ack_start, ack_start_payload_bytes, &out, null);
        try std.testing.expectEqual(ReadFixedFrameStatus.unexpected_frame_type, st);
    }
}

test "diff: crashTermErrorCode distinguishes exit codes and handles unnamed signals without panic" {
    const exit7: ChildRunResult = .{
        .status = .crash,
        .ack_received = true,
        .term = .{ .exited = 7 },
        .error_detail = "step_crash",
    };
    const exit9: ChildRunResult = .{
        .status = .crash,
        .ack_received = true,
        .term = .{ .exited = 9 },
        .error_detail = "step_crash",
    };
    try std.testing.expectEqualStrings("exit_7", exit7.signature().?.error_code);
    try std.testing.expectEqualStrings("exit_9", exit9.signature().?.error_code);
    try std.testing.expect(!exit7.signature().?.eql(exit9.signature().?));

    const rt_sig: std.posix.SIG = @fromBackingInt(@intCast(60));
    const rt_res: ChildRunResult = .{
        .status = .crash,
        .ack_received = true,
        .term = .{ .signal = rt_sig },
        .error_detail = "step_crash",
    };
    try std.testing.expectEqualStrings("sig_60", rt_res.signature().?.error_code);
}

test "diff: CrossBinaryResult.signature keeps runner origin and isolates ref vs cand sides" {
    const ref_proto: CrossBinaryResult = .{
        .status = .ref_failed,
        .ref_result = .{ .status = .protocol_error, .error_detail = "unexpected_trailing_stdout" },
        .cand_result = .{ .status = .passed },
    };
    const cand_proto: CrossBinaryResult = .{
        .status = .cand_failed,
        .ref_result = .{ .status = .passed },
        .cand_result = .{ .status = .protocol_error, .error_detail = "unexpected_trailing_stdout" },
    };
    const ref_sig = ref_proto.signature().?;
    const cand_sig = cand_proto.signature().?;
    try std.testing.expectEqual(shrink.FailureOrigin.runner, ref_sig.origin);
    try std.testing.expectEqual(shrink.FailureOrigin.runner, cand_sig.origin);
    try std.testing.expect(!ref_sig.eql(cand_sig));
    try std.testing.expectEqualStrings("ref_runner_protocol_error", ref_sig.failed_invariant_id);
    try std.testing.expectEqualStrings("cand_runner_protocol_error", cand_sig.failed_invariant_id);

    // Host startup errors keep .runner origin and distinct side tags; child handshake errors map to .model / .sut.
    const ref_host_start: CrossBinaryResult = .{
        .status = .ref_failed,
        .ref_result = .{ .status = .startup_error, .error_detail = "spawn_failed" },
        .cand_result = .{ .status = .passed },
    };
    const cand_host_start: CrossBinaryResult = .{
        .status = .cand_failed,
        .ref_result = .{ .status = .passed },
        .cand_result = .{ .status = .startup_error, .error_detail = "spawn_failed" },
    };
    try std.testing.expectEqual(shrink.FailureOrigin.runner, ref_host_start.signature().?.origin);
    try std.testing.expectEqual(shrink.FailureOrigin.runner, cand_host_start.signature().?.origin);
    try std.testing.expect(!ref_host_start.signature().?.eql(cand_host_start.signature().?));

    const ref_child_start: CrossBinaryResult = .{
        .status = .ref_failed,
        .ref_result = .{ .status = .startup_error, .error_detail = "bad_hello_magic" },
        .cand_result = .{ .status = .passed },
    };
    try std.testing.expectEqual(shrink.FailureOrigin.model, ref_child_start.signature().?.origin);

    // Wide nonzero Windows exit code (e.g. 256) preserved in .unknown is never collapsed to fallback.
    try std.testing.expectEqualStrings("exit_nonzero_wide", crashTermErrorCode(.{ .unknown = 256 }, "step_crash"));

    // Distinct wide Windows crash codes (e.g. 0xC0000005 vs 0xC00000FD, or 256 vs 257)
    // must produce unequal FailureSignatures so shrinking cannot collapse different crashes.
    const sig_av = (ChildRunResult{
        .status = .crash,
        .ack_received = true,
        .term = .{ .unknown = 0xC0000005 },
        .error_detail = "step_crash",
    }).signature().?;
    const sig_so = (ChildRunResult{
        .status = .crash,
        .ack_received = true,
        .term = .{ .unknown = 0xC00000FD },
        .error_detail = "step_crash",
    }).signature().?;
    const sig_256 = (ChildRunResult{
        .status = .crash,
        .ack_received = true,
        .term = .{ .unknown = 256 },
        .error_detail = "step_crash",
    }).signature().?;
    const sig_257 = (ChildRunResult{
        .status = .crash,
        .ack_received = true,
        .term = .{ .unknown = 257 },
        .error_detail = "step_crash",
    }).signature().?;

    try std.testing.expect(!sig_av.eql(sig_so));
    try std.testing.expect(!sig_256.eql(sig_257));
    try std.testing.expectEqual(@as(?u32, 0xC0000005), sig_av.exit_code);
    try std.testing.expectEqual(@as(?u32, 0xC00000FD), sig_so.exit_code);
    var duped = try sig_av.dupe(std.testing.allocator);
    defer duped.deinitOwned(std.testing.allocator);
    try std.testing.expect(sig_av.eql(duped));
    try std.testing.expect(!duped.eql(sig_so));
}

test "diff: Linux failed bare-name launch reaps child and closes pipes" {
    if (builtin.os.tag != .linux) return;
    const Action = union(enum) { noop: void };
    const Driver = SbppDriver(Action);
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const countOpenFds = struct {
        fn f(io_ctx: std.Io) !usize {
            var dir = std.Io.Dir.openDirAbsolute(io_ctx, "/proc/self/fd", .{ .iterate = true }) catch |err| switch (err) {
                error.FileNotFound, error.AccessDenied => return error.SkipZigTest,
                else => return err,
            };
            defer dir.close(io_ctx);
            var it = dir.iterate();
            var count: usize = 0;
            while (try it.next(io_ctx)) |_| count += 1;
            return count;
        }
    }.f;

    const fds_before = try countOpenFds(io);
    const cfg: ChildConfig = .{
        .argv = &.{"sinebar_nonexistent_bare_binary_xyz_99999"},
        .startup_timeout_ms = 500,
        .step_timeout_ms = 500,
    };
    for (0..4) |_| {
        var res = try Driver.runTrace(io, allocator, &.{}, cfg, false);
        defer res.deinit(allocator);
        try std.testing.expectEqual(RunStatus.startup_error, res.status);
        try std.testing.expectEqualStrings("spawn_failed", res.error_detail);
        try std.testing.expectEqual(shrink.FailureOrigin.runner, res.signature().?.origin);
    }

    // No waitable zombie child left behind and no FD growth.
    var status: i32 = 0;
    const wrc = std.os.linux.waitpid(-1, &status, std.posix.W.NOHANG);
    try std.testing.expect(std.os.linux.errno(wrc) == .CHILD or wrc == 0);
    const fds_after = try countOpenFds(io);
    try std.testing.expectEqual(fds_before, fds_after);
}

test "diff: runTrace handles std.math.maxInt(u64) startup_timeout_ms without overflow" {
    const Action = union(enum) { noop: void };
    const Driver = SbppDriver(Action);
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const cfg: ChildConfig = .{
        .argv = &.{"sinebar_nonexistent_max_timeout_binary_xyz"},
        .startup_timeout_ms = std.math.maxInt(u64),
        .step_timeout_ms = std.math.maxInt(u64),
    };
    var res = try Driver.runTrace(io, allocator, &.{}, cfg, false);
    defer res.deinit(allocator);
    try std.testing.expectEqual(RunStatus.startup_error, res.status);
    try std.testing.expectEqualStrings("spawn_failed", res.error_detail);
}

test "diff: CrossBinaryResult.behavioralSignature separates digest mismatches by action tag" {
    const Action = union(enum) {
        noop: void,
        bug_a: u8,
        bug_b: u8,
    };
    const Step = trace.TraceStep(Action);
    const steps = [_]Step{
        .{ .action = .{ .bug_a = 1 } },
        .{ .action = .noop },
        .{ .action = .{ .bug_b = 2 } },
    };

    const ok_digest: StepDigest = .{ .outcome = .ok, .observable_digest = 1 };
    const bad_digest: StepDigest = .{ .outcome = .ok, .observable_digest = 2 };

    const mismatch_a: CrossBinaryResult = .{
        .status = .digest_mismatch,
        .failed_step_index = 0,
        .ref_result = .{ .status = .passed },
        .cand_result = .{ .status = .passed },
        .ref_digest = ok_digest,
        .cand_digest = bad_digest,
    };
    const mismatch_b: CrossBinaryResult = .{
        .status = .digest_mismatch,
        .failed_step_index = 2,
        .ref_result = .{ .status = .passed },
        .cand_result = .{ .status = .passed },
        .ref_digest = ok_digest,
        .cand_digest = bad_digest,
    };

    // Generic signature collapses both digest mismatches together.
    try std.testing.expect(mismatch_a.signature().?.eql(mismatch_b.signature().?));

    // behavioralSignature preserves the failing action tag and prevents collapse.
    const sig_a = mismatch_a.behavioralSignature(Action, &steps).?;
    const sig_b = mismatch_b.behavioralSignature(Action, &steps).?;
    try std.testing.expect(!sig_a.eql(sig_b));
    try std.testing.expectEqualStrings("bug_a", sig_a.failed_invariant_id);
    try std.testing.expectEqualStrings("bug_b", sig_b.failed_invariant_id);
    try std.testing.expectEqualStrings("ok", sig_a.expected_error_code);
    try std.testing.expectEqualStrings("ok", sig_a.error_code);

    // Out-of-bounds or missing step index falls back safely to sbpp_digest_mismatch.
    const oob_mismatch: CrossBinaryResult = .{
        .status = .digest_mismatch,
        .failed_step_index = 99,
        .ref_result = .{ .status = .passed },
        .cand_result = .{ .status = .passed },
        .ref_digest = ok_digest,
        .cand_digest = bad_digest,
    };
    try std.testing.expectEqualStrings(
        "sbpp_digest_mismatch",
        oob_mismatch.behavioralSignature(Action, &steps).?.failed_invariant_id,
    );

    // Passed results still return null.
    const passed: CrossBinaryResult = .{
        .status = .passed,
        .ref_result = .{ .status = .passed },
        .cand_result = .{ .status = .passed },
    };
    try std.testing.expectEqual(@as(?shrink.FailureSignature, null), passed.behavioralSignature(Action, &steps));

    // Demonstrate signature-locked shrinking using behavioralSignature on a multi-bug trace:
    // bug_b only fails when preceded by noop, while bug_a fails standalone.
    // Locking on bug_b's behavioralSignature must not collapse to bug_a.
    const MockOracle = struct {
        fn run(_: void, cand_steps: []const Step) ?shrink.FailureSignature {
            var saw_noop = false;
            for (cand_steps, 0..) |st, idx| {
                switch (st.action) {
                    .noop => saw_noop = true,
                    .bug_a => {
                        const res: CrossBinaryResult = .{
                            .status = .digest_mismatch,
                            .failed_step_index = idx,
                            .ref_result = .{ .status = .passed },
                            .cand_result = .{ .status = .passed },
                            .ref_digest = .{ .outcome = .ok, .observable_digest = 1 },
                            .cand_digest = .{ .outcome = .ok, .observable_digest = 2 },
                        };
                        return res.behavioralSignature(Action, cand_steps);
                    },
                    .bug_b => {
                        if (saw_noop) {
                            const res: CrossBinaryResult = .{
                                .status = .digest_mismatch,
                                .failed_step_index = idx,
                                .ref_result = .{ .status = .passed },
                                .cand_result = .{ .status = .passed },
                                .ref_digest = .{ .outcome = .ok, .observable_digest = 3 },
                                .cand_digest = .{ .outcome = .ok, .observable_digest = 4 },
                            };
                            return res.behavioralSignature(Action, cand_steps);
                        }
                    },
                }
            }
            return null;
        }
    };

    const multi_bug_trace = [_]Step{
        .{ .action = .noop },
        .{ .action = .{ .bug_b = 7 } },
        .{ .action = .{ .bug_a = 9 } },
    };
    const target_sig: shrink.FailureSignature = .{
        .failure_kind = .digest_mismatch,
        .origin = .sut,
        .failed_invariant_id = "bug_b",
        .expected_error_code = "ok",
        .error_code = "ok",
    };
    var shrunk = try shrink.shrinkTrace(
        Action,
        std.testing.allocator,
        &multi_bug_trace,
        target_sig,
        .{ .max_evals = 256 },
        {},
        MockOracle.run,
    );
    defer shrunk.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), shrunk.steps.len);
    try std.testing.expectEqual(std.meta.Tag(Action).noop, std.meta.activeTag(shrunk.steps[0].action));
    try std.testing.expectEqual(std.meta.Tag(Action).bug_b, std.meta.activeTag(shrunk.steps[1].action));
    try std.testing.expectEqualStrings("bug_b", shrunk.signature.failed_invariant_id);
}

test "diff: shrinkCrossBinaryFailureWithClassifier supports 2-arg, 3-arg, null, and signature lock" {
    const Action = union(enum) { noop: void, ping: u8 };
    const Driver = SbppDriver(Action);
    const Step = Driver.Step;
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const bad_cfg: ChildConfig = .{
        .argv = &.{"sinebar_nonexistent_classifier_test_binary_xyz"},
        .startup_timeout_ms = 500,
        .step_timeout_ms = 500,
    };
    const steps = [_]Step{
        .{ .action = .noop },
        .{ .action = .{ .ping = 5 } },
    };

    // 1. 2-arg classifier locking onto a custom behavioral signature.
    const twoArgClassifier = struct {
        fn classify(_: []const Step, res: *const CrossBinaryResult) ?shrink.FailureSignature {
            if (res.status == .passed) return null;
            return .{
                .failure_kind = .startup_error,
                .origin = .runner,
                .failed_invariant_id = "custom_behavioral_sig",
                .error_code = res.ref_result.error_detail,
            };
        }
    }.classify;

    const expected: shrink.FailureSignature = .{
        .failure_kind = .startup_error,
        .origin = .runner,
        .failed_invariant_id = "custom_behavioral_sig",
        .error_code = "spawn_failed",
    };
    var shrunk = try Driver.shrinkCrossBinaryFailureWithClassifier(
        io,
        allocator,
        &steps,
        expected,
        bad_cfg,
        bad_cfg,
        .{ .max_evals = 8 },
        {},
        twoArgClassifier,
    );
    defer shrunk.deinit(allocator);
    try std.testing.expectEqualStrings("custom_behavioral_sig", shrunk.signature.failed_invariant_id);
    try std.testing.expectEqual(@as(usize, 0), shrunk.steps.len);

    // 2. Mismatched expected_signature returns error.SignatureMismatch.
    const wrong_expected: shrink.FailureSignature = .{
        .failure_kind = .startup_error,
        .origin = .runner,
        .failed_invariant_id = "other_sig",
        .error_code = "spawn_failed",
    };
    try std.testing.expectError(
        error.SignatureMismatch,
        Driver.shrinkCrossBinaryFailureWithClassifier(
            io,
            allocator,
            &steps,
            wrong_expected,
            bad_cfg,
            bad_cfg,
            .{ .max_evals = 4 },
            {},
            twoArgClassifier,
        ),
    );

    // 3. 3-arg classifier with context returning null yields error.FailureNotReproduced.
    const Ctx = struct { accept: bool };
    const threeArgClassifier = struct {
        fn classify(ctx: Ctx, _: []const Step, res: *const CrossBinaryResult) error{OutOfMemory}!?shrink.FailureSignature {
            if (!ctx.accept) return null;
            return res.signature();
        }
    }.classify;

    try std.testing.expectError(
        error.FailureNotReproduced,
        Driver.shrinkCrossBinaryFailureWithClassifier(
            io,
            allocator,
            &steps,
            null,
            bad_cfg,
            bad_cfg,
            .{ .max_evals = 4 },
            Ctx{ .accept = false },
            threeArgClassifier,
        ),
    );

    // 4. Generic anytype classifier and comptime function pointer + Driver.behavioralClassifier.
    const genericClassifier = struct {
        fn classify(ctx: anytype, _: []const Step, res: *const CrossBinaryResult) ?shrink.FailureSignature {
            if (!ctx.accept) return null;
            return res.signature();
        }
    }.classify;
    try std.testing.expectError(
        error.FailureNotReproduced,
        Driver.shrinkCrossBinaryFailureWithClassifier(
            io,
            allocator,
            &steps,
            null,
            bad_cfg,
            bad_cfg,
            .{ .max_evals = 4 },
            Ctx{ .accept = false },
            genericClassifier,
        ),
    );

    const fn_ptr: *const fn ([]const Step, *const CrossBinaryResult) ?shrink.FailureSignature = &Driver.behavioralClassifier;
    var shrunk_ptr = try Driver.shrinkCrossBinaryFailureWithClassifier(
        io,
        allocator,
        &steps,
        null,
        bad_cfg,
        bad_cfg,
        .{ .max_evals = 4 },
        {},
        fn_ptr,
    );
    defer shrunk_ptr.deinit(allocator);
    try std.testing.expectEqualStrings("ref_runner_startup_error", shrunk_ptr.signature.failed_invariant_id);
}
