const std = @import("std");
const trace = @import("trace.zig");
const sbpp_wire = @import("sbpp_wire.zig");

pub const max_inline_path_len: usize = 64;
pub const max_tracked_applied_ops: usize = 64;

pub const CrashOpKind = enum(u8) {
    write = 0,
    truncate = 1,
    rename = 2,
    unlink = 3,
    create = 4,
    fsync = 5,
    dir_fsync = 6,
    metadata = 7,

    pub fn isBarrier(self: CrashOpKind) bool {
        return self == .fsync or self == .dir_fsync;
    }
};

pub const CrashOp = struct {
    seq: u64 = 0,
    epoch: u32 = 0,
    kind: CrashOpKind,
    target_id: u64 = 0,
    secondary_target_id: u64 = 0,
    offset: u64 = 0,
    length: u64 = 0,
    payload_offset: u32 = 0,
    payload_len: u32 = 0,
    path_len: u8 = 0,
    path_buf: [max_inline_path_len]u8 = @splat(0),
    secondary_path_len: u8 = 0,
    secondary_path_buf: [max_inline_path_len]u8 = @splat(0),
    path_truncated: bool = false,
    payload_truncated: bool = false,
    timestamp_mono_ns: u64 = 0,
    tag: u32 = 0,

    pub fn path(self: *const CrashOp) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    pub fn secondaryPath(self: *const CrashOp) []const u8 {
        return self.secondary_path_buf[0..self.secondary_path_len];
    }

    pub fn setPath(self: *CrashOp, value: []const u8) void {
        const copy_len = @min(value.len, max_inline_path_len);
        if (copy_len > 0) {
            @memcpy(self.path_buf[0..copy_len], value[0..copy_len]);
        }
        self.path_len = @intCast(copy_len);
        if (value.len > max_inline_path_len) {
            self.path_truncated = true;
        }
    }

    pub fn setSecondaryPath(self: *CrashOp, value: []const u8) void {
        const copy_len = @min(value.len, max_inline_path_len);
        if (copy_len > 0) {
            @memcpy(self.secondary_path_buf[0..copy_len], value[0..copy_len]);
        }
        self.secondary_path_len = @intCast(copy_len);
        if (value.len > max_inline_path_len) {
            self.path_truncated = true;
        }
    }
};

pub const CrashLog = struct {
    ops_buf: []CrashOp,
    ops_len: usize = 0,
    payload_buf: []u8,
    payload_len: usize = 0,
    owns_buffers: bool = false,
    next_seq: u64 = 0,
    current_epoch: u32 = 0,
    dropped_ops: u64 = 0,
    payload_bytes_truncated: u64 = 0,

    pub const RecordError = error{LogFull};

    pub fn initBuffer(ops_buf: []CrashOp, payload_buf: []u8) CrashLog {
        return .{
            .ops_buf = ops_buf,
            .payload_buf = payload_buf,
            .owns_buffers = false,
        };
    }

    pub fn initCapacity(
        allocator: std.mem.Allocator,
        max_ops: usize,
        max_payload_bytes: usize,
    ) std.mem.Allocator.Error!CrashLog {
        const ops_buf = try allocator.alloc(CrashOp, max_ops);
        errdefer allocator.free(ops_buf);
        const payload_buf = try allocator.alloc(u8, max_payload_bytes);
        return .{
            .ops_buf = ops_buf,
            .payload_buf = payload_buf,
            .owns_buffers = true,
        };
    }

    pub fn deinit(self: *CrashLog, allocator: std.mem.Allocator) void {
        if (self.owns_buffers) {
            allocator.free(self.ops_buf);
            allocator.free(self.payload_buf);
        }
        self.* = .{
            .ops_buf = &.{},
            .payload_buf = &.{},
        };
    }

    pub fn reset(self: *CrashLog) void {
        self.ops_len = 0;
        self.payload_len = 0;
        self.next_seq = 0;
        self.current_epoch = 0;
        self.dropped_ops = 0;
        self.payload_bytes_truncated = 0;
    }

    pub fn len(self: *const CrashLog) usize {
        return self.ops_len;
    }

    pub fn capacity(self: *const CrashLog) usize {
        return self.ops_buf.len;
    }

    pub fn items(self: *const CrashLog) []const CrashOp {
        return self.ops_buf[0..self.ops_len];
    }

    pub fn payloadOf(self: *const CrashLog, op: CrashOp) []const u8 {
        const start: usize = @intCast(op.payload_offset);
        const plen: usize = @intCast(op.payload_len);
        if (start > self.payload_len or plen > self.payload_len - start) {
            return &.{};
        }
        return self.payload_buf[start .. start + plen];
    }

    pub fn recordOp(self: *CrashLog, op_in: CrashOp, payload: []const u8) RecordError!void {
        if (self.ops_len >= self.ops_buf.len) {
            self.dropped_ops +|= 1;
            return error.LogFull;
        }
        var op = op_in;
        op.seq = self.next_seq;
        op.epoch = self.current_epoch;
        self.next_seq +|= 1;

        const avail = self.payload_buf.len - self.payload_len;
        const max_u32_payload = std.math.maxInt(u32);
        const can_store = @min(@min(payload.len, avail), max_u32_payload);
        if (can_store > 0 and self.payload_len <= max_u32_payload) {
            op.payload_offset = @intCast(self.payload_len);
            op.payload_len = @intCast(can_store);
            @memcpy(self.payload_buf[self.payload_len .. self.payload_len + can_store], payload[0..can_store]);
            self.payload_len += can_store;
        } else {
            op.payload_offset = 0;
            op.payload_len = 0;
        }
        if (payload.len > can_store) {
            op.payload_truncated = true;
            self.payload_bytes_truncated +|= @intCast(payload.len - can_store);
        }

        self.ops_buf[self.ops_len] = op;
        self.ops_len += 1;

        if (op.kind.isBarrier()) {
            self.current_epoch +|= 1;
        }
    }

    pub fn recordOpBestEffort(self: *CrashLog, op_in: CrashOp, payload: []const u8) void {
        self.recordOp(op_in, payload) catch {};
    }

    pub fn recordWrite(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        offset: u64,
        data: []const u8,
    ) RecordError!void {
        return self.recordWriteTagged(target_id, path, offset, data, 0);
    }

    pub fn recordWriteTagged(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        offset: u64,
        data: []const u8,
        tag: u32,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .write,
            .target_id = target_id,
            .offset = offset,
            .length = data.len,
            .tag = tag,
        };
        op.setPath(path);
        return self.recordOp(op, data);
    }

    pub fn recordTruncate(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        new_length: u64,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .truncate,
            .target_id = target_id,
            .length = new_length,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordRename(
        self: *CrashLog,
        old_target_id: u64,
        old_path: []const u8,
        new_target_id: u64,
        new_path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .rename,
            .target_id = old_target_id,
            .secondary_target_id = new_target_id,
        };
        op.setPath(old_path);
        op.setSecondaryPath(new_path);
        return self.recordOp(op, &.{});
    }

    pub fn recordUnlink(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .unlink,
            .target_id = target_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordCreate(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .create,
            .target_id = target_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordFsync(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .fsync,
            .target_id = target_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordDirFsync(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .dir_fsync,
            .target_id = target_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordMetadata(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        tag: u32,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .metadata,
            .target_id = target_id,
            .tag = tag,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }
};

pub const CrashOracleStatus = enum {
    passed,
    failed,
    budget_exhausted,
};

pub const CrashOracleConfig = struct {
    enable_reorders: bool = true,
    max_states: usize = 4096,
    max_reorder_states: usize = 1024,
    fail_on_dropped_ops: bool = true,
};

pub const RecoveryOutcome = union(enum) {
    ok,
    invariant_failed: []const u8,
    recovery_error: []const u8,
};

pub const CrashState = struct {
    log: *const CrashLog,
    epoch_index: u32,
    durable_prefix_len: usize,
    pending_start: usize,
    pending_len: usize,
    applied_op_mask: u64,
    applied_count: usize,
    prefix_count: ?usize,
    applied_ops_slice: []const usize,
    is_reorder: bool,

    pub fn durableOps(self: *const CrashState) []const CrashOp {
        return self.log.items()[0..self.durable_prefix_len];
    }

    pub fn pendingOps(self: *const CrashState) []const CrashOp {
        return self.log.items()[self.pending_start .. self.pending_start + self.pending_len];
    }

    pub fn appliedOps(self: *const CrashState) []const usize {
        return self.applied_ops_slice;
    }

    pub fn isPendingOpApplied(self: *const CrashState, rel_idx: usize) bool {
        if (rel_idx >= self.pending_len) return false;
        if (self.prefix_count) |k| {
            return rel_idx < k;
        }
        if (rel_idx >= 64) return false;
        return ((self.applied_op_mask >> @intCast(rel_idx)) & 1) != 0;
    }

    pub const VisibleOpIterator = struct {
        state: *const CrashState,
        durable_idx: usize = 0,
        pending_cursor: usize = 0,

        pub fn next(self: *VisibleOpIterator) ?CrashOp {
            const all_ops = self.state.log.items();
            if (self.durable_idx < self.state.durable_prefix_len) {
                const op = all_ops[self.durable_idx];
                self.durable_idx += 1;
                return op;
            }
            if (self.state.prefix_count) |k| {
                if (self.pending_cursor < k) {
                    const op = all_ops[self.state.pending_start + self.pending_cursor];
                    self.pending_cursor += 1;
                    return op;
                }
                return null;
            }
            if (self.pending_cursor < self.state.applied_ops_slice.len) {
                const idx = self.state.applied_ops_slice[self.pending_cursor];
                self.pending_cursor += 1;
                return all_ops[idx];
            }
            return null;
        }
    };

    pub fn visibleOpIterator(self: *const CrashState) VisibleOpIterator {
        return .{ .state = self };
    }
};

pub const CrashFailure = struct {
    epoch_index: u32 = 0,
    durable_prefix_len: usize = 0,
    applied_op_mask: u64 = 0,
    applied_ops_len: usize = 0,
    applied_ops: [max_tracked_applied_ops]usize = @splat(0),
    is_reorder: bool = false,
    failed_invariant_id: ?[]const u8 = null,
    error_code: ?[]const u8 = null,

    pub fn appliedOps(self: *const CrashFailure) []const usize {
        return self.applied_ops[0..self.applied_ops_len];
    }
};

pub const CrashOracleResult = struct {
    status: CrashOracleStatus,
    states_checked: usize = 0,
    reorder_states_checked: usize = 0,
    epochs_checked: u32 = 0,
    failure: ?CrashFailure = null,

    pub fn passed(self: CrashOracleResult) bool {
        return self.status == .passed;
    }

    pub fn writeSummary(self: CrashOracleResult, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("crash_oracle {s} (states={d}, epochs={d}", .{
            @tagName(self.status),
            self.states_checked,
            self.epochs_checked,
        });
        if (self.reorder_states_checked > 0) {
            try writer.print(", reorders={d}", .{self.reorder_states_checked});
        }
        try writer.writeAll(")");
        if (self.failure) |f| {
            try writer.print(" at epoch={d} durable_prefix={d} mask=0x{x}", .{
                f.epoch_index,
                f.durable_prefix_len,
                f.applied_op_mask,
            });
            if (f.is_reorder) {
                try writer.writeAll(" [reorder]");
            }
            if (f.failed_invariant_id) |inv| {
                try writer.print(" (invariant={s})", .{inv});
            } else if (f.error_code) |err_code| {
                try writer.print(" (error={s})", .{err_code});
            }
        }
    }

    pub fn format(self: CrashOracleResult, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    pub fn writeJson(self: CrashOracleResult, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("{\"status\":");
        try trace.writeJsonString(writer, @tagName(self.status));
        try writer.print(
            ",\"states_checked\":{d},\"reorder_states_checked\":{d},\"epochs_checked\":{d},\"failure\":",
            .{
                self.states_checked,
                self.reorder_states_checked,
                self.epochs_checked,
            },
        );
        if (self.failure) |f| {
            try writer.print(
                "{{\"epoch_index\":{d},\"durable_prefix_len\":{d},\"applied_op_mask\":{d},\"applied_ops\":[",
                .{
                    f.epoch_index,
                    f.durable_prefix_len,
                    f.applied_op_mask,
                },
            );
            for (f.appliedOps(), 0..) |op_idx, i| {
                if (i > 0) try writer.writeByte(',');
                try writer.print("{d}", .{op_idx});
            }
            try writer.print("],\"is_reorder\":{s},\"failed_invariant_id\":", .{
                if (f.is_reorder) "true" else "false",
            });
            if (f.failed_invariant_id) |inv| {
                try trace.writeJsonString(writer, inv);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"error_code\":");
            if (f.error_code) |err_code| {
                try trace.writeJsonString(writer, err_code);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeByte('}');
        } else {
            try writer.writeAll("null");
        }
        try writer.writeByte('}');
    }
};

pub const SbppCrashAction = struct {
    epoch_index: u32,
    durable_prefix_len: u32,
    applied_op_mask: u64,
    applied_op_count: u32,
    is_reorder: bool,
};

pub fn makeSbppRecoveryStep(state: *const CrashState) trace.TraceStep(SbppCrashAction) {
    return .{
        .action = .{
            .epoch_index = state.epoch_index,
            .durable_prefix_len = @intCast(@min(state.durable_prefix_len, std.math.maxInt(u32))),
            .applied_op_mask = state.applied_op_mask,
            .applied_op_count = @intCast(@min(state.applied_count, std.math.maxInt(u32))),
            .is_reorder = state.is_reorder,
        },
        .fault_plan = .{},
    };
}

pub fn encodeSbppRecoveryStepInto(
    step_idx: u32,
    state: *const CrashState,
    out: []u8,
) trace.TraceError![]const u8 {
    return sbpp_wire.encodeStepPayloadInto(SbppCrashAction, step_idx, makeSbppRecoveryStep(state), out);
}

pub fn outcomeFromSbppResult(res: sbpp_wire.StepResultPayload) RecoveryOutcome {
    return switch (res.outcome) {
        .ok => .ok,
        .invariant_fail => .{ .invariant_failed = "sbpp_invariant_fail" },
        .expected_err => .{ .recovery_error = "sbpp_expected_err" },
    };
}

fn prefixMask(k: usize) u64 {
    if (k == 0) return 0;
    if (k >= 64) return std.math.maxInt(u64);
    return (@as(u64, 1) << @intCast(k)) - 1;
}

fn isContiguousPrefixMask(mask: u64) bool {
    return (mask & (mask +% 1)) == 0;
}

fn buildFailure(state: *const CrashState, outcome: RecoveryOutcome) CrashFailure {
    var failure: CrashFailure = .{
        .epoch_index = state.epoch_index,
        .durable_prefix_len = state.durable_prefix_len,
        .applied_op_mask = state.applied_op_mask,
        .is_reorder = state.is_reorder,
    };
    const copy_len = @min(state.applied_ops_slice.len, max_tracked_applied_ops);
    if (copy_len > 0) {
        @memcpy(failure.applied_ops[0..copy_len], state.applied_ops_slice[0..copy_len]);
    }
    failure.applied_ops_len = copy_len;
    switch (outcome) {
        .ok => {},
        .invariant_failed => |inv| failure.failed_invariant_id = inv,
        .recovery_error => |err_code| failure.error_code = err_code,
    }
    return failure;
}

pub const CrashOracle = struct {
    pub fn run(
        log: *const CrashLog,
        config: CrashOracleConfig,
        context: anytype,
        comptime checkFn: fn (@TypeOf(context), *const CrashState) RecoveryOutcome,
    ) CrashOracleResult {
        if (config.fail_on_dropped_ops and log.dropped_ops > 0) {
            return .{
                .status = .failed,
                .failure = .{
                    .epoch_index = log.current_epoch,
                    .durable_prefix_len = log.len(),
                    .error_code = "crash_log_overflow",
                },
            };
        }

        const ops = log.items();
        var result: CrashOracleResult = .{
            .status = .passed,
        };
        var applied_buf: [max_tracked_applied_ops]usize = undefined;

        if (ops.len == 0) {
            if (result.states_checked >= config.max_states) {
                result.status = .budget_exhausted;
                return result;
            }
            const empty_state: CrashState = .{
                .log = log,
                .epoch_index = 0,
                .durable_prefix_len = 0,
                .pending_start = 0,
                .pending_len = 0,
                .applied_op_mask = 0,
                .applied_count = 0,
                .prefix_count = 0,
                .applied_ops_slice = applied_buf[0..0],
                .is_reorder = false,
            };
            result.states_checked += 1;
            result.epochs_checked = 1;
            const outcome = checkFn(context, &empty_state);
            if (outcome != .ok) {
                result.status = .failed;
                result.failure = buildFailure(&empty_state, outcome);
            }
            return result;
        }

        var cursor: usize = 0;
        var epoch_index: u32 = 0;

        while (true) {
            const epoch_start = cursor;
            while (cursor < ops.len and !ops[cursor].kind.isBarrier()) {
                cursor += 1;
            }
            const pending_len = cursor - epoch_start;
            const hit_barrier = cursor < ops.len;
            result.epochs_checked = epoch_index + 1;

            for (0..pending_len + 1) |k| {
                if (result.states_checked >= config.max_states) {
                    result.status = .budget_exhausted;
                    return result;
                }
                const tracked = @min(k, max_tracked_applied_ops);
                for (0..tracked) |i| {
                    applied_buf[i] = epoch_start + i;
                }
                const state: CrashState = .{
                    .log = log,
                    .epoch_index = epoch_index,
                    .durable_prefix_len = epoch_start,
                    .pending_start = epoch_start,
                    .pending_len = pending_len,
                    .applied_op_mask = prefixMask(k),
                    .applied_count = k,
                    .prefix_count = k,
                    .applied_ops_slice = applied_buf[0..tracked],
                    .is_reorder = false,
                };
                result.states_checked += 1;
                const outcome = checkFn(context, &state);
                if (outcome != .ok) {
                    result.status = .failed;
                    result.failure = buildFailure(&state, outcome);
                    return result;
                }
            }

            if (config.enable_reorders and pending_len >= 2) {
                const bit_limit: usize = @min(pending_len, 63);
                const max_mask: u64 = (@as(u64, 1) << @intCast(bit_limit)) - 1;
                var mask: u64 = 1;
                while (mask <= max_mask) : (mask += 1) {
                    if (isContiguousPrefixMask(mask)) continue;
                    if (result.states_checked >= config.max_states or
                        result.reorder_states_checked >= config.max_reorder_states)
                    {
                        result.status = .budget_exhausted;
                        return result;
                    }
                    var count: usize = 0;
                    for (0..bit_limit) |bit| {
                        if (((mask >> @intCast(bit)) & 1) != 0) {
                            applied_buf[count] = epoch_start + bit;
                            count += 1;
                        }
                    }
                    const state: CrashState = .{
                        .log = log,
                        .epoch_index = epoch_index,
                        .durable_prefix_len = epoch_start,
                        .pending_start = epoch_start,
                        .pending_len = pending_len,
                        .applied_op_mask = mask,
                        .applied_count = count,
                        .prefix_count = null,
                        .applied_ops_slice = applied_buf[0..count],
                        .is_reorder = true,
                    };
                    result.states_checked += 1;
                    result.reorder_states_checked += 1;
                    const outcome = checkFn(context, &state);
                    if (outcome != .ok) {
                        result.status = .failed;
                        result.failure = buildFailure(&state, outcome);
                        return result;
                    }
                }
                if (pending_len > 63) {
                    result.status = .budget_exhausted;
                    return result;
                }
            }

            if (hit_barrier) {
                cursor += 1;
                epoch_index +|= 1;
                if (cursor == ops.len) {
                    if (result.states_checked >= config.max_states) {
                        result.status = .budget_exhausted;
                        return result;
                    }
                    const post_barrier_state: CrashState = .{
                        .log = log,
                        .epoch_index = epoch_index,
                        .durable_prefix_len = ops.len,
                        .pending_start = ops.len,
                        .pending_len = 0,
                        .applied_op_mask = 0,
                        .applied_count = 0,
                        .prefix_count = 0,
                        .applied_ops_slice = applied_buf[0..0],
                        .is_reorder = false,
                    };
                    result.states_checked += 1;
                    result.epochs_checked = epoch_index + 1;
                    const outcome = checkFn(context, &post_barrier_state);
                    if (outcome != .ok) {
                        result.status = .failed;
                        result.failure = buildFailure(&post_barrier_state, outcome);
                        return result;
                    }
                    break;
                }
            } else {
                break;
            }
        }

        return result;
    }

    pub fn runSbpp(
        log: *const CrashLog,
        config: CrashOracleConfig,
        context: anytype,
        comptime stepFn: fn (@TypeOf(context), u32, trace.TraceStep(SbppCrashAction)) anyerror!sbpp_wire.StepResultPayload,
    ) CrashOracleResult {
        const Adapter = struct {
            inner: @TypeOf(context),
            step_idx: u32 = 0,

            fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
                const idx = self.step_idx;
                self.step_idx +|= 1;
                const step = makeSbppRecoveryStep(state);
                const res = stepFn(self.inner, idx, step) catch |err| {
                    return .{ .recovery_error = @errorName(err) };
                };
                return outcomeFromSbppResult(res);
            }
        };
        var adapter: Adapter = .{ .inner = context };
        return run(log, config, &adapter, Adapter.check);
    }
};

const TestFileSlot = enum(u64) {
    data_tmp = 1,
    data_live = 2,
    meta_live = 3,
    dir_root = 4,
};

const TestDiskModel = struct {
    tmp_exists: bool = false,
    tmp_len: usize = 0,
    tmp_buf: [32]u8 = @splat(0),
    live_exists: bool = false,
    live_len: usize = 0,
    live_buf: [32]u8 = @splat(0),
    meta_expected_checksum: u8 = 0,
    meta_written: bool = false,

    fn applyState(state: *const CrashState) TestDiskModel {
        var disk: TestDiskModel = .{};
        var it = state.visibleOpIterator();
        while (it.next()) |op| {
            switch (op.kind) {
                .create => {
                    if (op.target_id == @backingInt(TestFileSlot.data_tmp)) {
                        disk.tmp_exists = true;
                        disk.tmp_len = 0;
                    }
                },
                .write => {
                    const payload = state.log.payloadOf(op);
                    if (op.target_id == @backingInt(TestFileSlot.data_tmp)) {
                        disk.tmp_exists = true;
                        const off: usize = @intCast(@min(op.offset, disk.tmp_buf.len));
                        const copy_len = @min(payload.len, disk.tmp_buf.len - off);
                        if (copy_len > 0) {
                            @memcpy(disk.tmp_buf[off .. off + copy_len], payload[0..copy_len]);
                            disk.tmp_len = @max(disk.tmp_len, off + copy_len);
                        }
                    } else if (op.target_id == @backingInt(TestFileSlot.data_live)) {
                        disk.live_exists = true;
                        const off: usize = @intCast(@min(op.offset, disk.live_buf.len));
                        const copy_len = @min(payload.len, disk.live_buf.len - off);
                        if (copy_len > 0) {
                            @memcpy(disk.live_buf[off .. off + copy_len], payload[0..copy_len]);
                            disk.live_len = @max(disk.live_len, off + copy_len);
                        }
                    } else if (op.target_id == @backingInt(TestFileSlot.meta_live) and payload.len >= 1) {
                        disk.meta_written = true;
                        disk.meta_expected_checksum = payload[0];
                    }
                },
                .rename => {
                    if (std.mem.eql(u8, op.path(), "state.tmp") and std.mem.eql(u8, op.secondaryPath(), "state.bin")) {
                        disk.live_exists = disk.tmp_exists;
                        disk.live_len = disk.tmp_len;
                        disk.live_buf = disk.tmp_buf;
                        disk.tmp_exists = false;
                        disk.tmp_len = 0;
                    }
                },
                .unlink => {
                    if (op.target_id == @backingInt(TestFileSlot.data_tmp)) {
                        disk.tmp_exists = false;
                        disk.tmp_len = 0;
                    }
                },
                .truncate => {
                    if (op.target_id == @backingInt(TestFileSlot.data_live)) {
                        disk.live_len = @intCast(@min(op.length, disk.live_buf.len));
                    }
                },
                .fsync, .dir_fsync, .metadata => {},
            }
        }
        return disk;
    }

    fn checksum(bytes: []const u8) u8 {
        var acc: u8 = 0;
        for (bytes) |b| acc ^= b;
        return acc;
    }

    fn checkAtomicRecovery(_: void, state: *const CrashState) RecoveryOutcome {
        const disk = applyState(state);
        if (disk.live_exists) {
            if (disk.live_len != 8) return .{ .invariant_failed = "torn_live_length" };
            const expected_sum = checksum(disk.live_buf[0..7]);
            if (disk.live_buf[7] != expected_sum) return .{ .invariant_failed = "live_checksum_mismatch" };
        }
        if (disk.meta_written) {
            if (!disk.live_exists or disk.live_len != 8) {
                return .{ .invariant_failed = "meta_without_live_data" };
            }
            if (disk.live_buf[7] != disk.meta_expected_checksum) {
                return .{ .invariant_failed = "meta_checksum_mismatch" };
            }
        }
        return .ok;
    }
};

test "CrashOracle passes clean atomic temp-write + fsync + rename + dir_fsync protocol" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    var record = [_]u8{ 'S', 'I', 'N', 'E', 'B', 'A', 'R', 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);

    try log.recordCreate(@backingInt(TestFileSlot.data_tmp), "state.tmp");
    try log.recordWrite(@backingInt(TestFileSlot.data_tmp), "state.tmp", 0, &record);
    try log.recordFsync(@backingInt(TestFileSlot.data_tmp), "state.tmp");
    try log.recordRename(@backingInt(TestFileSlot.dir_root), "state.tmp", @backingInt(TestFileSlot.dir_root), "state.bin");
    try log.recordDirFsync(@backingInt(TestFileSlot.dir_root), ".");
    try log.recordWrite(@backingInt(TestFileSlot.meta_live), "meta.bin", 0, &.{record[7]});
    try log.recordFsync(@backingInt(TestFileSlot.meta_live), "meta.bin");

    const res = CrashOracle.run(&log, .{}, {}, TestDiskModel.checkAtomicRecovery);
    try std.testing.expectEqual(CrashOracleStatus.passed, res.status);
    try std.testing.expect(res.passed());
    try std.testing.expectEqual(@as(?CrashFailure, null), res.failure);
    try std.testing.expectEqual(@as(u32, 4), res.epochs_checked);
    try std.testing.expect(res.states_checked >= 8);
    try std.testing.expectEqual(@as(usize, 1), res.reorder_states_checked);

    var summary_buf: [256]u8 = undefined;
    var summary_writer = std.Io.Writer.fixed(&summary_buf);
    try res.writeSummary(&summary_writer);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "crash_oracle passed") != null);

    var json_buf: [512]u8 = undefined;
    var json_writer = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&json_writer);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"status\":\"passed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"failure\":null") != null);
}

test "CrashOracle catches missing fsync before rename via reorder enumeration" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    var record = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);

    try log.recordCreate(@backingInt(TestFileSlot.data_tmp), "state.tmp");
    try log.recordWrite(@backingInt(TestFileSlot.data_tmp), "state.tmp", 0, &record);
    try log.recordRename(@backingInt(TestFileSlot.dir_root), "state.tmp", @backingInt(TestFileSlot.dir_root), "state.bin");
    try log.recordDirFsync(@backingInt(TestFileSlot.dir_root), ".");

    const res = CrashOracle.run(&log, .{}, {}, TestDiskModel.checkAtomicRecovery);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    try std.testing.expect(!res.passed());
    const f = res.failure.?;
    try std.testing.expectEqual(@as(u32, 0), f.epoch_index);
    try std.testing.expectEqual(@as(usize, 0), f.durable_prefix_len);
    try std.testing.expect(f.is_reorder);
    try std.testing.expectEqual(@as(u64, 0b101), f.applied_op_mask);
    try std.testing.expectEqualSlices(usize, &.{ 0, 2 }, f.appliedOps());
    try std.testing.expectEqualStrings("torn_live_length", f.failed_invariant_id.?);

    var summary_buf: [256]u8 = undefined;
    var summary_writer = std.Io.Writer.fixed(&summary_buf);
    try res.format(&summary_writer);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "crash_oracle failed") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "torn_live_length") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "[reorder]") != null);

    var json_buf: [512]u8 = undefined;
    var json_writer = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&json_writer);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"status\":\"failed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"applied_ops\":[0,2]") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"failed_invariant_id\":\"torn_live_length\"") != null);
}

test "CrashOracle catches torn un-fsynced metadata-before-data prefix deterministically" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    var record = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);

    try log.recordWrite(@backingInt(TestFileSlot.meta_live), "meta.bin", 0, &.{record[7]});
    try log.recordWrite(@backingInt(TestFileSlot.data_live), "state.bin", 0, &record);
    try log.recordFsync(@backingInt(TestFileSlot.data_live), "state.bin");

    const res = CrashOracle.run(&log, .{ .enable_reorders = false }, {}, TestDiskModel.checkAtomicRecovery);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    const f = res.failure.?;
    try std.testing.expectEqual(@as(u32, 0), f.epoch_index);
    try std.testing.expectEqual(@as(usize, 0), f.durable_prefix_len);
    try std.testing.expect(!f.is_reorder);
    try std.testing.expectEqual(@as(u64, 0b1), f.applied_op_mask);
    try std.testing.expectEqualSlices(usize, &.{0}, f.appliedOps());
    try std.testing.expectEqualStrings("meta_without_live_data", f.failed_invariant_id.?);
}

test "CrashOracle returns budget_exhausted cleanly when max_states or max_reorder_states is hit" {
    var log = try CrashLog.initCapacity(std.testing.allocator, 16, 128);
    defer log.deinit(std.testing.allocator);

    for (0..5) |i| {
        try log.recordWrite(1, "wal.log", @intCast(i * 4), "abcd");
    }
    try log.recordFsync(1, "wal.log");

    const alwaysOk = struct {
        fn check(_: void, _: *const CrashState) RecoveryOutcome {
            return .ok;
        }
    }.check;

    const hit_reorders = CrashOracle.run(&log, .{
        .enable_reorders = true,
        .max_states = 1000,
        .max_reorder_states = 4,
    }, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, hit_reorders.status);
    try std.testing.expect(!hit_reorders.passed());
    try std.testing.expectEqual(@as(usize, 4), hit_reorders.reorder_states_checked);

    const hit_states = CrashOracle.run(&log, .{
        .enable_reorders = false,
        .max_states = 3,
    }, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, hit_states.status);
    try std.testing.expectEqual(@as(usize, 3), hit_states.states_checked);

    const zero_reorders = CrashOracle.run(&log, .{
        .enable_reorders = true,
        .max_states = 100,
        .max_reorder_states = 0,
    }, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, zero_reorders.status);
}

test "CrashLog bounded capacity reports LogFull and CrashOracle rejects overflowed logs" {
    var ops_storage: [2]CrashOp = undefined;
    var payload_storage: [8]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    try log.recordWrite(1, "a", 0, "1234");
    try log.recordFsync(1, "a");
    try std.testing.expectError(error.LogFull, log.recordWrite(1, "a", 4, "5678"));
    try std.testing.expectEqual(@as(u64, 1), log.dropped_ops);

    const alwaysOk = struct {
        fn check(_: void, _: *const CrashState) RecoveryOutcome {
            return .ok;
        }
    }.check;

    const res = CrashOracle.run(&log, .{}, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    try std.testing.expectEqualStrings("crash_log_overflow", res.failure.?.error_code.?);
}

test "CrashOracle SBPP adapter encodes crash steps and translates StepResultPayload outcomes" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    try log.recordWrite(1, "wal.log", 0, "hdr");
    try log.recordWrite(2, "idx.bin", 0, "ptr");
    try log.recordFsync(2, "idx.bin");

    const MockWorker = struct {
        steps_seen: usize = 0,
        fail_on_reorder: bool = false,

        fn runStep(
            self: *@This(),
            step_idx: u32,
            step: trace.TraceStep(SbppCrashAction),
        ) !sbpp_wire.StepResultPayload {
            self.steps_seen += 1;
            var wire_buf: [256]u8 = undefined;
            const encoded = try sbpp_wire.encodeStepPayloadInto(SbppCrashAction, step_idx, step, &wire_buf);
            const decoded = try sbpp_wire.decodeStepPayload(SbppCrashAction, encoded);
            try std.testing.expectEqual(step_idx, decoded.step_index);
            try std.testing.expectEqual(step.action, decoded.step.action);

            if (self.fail_on_reorder and decoded.step.action.is_reorder) {
                return .{ .outcome = .invariant_fail, .observable_digest = decoded.step.action.applied_op_mask };
            }
            return .{ .outcome = .ok, .observable_digest = step_idx };
        }
    };

    var ok_worker: MockWorker = .{};
    const pass_res = CrashOracle.runSbpp(&log, .{}, &ok_worker, MockWorker.runStep);
    try std.testing.expectEqual(CrashOracleStatus.passed, pass_res.status);
    try std.testing.expectEqual(pass_res.states_checked, ok_worker.steps_seen);

    var fail_worker: MockWorker = .{ .fail_on_reorder = true };
    const fail_res = CrashOracle.runSbpp(&log, .{}, &fail_worker, MockWorker.runStep);
    try std.testing.expectEqual(CrashOracleStatus.failed, fail_res.status);
    try std.testing.expect(fail_res.failure.?.is_reorder);
    try std.testing.expectEqualStrings("sbpp_invariant_fail", fail_res.failure.?.failed_invariant_id.?);
}
