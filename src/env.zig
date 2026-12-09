const std = @import("std");
const builtin = @import("builtin");

pub const VirtualClock = struct {
    mono_ns: u64 = 0,
    wall_ns: i64 = 0,

    pub fn init(initial_mono_ns: u64, initial_wall_ns: i64) VirtualClock {
        return .{
            .mono_ns = initial_mono_ns,
            .wall_ns = initial_wall_ns,
        };
    }

    pub fn advance(self: *VirtualClock, mono_delta_ns: u64, wall_delta_ns: i64) void {
        self.mono_ns = self.mono_ns +| mono_delta_ns;
        self.wall_ns = self.wall_ns +| wall_delta_ns;
    }

    pub fn advanceMono(self: *VirtualClock, delta_ns: u64) void {
        self.mono_ns = self.mono_ns +| delta_ns;
    }

    pub fn jumpWall(self: *VirtualClock, delta_ns: i64) void {
        self.wall_ns = self.wall_ns +| delta_ns;
    }

    pub fn nowMonoNs(self: VirtualClock) u64 {
        return self.mono_ns;
    }

    pub fn nowWallNs(self: VirtualClock) i64 {
        return self.wall_ns;
    }
};

pub const StreamChannel = enum(u8) {
    any = 0,
    read = 1,
    write = 2,
};

pub const StepOdometer = struct {
    alloc_ops: u32 = 0,
    stream_ops: u32 = 0,
    stream_read_ops: u32 = 0,
    stream_write_ops: u32 = 0,
    disk_ops: u32 = 0,
    alloc_reached_mask: u64 = 0,
    stream_reached_mask: u64 = 0,
    stream_read_reached_mask: u64 = 0,
    stream_write_reached_mask: u64 = 0,
    disk_reached_mask: u64 = 0,
    oom_injected: bool = false,

    pub const StreamOpIndices = struct {
        global_idx: u32,
        channel_idx: u32,
    };

    pub fn reset(self: *StepOdometer) void {
        self.* = .{};
    }

    pub fn recordAllocOp(self: *StepOdometer) u32 {
        const idx = self.alloc_ops;
        self.alloc_ops = self.alloc_ops +| 1;
        if (idx < 64) {
            self.alloc_reached_mask |= (@as(u64, 1) << @intCast(idx));
        }
        return idx;
    }

    pub fn recordStreamOp(self: *StepOdometer) u32 {
        const idx = self.stream_ops;
        self.stream_ops = self.stream_ops +| 1;
        if (idx < 64) {
            self.stream_reached_mask |= (@as(u64, 1) << @intCast(idx));
        }
        return idx;
    }

    pub fn recordStreamOpOn(self: *StepOdometer, channel: StreamChannel) StreamOpIndices {
        const global_idx = self.recordStreamOp();
        const channel_idx: u32 = switch (channel) {
            .any => global_idx,
            .read => blk: {
                const idx = self.stream_read_ops;
                self.stream_read_ops = self.stream_read_ops +| 1;
                if (idx < 64) {
                    self.stream_read_reached_mask |= (@as(u64, 1) << @intCast(idx));
                }
                break :blk idx;
            },
            .write => blk: {
                const idx = self.stream_write_ops;
                self.stream_write_ops = self.stream_write_ops +| 1;
                if (idx < 64) {
                    self.stream_write_reached_mask |= (@as(u64, 1) << @intCast(idx));
                }
                break :blk idx;
            },
        };
        return .{
            .global_idx = global_idx,
            .channel_idx = channel_idx,
        };
    }

    pub fn recordDiskOp(self: *StepOdometer) u32 {
        const idx = self.disk_ops;
        self.disk_ops = self.disk_ops +| 1;
        if (idx < 64) {
            self.disk_reached_mask |= (@as(u64, 1) << @intCast(idx));
        }
        return idx;
    }

    pub fn reachedAlloc(self: StepOdometer, idx: u16) bool {
        if (idx < 64) {
            return (self.alloc_reached_mask & (@as(u64, 1) << @intCast(idx))) != 0;
        }
        return @as(u32, idx) < self.alloc_ops;
    }

    pub fn reachedStream(self: StepOdometer, idx: u16) bool {
        if (idx < 64) {
            return (self.stream_reached_mask & (@as(u64, 1) << @intCast(idx))) != 0;
        }
        return @as(u32, idx) < self.stream_ops;
    }

    pub fn reachedStreamOn(self: StepOdometer, channel: StreamChannel, idx: u16) bool {
        return switch (channel) {
            .any => self.reachedStream(idx),
            .read => if (idx < 64)
                (self.stream_read_reached_mask & (@as(u64, 1) << @intCast(idx))) != 0
            else
                @as(u32, idx) < self.stream_read_ops,
            .write => if (idx < 64)
                (self.stream_write_reached_mask & (@as(u64, 1) << @intCast(idx))) != 0
            else
                @as(u32, idx) < self.stream_write_ops,
        };
    }

    pub fn reachedDisk(self: StepOdometer, idx: u16) bool {
        if (idx < 64) {
            return (self.disk_reached_mask & (@as(u64, 1) << @intCast(idx))) != 0;
        }
        return @as(u32, idx) < self.disk_ops;
    }

    pub fn reachedPlannedStreamFault(self: StepOdometer, plan: StepFaultPlan) bool {
        if (plan.streamKind() == .none) return false;
        return self.reachedStreamOn(plan.streamChannel(), plan.stream_target_op);
    }

    pub fn reachedPlannedDiskFault(self: StepOdometer, plan: StepFaultPlan) bool {
        if (plan.diskKind() == .none) return false;
        return self.reachedDisk(plan.disk_target_op);
    }
};

pub const StreamFaultKind = enum(u8) {
    none = 0,
    partial = 1,
    would_block = 2,
    peer_eof = 3,
    rst = 4,
};

pub const StreamOpOutcome = union(enum) {
    allow: usize,
    would_block,
    peer_eof,
    rst,
};

pub const DiskFaultKind = enum(u8) {
    none = 0,
    torn_write = 1,
    fsync_err = 2,
    dir_fsync_err = 3,
    crash_now = 4,
};

pub const DiskOpOutcome = union(enum) {
    allow,
    torn_write: usize,
    fsync_err,
    dir_fsync_err,
    crash_now,
};

pub const StepFaultPlan = extern struct {
    pub const no_oom: u16 = std.math.maxInt(u16);

    mono_delta_ns: u64 = 0,
    wall_delta_ns: i64 = 0,
    oom_on_nth_alloc: u16 = no_oom,
    stream_target_op: u16 = 0,
    stream_max_bytes: u32 = std.math.maxInt(u32),
    disk_target_op: u16 = 0,
    disk_max_bytes: u16 = std.math.maxInt(u16),
    stream_fault_kind: u8 = @backingInt(StreamFaultKind.none),
    disk_fault_kind: u8 = @backingInt(DiskFaultKind.none),
    stream_channel: u8 = @backingInt(StreamChannel.any),
    _reserved: u8 = 0,

    comptime {
        std.debug.assert(@sizeOf(StepFaultPlan) == 32);
        std.debug.assert(@alignOf(StepFaultPlan) >= 4);
    }

    pub const none: StepFaultPlan = .{};

    pub fn withClock(mono_delta_ns: u64, wall_delta_ns: i64) StepFaultPlan {
        return .{
            .mono_delta_ns = mono_delta_ns,
            .wall_delta_ns = wall_delta_ns,
        };
    }

    pub fn withOom(nth_alloc: ?u16) StepFaultPlan {
        return .{
            .oom_on_nth_alloc = nth_alloc orelse no_oom,
        };
    }

    pub fn withStreamFault(
        kind: StreamFaultKind,
        target_op: u16,
        max_bytes: u32,
    ) StepFaultPlan {
        return withChannelStreamFault(.any, kind, target_op, max_bytes);
    }

    pub fn withChannelStreamFault(
        channel: StreamChannel,
        kind: StreamFaultKind,
        target_op: u16,
        max_bytes: u32,
    ) StepFaultPlan {
        return .{
            .stream_fault_kind = @backingInt(kind),
            .stream_channel = @backingInt(channel),
            .stream_target_op = target_op,
            .stream_max_bytes = max_bytes,
        };
    }

    pub fn withDiskFault(
        kind: DiskFaultKind,
        target_op: u16,
        max_bytes: u16,
    ) StepFaultPlan {
        return .{
            .disk_fault_kind = @backingInt(kind),
            .disk_target_op = target_op,
            .disk_max_bytes = max_bytes,
        };
    }

    pub fn withClockDeltas(mono_delta_ns: u64, wall_delta_ns: i64) StepFaultPlan {
        return withClock(mono_delta_ns, wall_delta_ns);
    }

    pub fn andClock(self: StepFaultPlan, mono_delta_ns: u64, wall_delta_ns: i64) StepFaultPlan {
        var out = self;
        out.mono_delta_ns = mono_delta_ns;
        out.wall_delta_ns = wall_delta_ns;
        return out;
    }

    pub fn andMonoDelta(self: StepFaultPlan, mono_delta_ns: u64) StepFaultPlan {
        var out = self;
        out.mono_delta_ns = mono_delta_ns;
        return out;
    }

    pub fn andWallDelta(self: StepFaultPlan, wall_delta_ns: i64) StepFaultPlan {
        var out = self;
        out.wall_delta_ns = wall_delta_ns;
        return out;
    }

    pub fn andOom(self: StepFaultPlan, nth_alloc: ?u16) StepFaultPlan {
        var out = self;
        out.oom_on_nth_alloc = nth_alloc orelse no_oom;
        return out;
    }

    pub fn andStreamFault(
        self: StepFaultPlan,
        kind: StreamFaultKind,
        target_op: u16,
        max_bytes: u32,
    ) StepFaultPlan {
        return self.andChannelStreamFault(.any, kind, target_op, max_bytes);
    }

    pub fn andChannelStreamFault(
        self: StepFaultPlan,
        channel: StreamChannel,
        kind: StreamFaultKind,
        target_op: u16,
        max_bytes: u32,
    ) StepFaultPlan {
        var out = self;
        out.stream_fault_kind = @backingInt(kind);
        out.stream_channel = @backingInt(channel);
        out.stream_target_op = target_op;
        out.stream_max_bytes = max_bytes;
        return out;
    }

    pub fn andDiskFault(
        self: StepFaultPlan,
        kind: DiskFaultKind,
        target_op: u16,
        max_bytes: u16,
    ) StepFaultPlan {
        var out = self;
        out.disk_fault_kind = @backingInt(kind);
        out.disk_target_op = target_op;
        out.disk_max_bytes = max_bytes;
        return out;
    }

    pub fn oomIndex(self: StepFaultPlan) ?u16 {
        return if (self.oom_on_nth_alloc == no_oom) null else self.oom_on_nth_alloc;
    }

    pub fn streamKind(self: StepFaultPlan) StreamFaultKind {
        return switch (self.stream_fault_kind) {
            0 => .none,
            1 => .partial,
            2 => .would_block,
            3 => .peer_eof,
            4 => .rst,
            else => .none,
        };
    }

    pub fn streamChannel(self: StepFaultPlan) StreamChannel {
        return switch (self.stream_channel) {
            0 => .any,
            1 => .read,
            2 => .write,
            else => .any,
        };
    }

    pub fn diskKind(self: StepFaultPlan) DiskFaultKind {
        return switch (self.disk_fault_kind) {
            0 => .none,
            1 => .torn_write,
            2 => .fsync_err,
            3 => .dir_fsync_err,
            4 => .crash_now,
            else => .none,
        };
    }

    pub fn stripUnreached(self: StepFaultPlan, odometer: StepOdometer) StepFaultPlan {
        var out = self;
        out._reserved = 0;
        if (out.oomIndex()) |idx| {
            if (!odometer.reachedAlloc(idx)) {
                out.oom_on_nth_alloc = no_oom;
            }
        }
        const sk = out.streamKind();
        const ch = out.streamChannel();
        if (sk == .none or !odometer.reachedStreamOn(ch, out.stream_target_op)) {
            out.stream_fault_kind = @backingInt(StreamFaultKind.none);
            out.stream_channel = @backingInt(StreamChannel.any);
            out.stream_target_op = 0;
            out.stream_max_bytes = std.math.maxInt(u32);
        } else {
            out.stream_channel = @backingInt(ch);
        }
        const dk = out.diskKind();
        if (dk == .none or !odometer.reachedDisk(out.disk_target_op)) {
            out.disk_fault_kind = @backingInt(DiskFaultKind.none);
            out.disk_target_op = 0;
            out.disk_max_bytes = std.math.maxInt(u16);
        }
        return out;
    }

    pub fn toBytes(self: StepFaultPlan) [32]u8 {
        var out: [32]u8 = @splat(0);
        std.mem.writeInt(u64, out[0..8], self.mono_delta_ns, .little);
        std.mem.writeInt(i64, out[8..16], self.wall_delta_ns, .little);
        std.mem.writeInt(u16, out[16..18], self.oom_on_nth_alloc, .little);
        std.mem.writeInt(u16, out[18..20], self.stream_target_op, .little);
        std.mem.writeInt(u32, out[20..24], self.stream_max_bytes, .little);
        std.mem.writeInt(u16, out[24..26], self.disk_target_op, .little);
        std.mem.writeInt(u16, out[26..28], self.disk_max_bytes, .little);
        out[28] = self.stream_fault_kind;
        out[29] = self.disk_fault_kind;
        out[30] = self.stream_channel;
        out[31] = 0;
        return out;
    }

    pub fn fromBytes(bytes: [32]u8) StepFaultPlan {
        return .{
            .mono_delta_ns = std.mem.readInt(u64, bytes[0..8], .little),
            .wall_delta_ns = std.mem.readInt(i64, bytes[8..16], .little),
            .oom_on_nth_alloc = std.mem.readInt(u16, bytes[16..18], .little),
            .stream_target_op = std.mem.readInt(u16, bytes[18..20], .little),
            .stream_max_bytes = std.mem.readInt(u32, bytes[20..24], .little),
            .disk_target_op = std.mem.readInt(u16, bytes[24..26], .little),
            .disk_max_bytes = std.mem.readInt(u16, bytes[26..28], .little),
            .stream_fault_kind = bytes[28],
            .disk_fault_kind = bytes[29],
            .stream_channel = bytes[30],
            ._reserved = 0,
        };
    }
};

pub const StreamFaultRule = struct {
    channel: StreamChannel = .any,
    kind: StreamFaultKind = .none,
    target_op: u16 = 0,
    max_bytes: u32 = std.math.maxInt(u32),
    repeat_extra: u8 = 0,
};

fn streamOutcomeFor(kind: StreamFaultKind, max_bytes: u32) StreamOpOutcome {
    return switch (kind) {
        .none => .{ .allow = std.math.maxInt(usize) },
        .partial => .{ .allow = @intCast(max_bytes) },
        .would_block => .would_block,
        .peer_eof => .peer_eof,
        .rst => .rst,
    };
}

pub const StepFaultCursor = struct {
    pub const max_extra_stream_rules = 8;

    plan: StepFaultPlan = .none,
    extra_stream_rules: [max_extra_stream_rules]StreamFaultRule = @splat(.{}),
    extra_stream_rules_len: u8 = 0,

    pub fn reset(self: *StepFaultCursor, plan: StepFaultPlan) void {
        self.plan = plan;
        self.extra_stream_rules_len = 0;
    }

    pub fn addStreamFaultRule(self: *StepFaultCursor, rule: StreamFaultRule) error{RuleCapacityExceeded}!void {
        if (self.extra_stream_rules_len >= max_extra_stream_rules) {
            return error.RuleCapacityExceeded;
        }
        self.extra_stream_rules[self.extra_stream_rules_len] = rule;
        self.extra_stream_rules_len += 1;
    }

    pub fn nextStreamOp(self: *const StepFaultCursor, odometer: *StepOdometer) StreamOpOutcome {
        return self.nextStreamOpOn(.any, odometer);
    }

    pub fn nextStreamOpOn(
        self: *const StepFaultCursor,
        channel: StreamChannel,
        odometer: *StepOdometer,
    ) StreamOpOutcome {
        const idxs = odometer.recordStreamOpOn(channel);

        const plan_kind = self.plan.streamKind();
        if (plan_kind != .none) {
            const plan_ch = self.plan.streamChannel();
            const plan_matches = switch (plan_ch) {
                .any => idxs.global_idx == @as(u32, self.plan.stream_target_op),
                .read, .write => plan_ch == channel and idxs.channel_idx == @as(u32, self.plan.stream_target_op),
            };
            if (plan_matches) {
                return streamOutcomeFor(plan_kind, self.plan.stream_max_bytes);
            }
        }

        for (self.extra_stream_rules[0..self.extra_stream_rules_len]) |rule| {
            if (rule.kind == .none) continue;
            const op_idx: u32 = switch (rule.channel) {
                .any => idxs.global_idx,
                .read, .write => if (rule.channel == channel) idxs.channel_idx else continue,
            };
            const start_op: u32 = rule.target_op;
            const end_op: u32 = start_op + @as(u32, rule.repeat_extra);
            if (op_idx >= start_op and op_idx <= end_op) {
                return streamOutcomeFor(rule.kind, rule.max_bytes);
            }
        }

        return .{ .allow = std.math.maxInt(usize) };
    }

    pub fn nextDiskOp(self: *const StepFaultCursor, odometer: *StepOdometer) DiskOpOutcome {
        const idx = odometer.recordDiskOp();
        const kind = self.plan.diskKind();
        if (kind == .none or idx != @as(u32, self.plan.disk_target_op)) {
            return .allow;
        }
        return switch (kind) {
            .none => .allow,
            .torn_write => .{ .torn_write = @intCast(self.plan.disk_max_bytes) },
            .fsync_err => .fsync_err,
            .dir_fsync_err => .dir_fsync_err,
            .crash_now => .crash_now,
        };
    }
};

pub const StepFaultReader = struct {
    cursor: StepFaultCursor = .{},
    odometer: StepOdometer = .{},
    initial_plan: StepFaultPlan = .none,
    was_reset: bool = false,
    initial_stream_reached: bool = false,
    initial_disk_reached: bool = false,

    pub fn init(plan: StepFaultPlan) StepFaultReader {
        var reader: StepFaultReader = .{
            .initial_plan = plan,
        };
        reader.cursor.reset(plan);
        reader.odometer.reset();
        return reader;
    }

    pub fn reset(self: *StepFaultReader, plan: StepFaultPlan) void {
        if (!self.was_reset) {
            self.initial_stream_reached = self.odometer.reachedPlannedStreamFault(self.initial_plan);
            self.initial_disk_reached = self.odometer.reachedPlannedDiskFault(self.initial_plan);
            self.was_reset = true;
        }
        self.cursor.reset(plan);
        self.odometer.reset();
    }

    pub fn addStreamFaultRule(self: *StepFaultReader, rule: StreamFaultRule) error{RuleCapacityExceeded}!void {
        return self.cursor.addStreamFaultRule(rule);
    }

    pub fn nextStreamOp(self: *StepFaultReader) StreamOpOutcome {
        return self.cursor.nextStreamOp(&self.odometer);
    }

    pub fn nextStreamOpOn(self: *StepFaultReader, channel: StreamChannel) StreamOpOutcome {
        return self.cursor.nextStreamOpOn(channel, &self.odometer);
    }

    pub fn nextDiskOp(self: *StepFaultReader) DiskOpOutcome {
        return self.cursor.nextDiskOp(&self.odometer);
    }

    pub fn reachedPlannedStreamFault(self: *const StepFaultReader) bool {
        return self.odometer.reachedPlannedStreamFault(self.cursor.plan);
    }

    pub fn reachedPlannedDiskFault(self: *const StepFaultReader) bool {
        return self.odometer.reachedPlannedDiskFault(self.cursor.plan);
    }

    pub fn reachedInitialPlannedStreamFault(self: *const StepFaultReader) bool {
        if (self.was_reset) return self.initial_stream_reached;
        return self.odometer.reachedPlannedStreamFault(self.initial_plan);
    }

    pub fn reachedInitialPlannedDiskFault(self: *const StepFaultReader) bool {
        if (self.was_reset) return self.initial_disk_reached;
        return self.odometer.reachedPlannedDiskFault(self.initial_plan);
    }
};

pub const StepFailingAllocator = struct {
    inner: std.testing.FailingAllocator,
    odometer: ?*StepOdometer = null,
    step_armed_fail_index: ?u16 = null,
    step_alloc_attempts: u32 = 0,

    pub fn init(backing_allocator: std.mem.Allocator) StepFailingAllocator {
        return .{
            .inner = std.testing.FailingAllocator.init(backing_allocator, .{}),
        };
    }

    pub fn attachOdometer(self: *StepFailingAllocator, odometer: *StepOdometer) void {
        self.odometer = odometer;
    }

    pub fn clearOdometer(self: *StepFailingAllocator) void {
        self.odometer = null;
    }

    pub fn armStep(self: *StepFailingAllocator, fail_on_nth_alloc: ?u16) void {
        const normalized: ?u16 = if (fail_on_nth_alloc) |idx|
            (if (idx == StepFaultPlan.no_oom) null else idx)
        else
            null;

        self.step_armed_fail_index = normalized;
        self.step_alloc_attempts = 0;
        self.inner.alloc_index = 0;
        self.inner.resize_index = 0;
        self.inner.has_induced_failure = false;
        self.inner.fail_index = std.math.maxInt(usize);
        self.inner.resize_fail_index = std.math.maxInt(usize);
    }

    pub fn disarm(self: *StepFailingAllocator) void {
        self.step_armed_fail_index = null;
        self.step_alloc_attempts = 0;
        self.inner.alloc_index = 0;
        self.inner.resize_index = 0;
        self.inner.fail_index = std.math.maxInt(usize);
        self.inner.resize_fail_index = std.math.maxInt(usize);
    }

    pub fn hasInducedFailure(self: StepFailingAllocator) bool {
        return self.inner.has_induced_failure;
    }

    pub fn allocatedBytes(self: StepFailingAllocator) usize {
        return self.inner.allocated_bytes;
    }

    pub fn freedBytes(self: StepFailingAllocator) usize {
        return self.inner.freed_bytes;
    }

    pub fn liveBytes(self: StepFailingAllocator) usize {
        return self.inner.allocated_bytes - self.inner.freed_bytes;
    }

    pub fn allocator(self: *StepFailingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn alloc(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        return_address: usize,
    ) ?[*]u8 {
        const self: *StepFailingAllocator = @ptrCast(@alignCast(ctx));
        const attempt_idx = self.step_alloc_attempts;
        self.step_alloc_attempts +|= 1;
        if (self.odometer) |odo| {
            _ = odo.recordAllocOp();
        }
        if (self.step_armed_fail_index) |fail_idx| {
            if (attempt_idx >= @as(u32, fail_idx)) {
                self.inner.has_induced_failure = true;
                if (self.odometer) |odo| {
                    odo.oom_injected = true;
                }
                return null;
            }
        }
        const inner_alloc = self.inner.allocator();
        return inner_alloc.vtable.alloc(inner_alloc.ptr, len, alignment, return_address);
    }

    fn resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        return_address: usize,
    ) bool {
        const self: *StepFailingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            return false;
        }
        const inner_alloc = self.inner.allocator();
        return inner_alloc.vtable.resize(inner_alloc.ptr, memory, alignment, new_len, return_address);
    }

    fn remap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        return_address: usize,
    ) ?[*]u8 {
        const self: *StepFailingAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            return null;
        }
        const inner_alloc = self.inner.allocator();
        return inner_alloc.vtable.remap(inner_alloc.ptr, memory, alignment, new_len, return_address);
    }

    fn free(
        ctx: *anyopaque,
        old_mem: []u8,
        alignment: std.mem.Alignment,
        return_address: usize,
    ) void {
        const self: *StepFailingAllocator = @ptrCast(@alignCast(ctx));
        const inner_alloc = self.inner.allocator();
        inner_alloc.vtable.free(inner_alloc.ptr, old_mem, alignment, return_address);
    }
};

pub const NearLimitConfig = struct {
    u32_id_start: u32 = std.math.maxInt(u32) - 2,
    u64_incarnation_start: u64 = std.math.maxInt(u64) - 2,
    capacity_slack: usize = 1,

    pub fn u32CeilingMinus(headroom: u32) u32 {
        return std.math.maxInt(u32) -| headroom;
    }

    pub fn u64CeilingMinus(headroom: u64) u64 {
        return std.math.maxInt(u64) -| headroom;
    }

    pub fn initialFillForCapacity(self: NearLimitConfig, max_capacity: usize) usize {
        return max_capacity -| self.capacity_slack;
    }
};

pub const Env = struct {
    clock: VirtualClock = .{},
    prng: std.Random.SplitMix64,
    alloc: StepFailingAllocator,
    faults: StepFaultCursor = .{},
    odometer: StepOdometer = .{},

    pub const Config = struct {
        seed: u64 = 0x517e_ba70_d37e_5eed,
        backing_allocator: ?std.mem.Allocator = null,
        initial_mono_ns: u64 = 0,
        initial_wall_ns: i64 = 0,
    };

    pub fn init(cfg: Config) Env {
        const backing = cfg.backing_allocator orelse if (builtin.is_test)
            std.testing.allocator
        else
            @panic("Env.init outside test binaries requires an explicit Config.backing_allocator");
        return .{
            .clock = VirtualClock.init(cfg.initial_mono_ns, cfg.initial_wall_ns),
            .prng = std.Random.SplitMix64.init(cfg.seed),
            .alloc = StepFailingAllocator.init(backing),
            .faults = .{},
            .odometer = .{},
        };
    }

    pub fn initSeeded(seed: u64) Env {
        return init(.{ .seed = seed });
    }

    pub fn beginStep(self: *Env, plan: StepFaultPlan) void {
        self.odometer.reset();
        self.clock.advance(plan.mono_delta_ns, plan.wall_delta_ns);
        self.faults.reset(plan);
        self.alloc.attachOdometer(&self.odometer);
        self.alloc.armStep(plan.oomIndex());
    }

    pub fn endStep(self: *Env) StepOdometer {
        if (self.alloc.hasInducedFailure()) {
            self.odometer.oom_injected = true;
        }
        self.alloc.disarm();
        self.alloc.clearOdometer();
        return self.odometer;
    }

    pub fn allocator(self: *Env) std.mem.Allocator {
        self.alloc.attachOdometer(&self.odometer);
        return self.alloc.allocator();
    }

    pub fn nextU64(self: *Env) u64 {
        return self.prng.next();
    }

    pub fn beginStepWithStreamRules(
        self: *Env,
        plan: StepFaultPlan,
        rules: []const StreamFaultRule,
    ) error{RuleCapacityExceeded}!void {
        if (rules.len > StepFaultCursor.max_extra_stream_rules) return error.RuleCapacityExceeded;
        self.beginStep(plan);
        for (rules) |rule| {
            self.faults.addStreamFaultRule(rule) catch unreachable;
        }
    }

    pub fn addStreamFaultRule(self: *Env, rule: StreamFaultRule) error{RuleCapacityExceeded}!void {
        try self.faults.addStreamFaultRule(rule);
    }

    pub fn nextStreamOp(self: *Env) StreamOpOutcome {
        return self.faults.nextStreamOp(&self.odometer);
    }

    pub fn nextStreamOpOn(self: *Env, channel: StreamChannel) StreamOpOutcome {
        return self.faults.nextStreamOpOn(channel, &self.odometer);
    }

    pub fn nextDiskOp(self: *Env) DiskOpOutcome {
        return self.faults.nextDiskOp(&self.odometer);
    }

    pub fn simIo(self: *Env) SimIo {
        return SimIo.init(&self.clock);
    }
};

pub const fault_stream = @import("fault_stream.zig");
pub const sim_io = @import("sim_io.zig");
pub const FaultReader = fault_stream.FaultReader;
pub const FaultWriter = fault_stream.FaultWriter;
pub const HostPolicy = sim_io.HostPolicy;
pub const HostPolicyCounters = sim_io.HostPolicyCounters;
pub const isLoopbackIp = sim_io.isLoopbackIp;
pub const SimIo = sim_io.SimIo;

pub const checkAllAllocationFailures = std.testing.checkAllAllocationFailures;

test "VirtualClock forward monotonic and signed wall-clock jumps" {
    var clock = VirtualClock.init(1_000, 1_700_000_000_000_000_000);
    clock.advance(500, -2_000_000_000);
    try std.testing.expectEqual(@as(u64, 1_500), clock.nowMonoNs());
    try std.testing.expectEqual(@as(i64, 1_699_999_998_000_000_000), clock.nowWallNs());

    clock.advance(std.math.maxInt(u64), std.math.minInt(i64));
    clock.jumpWall(std.math.minInt(i64));
    try std.testing.expectEqual(std.math.maxInt(u64), clock.nowMonoNs());
    try std.testing.expectEqual(std.math.minInt(i64), clock.nowWallNs());
}

test "Env step-scoped OOM, stream/disk faults, and StepOdometer stripUnreached" {
    var env = Env.init(.{
        .seed = 0x1234_5678_9abc_def0,
        .backing_allocator = std.testing.allocator,
        .initial_mono_ns = 100,
        .initial_wall_ns = 1_000,
    });

    const plan = StepFaultPlan{
        .mono_delta_ns = 50,
        .wall_delta_ns = -20,
        .oom_on_nth_alloc = 1,
        .stream_fault_kind = @backingInt(StreamFaultKind.partial),
        .stream_target_op = 0,
        .stream_max_bytes = 7,
        .disk_fault_kind = @backingInt(DiskFaultKind.fsync_err),
        .disk_target_op = 1,
    };
    env.beginStep(plan);

    try std.testing.expectEqual(@as(u64, 150), env.clock.nowMonoNs());
    try std.testing.expectEqual(@as(i64, 980), env.clock.nowWallNs());

    const a = env.allocator();
    const first_buf = try a.alloc(u8, 16);
    defer a.free(first_buf);

    try std.testing.expect(!a.resize(first_buf, 32));

    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 32));
    try std.testing.expect(env.alloc.hasInducedFailure());

    try std.testing.expectEqual(StreamOpOutcome{ .allow = 7 }, env.nextStreamOp());
    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, env.nextStreamOp());

    try std.testing.expectEqual(DiskOpOutcome.allow, env.nextDiskOp());
    try std.testing.expectEqual(DiskOpOutcome.fsync_err, env.nextDiskOp());

    const odo1 = env.endStep();
    try std.testing.expectEqual(@as(u32, 2), odo1.alloc_ops);
    try std.testing.expectEqual(@as(u32, 2), odo1.stream_ops);
    try std.testing.expectEqual(@as(u32, 2), odo1.disk_ops);
    try std.testing.expect(odo1.oom_injected);
    try std.testing.expect(env.alloc.hasInducedFailure());
    try std.testing.expect(odo1.reachedAlloc(0));
    try std.testing.expect(odo1.reachedAlloc(1));
    try std.testing.expect(!odo1.reachedAlloc(2));

    try std.testing.expectEqual(plan, plan.stripUnreached(odo1));
    try std.testing.expectEqual(plan, StepFaultPlan.fromBytes(plan.toBytes()));

    const unreached_plan = StepFaultPlan{
        .oom_on_nth_alloc = 5,
        .stream_fault_kind = 99,
        .stream_target_op = 0,
        .disk_fault_kind = @backingInt(DiskFaultKind.crash_now),
        .disk_target_op = 2,
    };
    env.beginStep(unreached_plan);
    _ = env.nextStreamOp();
    const odo2 = env.endStep();
    try std.testing.expect(!odo2.oom_injected);
    try std.testing.expect(!env.alloc.hasInducedFailure());

    const stripped = unreached_plan.stripUnreached(odo2);
    try std.testing.expectEqual(@as(?u16, null), stripped.oomIndex());
    try std.testing.expectEqual(StreamFaultKind.none, stripped.streamKind());
    try std.testing.expectEqual(@as(u8, 0), stripped.stream_fault_kind);
    try std.testing.expectEqual(DiskFaultKind.none, stripped.diskKind());
}

test "StepFailingAllocator counts failed backing allocations toward armed op index" {
    var backing: [32]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var env = Env.init(.{
        .backing_allocator = fba.allocator(),
    });

    const plan = StepFaultPlan.withOom(1);
    env.beginStep(plan);
    const a = env.allocator();

    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 64));
    try std.testing.expect(!env.alloc.hasInducedFailure());
    try std.testing.expect(!env.odometer.oom_injected);

    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 8));
    try std.testing.expect(env.alloc.hasInducedFailure());

    const odo = env.endStep();
    try std.testing.expect(odo.oom_injected);
    try std.testing.expect(env.alloc.hasInducedFailure());
    try std.testing.expectEqual(@as(u32, 2), odo.alloc_ops);
    try std.testing.expect(odo.reachedAlloc(1));
    try std.testing.expectEqual(plan, plan.stripUnreached(odo));
}

test "Env deterministic replay parity across identical seeds and plans" {
    const plans = [_]StepFaultPlan{
        StepFaultPlan.withClock(250, -100),
        StepFaultPlan.withStreamFault(.would_block, 0, 0),
        StepFaultPlan.withDiskFault(.torn_write, 0, 12),
        StepFaultPlan.withOom(0),
    };

    var env_a = Env.initSeeded(0xfeed_face_cafe_beef);
    var env_b = Env.initSeeded(0xfeed_face_cafe_beef);

    for (plans) |p| {
        env_a.beginStep(p);
        env_b.beginStep(p);

        try std.testing.expectEqual(env_a.clock.nowMonoNs(), env_b.clock.nowMonoNs());
        try std.testing.expectEqual(env_a.clock.nowWallNs(), env_b.clock.nowWallNs());
        try std.testing.expectEqual(env_a.nextU64(), env_b.nextU64());
        try std.testing.expectEqual(env_a.nextStreamOp(), env_b.nextStreamOp());
        try std.testing.expectEqual(env_a.nextDiskOp(), env_b.nextDiskOp());

        const alloc_a = env_a.allocator().alloc(u8, 8);
        const alloc_b = env_b.allocator().alloc(u8, 8);
        if (alloc_a) |buf_a| {
            const buf_b = try alloc_b;
            env_a.allocator().free(buf_a);
            env_b.allocator().free(buf_b);
        } else |err_a| {
            try std.testing.expectError(err_a, alloc_b);
        }

        try std.testing.expectEqual(env_a.endStep(), env_b.endStep());
    }
}

test "NearLimitConfig helpers" {
    const cfg: NearLimitConfig = .{};
    try std.testing.expectEqual(std.math.maxInt(u32) - 2, cfg.u32_id_start);
    try std.testing.expectEqual(std.math.maxInt(u64) - 2, cfg.u64_incarnation_start);
    try std.testing.expectEqual(@as(usize, 15), cfg.initialFillForCapacity(16));
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32) - 4), NearLimitConfig.u32CeilingMinus(4));
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64) - 4), NearLimitConfig.u64CeilingMinus(4));
}

test "StepFailingAllocator blocks growing resize when armed while allowing shrinking resize" {
    var backing: [128]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var sfa = StepFailingAllocator.init(fba.allocator());
    const a = sfa.allocator();

    sfa.armStep(1);
    const buf = try a.alloc(u8, 16);
    try std.testing.expect(!a.resize(buf, 32));
    try std.testing.expect(a.resize(buf, 8));
    a.free(buf[0..8]);
    sfa.disarm();
}

test "StepFaultPlan directional channels and multi-fault StreamFaultRule evaluation" {
    var env = Env.initSeeded(0x1111_2222);

    const plan = StepFaultPlan.withChannelStreamFault(.read, .rst, 1, 0);
    try std.testing.expectEqual(StreamChannel.read, plan.streamChannel());
    try std.testing.expectEqual(plan, StepFaultPlan.fromBytes(plan.toBytes()));

    try env.beginStepWithStreamRules(plan, &.{
        .{ .channel = .write, .kind = .partial, .target_op = 0, .max_bytes = 3 },
        .{ .channel = .read, .kind = .would_block, .target_op = 0, .repeat_extra = 1 },
        .{ .channel = .write, .kind = .peer_eof, .target_op = 2 },
    });

    try std.testing.expectEqual(StreamOpOutcome{ .allow = 3 }, env.nextStreamOpOn(.write));
    try std.testing.expectEqual(StreamOpOutcome.would_block, env.nextStreamOpOn(.read));
    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, env.nextStreamOpOn(.write));
    try std.testing.expectEqual(StreamOpOutcome.rst, env.nextStreamOpOn(.read));
    try std.testing.expectEqual(StreamOpOutcome.peer_eof, env.nextStreamOpOn(.write));

    const odo = env.endStep();
    try std.testing.expectEqual(@as(u32, 5), odo.stream_ops);
    try std.testing.expectEqual(@as(u32, 2), odo.stream_read_ops);
    try std.testing.expectEqual(@as(u32, 3), odo.stream_write_ops);
    try std.testing.expect(odo.reachedStreamOn(.read, 1));
    try std.testing.expect(!odo.reachedStreamOn(.read, 2));
    try std.testing.expect(odo.reachedStreamOn(.write, 2));
    try std.testing.expectEqual(plan, plan.stripUnreached(odo));

    const unreached_read = StepFaultPlan.withChannelStreamFault(.read, .rst, 5, 0);
    const stripped = unreached_read.stripUnreached(odo);
    try std.testing.expectEqual(StreamFaultKind.none, stripped.streamKind());
    try std.testing.expectEqual(StreamChannel.any, stripped.streamChannel());
}

test "Env.beginStepWithStreamRules is atomic on RuleCapacityExceeded" {
    var env = Env.init(.{ .backing_allocator = std.testing.allocator, .seed = 0xBEEF });
    env.beginStep(.{ .mono_delta_ns = 42 });
    _ = env.nextStreamOpOn(.read);
    try std.testing.expectEqual(@as(u64, 42), env.clock.nowMonoNs());
    try std.testing.expectEqual(@as(u32, 1), env.odometer.stream_read_ops);

    const too_many: [StepFaultCursor.max_extra_stream_rules + 1]StreamFaultRule = @splat(.{ .kind = .rst });
    try std.testing.expectError(
        error.RuleCapacityExceeded,
        env.beginStepWithStreamRules(.{ .mono_delta_ns = 999 }, &too_many),
    );
    try std.testing.expectEqual(@as(u64, 42), env.clock.nowMonoNs());
    try std.testing.expectEqual(@as(u32, 1), env.odometer.stream_read_ops);
}

test "StepFaultPlan chainable builders combine clock, OOM, stream, and disk directives" {
    const combined = StepFaultPlan.withClockDeltas(1_000, -250)
        .andOom(2)
        .andChannelStreamFault(.write, .partial, 1, 64)
        .andDiskFault(.torn_write, 3, 128);

    try std.testing.expectEqual(@as(u64, 1_000), combined.mono_delta_ns);
    try std.testing.expectEqual(@as(i64, -250), combined.wall_delta_ns);
    try std.testing.expectEqual(@as(?u16, 2), combined.oomIndex());
    try std.testing.expectEqual(StreamChannel.write, combined.streamChannel());
    try std.testing.expectEqual(StreamFaultKind.partial, combined.streamKind());
    try std.testing.expectEqual(@as(u16, 1), combined.stream_target_op);
    try std.testing.expectEqual(@as(u32, 64), combined.stream_max_bytes);
    try std.testing.expectEqual(DiskFaultKind.torn_write, combined.diskKind());
    try std.testing.expectEqual(@as(u16, 3), combined.disk_target_op);
    try std.testing.expectEqual(@as(u16, 128), combined.disk_max_bytes);

    const updated = combined
        .andMonoDelta(5_000)
        .andWallDelta(500)
        .andOom(null)
        .andStreamFault(.rst, 4, 0);
    try std.testing.expectEqual(@as(u64, 5_000), updated.mono_delta_ns);
    try std.testing.expectEqual(@as(i64, 500), updated.wall_delta_ns);
    try std.testing.expectEqual(@as(?u16, null), updated.oomIndex());
    try std.testing.expectEqual(StreamChannel.any, updated.streamChannel());
    try std.testing.expectEqual(StreamFaultKind.rst, updated.streamKind());
    try std.testing.expectEqual(@as(u16, 4), updated.stream_target_op);
    try std.testing.expectEqual(@as(u32, 0), updated.stream_max_bytes);
    try std.testing.expectEqual(DiskFaultKind.torn_write, updated.diskKind());
    try std.testing.expectEqual(@as(u16, 3), updated.disk_target_op);
    try std.testing.expectEqual(@as(u16, 128), updated.disk_max_bytes);

    const oom_with_clock = StepFaultPlan.withOom(0).andClock(42, -7);
    try std.testing.expectEqual(@as(u64, 42), oom_with_clock.mono_delta_ns);
    try std.testing.expectEqual(@as(i64, -7), oom_with_clock.wall_delta_ns);
    try std.testing.expectEqual(@as(?u16, 0), oom_with_clock.oomIndex());

    try std.testing.expectEqual(combined, StepFaultPlan.fromBytes(combined.toBytes()));
}

test "StepFaultReader owns per-step odometer and tracks planned stream/disk fault reachability" {
    const plan = StepFaultPlan.withChannelStreamFault(.read, .rst, 1, 0)
        .andDiskFault(.fsync_err, 0, 0);
    var reader = StepFaultReader.init(plan);

    try std.testing.expect(!reader.reachedPlannedStreamFault());
    try std.testing.expect(!reader.reachedPlannedDiskFault());

    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, reader.nextStreamOpOn(.write));
    try std.testing.expect(!reader.reachedPlannedStreamFault());

    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, reader.nextStreamOpOn(.read));
    try std.testing.expect(!reader.reachedPlannedStreamFault());
    try std.testing.expectEqual(StreamOpOutcome.rst, reader.nextStreamOpOn(.read));
    try std.testing.expect(reader.reachedPlannedStreamFault());
    try std.testing.expectEqual(@as(u32, 3), reader.odometer.stream_ops);
    try std.testing.expectEqual(@as(u32, 2), reader.odometer.stream_read_ops);
    try std.testing.expectEqual(@as(u32, 1), reader.odometer.stream_write_ops);

    try std.testing.expectEqual(DiskOpOutcome.fsync_err, reader.nextDiskOp());
    try std.testing.expect(reader.reachedPlannedDiskFault());

    reader.reset(.none);
    try std.testing.expectEqual(@as(u32, 0), reader.odometer.stream_ops);
    try std.testing.expectEqual(@as(u32, 0), reader.odometer.disk_ops);
    try std.testing.expect(!reader.reachedPlannedStreamFault());
    try std.testing.expect(!reader.reachedPlannedDiskFault());
}
