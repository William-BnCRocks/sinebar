const std = @import("std");
const builtin = @import("builtin");

/// Dual-clock deterministic time source tracking monotonic nanoseconds (`u64`)
/// and signed wall-clock nanoseconds (`i64`, supporting backward NTP/clock jumps).
///
/// Under `ShadowRunner`, `Sut.init` and `Sut.step` must treat `env.clock` as read-only
/// (`sut_clock_mutation` invariant): drive all monotonic advances and wall-clock
/// jumps declaratively via `TraceStep.fault_plan` (`StepFaultPlan.withClock` /
/// `andClock`) rather than mutating `env.clock` directly inside the SUT.
pub const VirtualClock = struct {
    mono_ns: u64 = 0,
    wall_ns: i64 = 0,

    pub fn init(initial_mono_ns: u64, initial_wall_ns: i64) VirtualClock {
        return .{
            .mono_ns = initial_mono_ns,
            .wall_ns = initial_wall_ns,
        };
    }

    /// Advances the monotonic clock forward (saturating at `maxInt(u64)`) and
    /// adjusts the wall clock by a signed nanosecond delta (saturating at `i64` bounds).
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

/// Direction/channel selector for stream fault injection.
pub const StreamChannel = enum(u8) {
    /// Matches any stream operation using the global per-step stream counter.
    any = 0,
    /// Matches read-side stream operations using the read-channel counter.
    read = 1,
    /// Matches write-side stream operations using the write-channel counter.
    write = 2,
};

/// Step-local odometer recording faultable operations, reached fault-point
/// bitmasks (indices `0..63`), and whether an armed step-scoped OOM fired.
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

    /// Returns `true` iff `plan` armed a stream fault and this odometer reached
    /// its target operation index on its configured channel.
    pub fn reachedPlannedStreamFault(self: StepOdometer, plan: StepFaultPlan) bool {
        if (plan.streamKind() == .none) return false;
        return self.reachedStreamOn(plan.streamChannel(), plan.stream_target_op);
    }

    /// Returns `true` iff `plan` armed a disk fault and this odometer reached
    /// its target operation index.
    pub fn reachedPlannedDiskFault(self: StepOdometer, plan: StepFaultPlan) bool {
        if (plan.diskKind() == .none) return false;
        return self.reachedDisk(plan.disk_target_op);
    }
};

pub const StreamFaultKind = enum(u8) {
    none = 0,
    /// Caps the operation to `max_bytes`. When `max_bytes == 0`, adapters
    /// (`FaultReader` / `FaultWriter`) return a 0-byte short transfer without
    /// signaling EOF or error (equivalent to `.would_block` for one op).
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

/// Fixed-width, SBTR-serializable step-scoped fault directive.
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

    /// Alias for `withClock` emphasizing independent monotonic and wall deltas.
    pub fn withClockDeltas(mono_delta_ns: u64, wall_delta_ns: i64) StepFaultPlan {
        return withClock(mono_delta_ns, wall_delta_ns);
    }

    /// Returns a copy of `self` with both clock deltas updated.
    pub fn andClock(self: StepFaultPlan, mono_delta_ns: u64, wall_delta_ns: i64) StepFaultPlan {
        var out = self;
        out.mono_delta_ns = mono_delta_ns;
        out.wall_delta_ns = wall_delta_ns;
        return out;
    }

    /// Returns a copy of `self` with `mono_delta_ns` updated.
    pub fn andMonoDelta(self: StepFaultPlan, mono_delta_ns: u64) StepFaultPlan {
        var out = self;
        out.mono_delta_ns = mono_delta_ns;
        return out;
    }

    /// Returns a copy of `self` with `wall_delta_ns` updated.
    pub fn andWallDelta(self: StepFaultPlan, wall_delta_ns: i64) StepFaultPlan {
        var out = self;
        out.wall_delta_ns = wall_delta_ns;
        return out;
    }

    /// Returns a copy of `self` with step-scoped OOM fault targeting updated.
    pub fn andOom(self: StepFaultPlan, nth_alloc: ?u16) StepFaultPlan {
        var out = self;
        out.oom_on_nth_alloc = nth_alloc orelse no_oom;
        return out;
    }

    /// Returns a copy of `self` with a stream fault on `.any` channel updated.
    pub fn andStreamFault(
        self: StepFaultPlan,
        kind: StreamFaultKind,
        target_op: u16,
        max_bytes: u32,
    ) StepFaultPlan {
        return self.andChannelStreamFault(.any, kind, target_op, max_bytes);
    }

    /// Returns a copy of `self` with a channel-scoped stream fault updated.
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

    /// Returns a copy of `self` with a disk fault updated.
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

    /// Strips fault directives that were not reached according to `odometer`,
    /// normalizing unknown fault tags and reserved bytes in O(1).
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

    /// Encodes the 32-byte plan in explicit little-endian wire order for portable SBTR storage.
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

    /// Decodes a 32-byte little-endian SBTR fault plan.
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

/// Additional step-scoped directional stream fault rule attached via
/// `StepFaultCursor.addStreamFaultRule` / `Env.addStreamFaultRule` to inject
/// multiple distinct or repeated stream faults within a single step.
pub const StreamFaultRule = struct {
    channel: StreamChannel = .any,
    kind: StreamFaultKind = .none,
    target_op: u16 = 0,
    max_bytes: u32 = std.math.maxInt(u32),
    /// Number of additional consecutive operations after `target_op` on
    /// `channel` that also trigger this fault (`0` = fire on `target_op` only).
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

/// Step-local cursor evaluating pure stream and disk fault decisions.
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

/// Step-local fault reader pairing a `StepFaultCursor` with its own
/// `StepOdometer`. Pure `Model.step` implementations can accept
/// `*StepFaultReader` to evaluate stream and disk faults without manually
/// managing an odometer, while runners can inspect `odometer` after the step
/// to track model-tier fault reachability.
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

/// Step-scoped wrapper over `std.testing.FailingAllocator` that resets its
/// per-step allocation attempt counter via `armStep(?u16)` / `disarm()` while
/// preserving cumulative allocation/deallocation byte accounting across the run.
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

    /// Arms a 0-based allocation failure from allocation attempt `fail_on_nth_alloc`
    /// onward for the current step (sticky until `disarm()` or the next `armStep()`,
    /// matching `std.testing.FailingAllocator`). Growing `resize`/`remap` calls always
    /// return `false`/`null` (armed or unarmed) so `StepOdometer.alloc_ops` and replay
    /// remain identical across armed, unarmed, and shrunken runs.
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

    /// Disarms step-scoped allocation failures for subsequent allocations without
    /// clearing `hasInducedFailure()` from the completed step (which is reset by
    /// the next `armStep()`).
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

/// High-watermark configuration for paired `Model.initNearLimit(cfg)` and
/// `SUT.initNearLimit(cfg)` constructors to exercise counter wraparound and
/// table-capacity boundaries within a few steps.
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

/// Concrete, zero-heap deterministic environment seam owning `VirtualClock`,
/// `std.Random.SplitMix64`, `StepFailingAllocator`, `StepFaultCursor`, and
/// `StepOdometer`. Keep `Env` pinned in place once `allocator()` is handed out.
pub const Env = struct {
    clock: VirtualClock = .{},
    prng: std.Random.SplitMix64,
    alloc: StepFailingAllocator,
    faults: StepFaultCursor = .{},
    odometer: StepOdometer = .{},

    pub const Config = struct {
        seed: u64 = 0x517e_ba70_d37e_5eed,
        /// Defaults to `std.testing.allocator` inside `zig test` binaries when `null`.
        /// Non-test executables (such as standalone fuzzer or child replay runners)
        /// must supply an explicit backing allocator.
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

    /// Resets the step-local odometer, advances the dual clock by `plan`'s
    /// deltas, and arms the step-scoped allocator and I/O fault cursor.
    pub fn beginStep(self: *Env, plan: StepFaultPlan) void {
        self.odometer.reset();
        self.clock.advance(plan.mono_delta_ns, plan.wall_delta_ns);
        self.faults.reset(plan);
        self.alloc.attachOdometer(&self.odometer);
        self.alloc.armStep(plan.oomIndex());
    }

    /// Disarms the step-scoped allocator after a step completes and returns
    /// the recorded `StepOdometer` snapshot (including `oom_injected`) for that step.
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

    /// Returns a `SimIo` adapter bound to this `Env`'s `VirtualClock`.
    /// Note: inside `ShadowRunner`, `Sut.step` must not mutate `env.clock`
    /// directly (`sut_clock_mutation` invariant); use a standalone `VirtualClock`
    /// with `SimIo.init(&clock)` when driving `std.Io.sleep` retry loops.
    pub fn simIo(self: *Env) SimIo {
        return SimIo.init(&self.clock);
    }
};

/// `std.Io.Reader` adapter gating reads through `Env.nextStreamOpOn(channel)`
/// (default `.read`).
///
/// Fault mapping:
/// - `.allow(max_bytes)`: streams up to `max_bytes` bytes from the backing
///   slice or inner `*std.Io.Reader`. Note that `StreamFaultKind.partial` with
///   `max_bytes == 0` returns `0` bytes without `error.EndOfStream` (equivalent
///   to `.would_block` for one read operation).
/// - `.would_block`: returns `0` bytes.
/// - `.peer_eof`: returns `error.EndOfStream`.
/// - `.rst`: returns `error.ReadFailed`.
///
/// Pass an empty `interface_buffer` (`&.{}`) for unbuffered per-read fault
/// injection, or a caller-provided buffer. Keep `FaultReader` pinned in place
/// once `&reader.interface` is handed out.
pub const FaultReader = struct {
    env_inst: *Env,
    source: Source,
    channel: StreamChannel = .read,
    last_outcome: ?StreamOpOutcome = null,
    interface: std.Io.Reader,

    pub const Source = union(enum) {
        slice: struct {
            bytes: []const u8,
            pos: usize = 0,
        },
        inner: *std.Io.Reader,
    };

    const vtable: std.Io.Reader.VTable = .{
        .stream = stream,
    };

    pub fn initSlice(env_inst: *Env, bytes: []const u8, interface_buffer: []u8) FaultReader {
        return .{
            .env_inst = env_inst,
            .source = .{ .slice = .{ .bytes = bytes } },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    pub fn initReader(env_inst: *Env, inner: *std.Io.Reader, interface_buffer: []u8) FaultReader {
        return .{
            .env_inst = env_inst,
            .source = .{ .inner = inner },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    pub fn reader(self: *FaultReader) *std.Io.Reader {
        return &self.interface;
    }

    fn stream(
        r: *std.Io.Reader,
        w: *std.Io.Writer,
        limit: std.Io.Limit,
    ) std.Io.Reader.StreamError!usize {
        const self: *FaultReader = @fieldParentPtr("interface", r);
        const outcome = self.env_inst.nextStreamOpOn(self.channel);
        self.last_outcome = outcome;
        switch (outcome) {
            .rst => return error.ReadFailed,
            .peer_eof => return error.EndOfStream,
            .would_block => return 0,
            .allow => |max_bytes| {
                if (max_bytes == 0) return 0;
                const eff_limit = limit.min(.limited(max_bytes));
                switch (self.source) {
                    .slice => |*slice_src| {
                        if (slice_src.pos >= slice_src.bytes.len) return error.EndOfStream;
                        const avail = eff_limit.sliceConst(slice_src.bytes[slice_src.pos..]);
                        if (avail.len == 0) return 0;
                        const n = try w.write(avail);
                        slice_src.pos += n;
                        return n;
                    },
                    .inner => |inner_reader| {
                        return inner_reader.stream(w, eff_limit);
                    },
                }
            },
        }
    }
};

/// `std.Io.Writer` adapter gating writes through `Env.nextStreamOpOn(channel)`
/// (default `.write`).
///
/// Fault mapping:
/// - `.allow(max_bytes)`: writes up to `max_bytes` bytes into the backing fixed
///   slice or inner `*std.Io.Writer`. Note that `StreamFaultKind.partial` with
///   `max_bytes == 0` consumes `0` bytes without `error.WriteFailed` (equivalent
///   to `.would_block` for one write operation).
/// - `.would_block`: returns `0` bytes consumed.
/// - `.peer_eof`, `.rst`: returns `error.WriteFailed`.
///
/// Pass an empty `interface_buffer` (`&.{}`) for unbuffered per-write fault
/// injection, or a caller-provided staging buffer. Keep `FaultWriter` pinned in
/// place once `&writer.interface` is handed out.
pub const FaultWriter = struct {
    env_inst: *Env,
    sink: Sink,
    channel: StreamChannel = .write,
    last_outcome: ?StreamOpOutcome = null,
    bytes_written: usize = 0,
    interface: std.Io.Writer,

    pub const Sink = union(enum) {
        fixed: struct {
            buf: []u8,
            len: usize = 0,
        },
        inner: *std.Io.Writer,
    };

    const vtable: std.Io.Writer.VTable = .{
        .drain = drain,
        .flush = flush,
    };

    pub fn initFixed(env_inst: *Env, dest: []u8, interface_buffer: []u8) FaultWriter {
        return .{
            .env_inst = env_inst,
            .sink = .{ .fixed = .{ .buf = dest } },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
            },
        };
    }

    pub fn initWriter(env_inst: *Env, inner: *std.Io.Writer, interface_buffer: []u8) FaultWriter {
        return .{
            .env_inst = env_inst,
            .sink = .{ .inner = inner },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
            },
        };
    }

    pub fn writer(self: *FaultWriter) *std.Io.Writer {
        return &self.interface;
    }

    /// Returns bytes committed to the backing slice when initialized via `initFixed`.
    pub fn written(self: *const FaultWriter) []const u8 {
        return switch (self.sink) {
            .fixed => |f| f.buf[0..f.len],
            .inner => &.{},
        };
    }

    fn writeChunkToSink(self: *FaultWriter, bytes: []const u8) std.Io.Writer.Error!usize {
        if (bytes.len == 0) return 0;
        switch (self.sink) {
            .fixed => |*f| {
                const space = f.buf.len - f.len;
                if (space == 0) return error.WriteFailed;
                const n = @min(bytes.len, space);
                @memcpy(f.buf[f.len .. f.len + n], bytes[0..n]);
                f.len += n;
                self.bytes_written += n;
                return n;
            },
            .inner => |inner_w| {
                const n = try inner_w.write(bytes);
                self.bytes_written += n;
                return n;
            },
        }
    }

    fn drain(
        w: *std.Io.Writer,
        data: []const []const u8,
        splat: usize,
    ) std.Io.Writer.Error!usize {
        const self: *FaultWriter = @fieldParentPtr("interface", w);
        const outcome = self.env_inst.nextStreamOpOn(self.channel);
        self.last_outcome = outcome;

        var budget: usize = switch (outcome) {
            .rst, .peer_eof => return error.WriteFailed,
            .would_block => return 0,
            .allow => |max_bytes| max_bytes,
        };
        if (budget == 0) return 0;

        if (self.sink == .fixed) {
            const space = self.sink.fixed.buf.len - self.sink.fixed.len;
            if (space > 0) budget = @min(budget, space);
        }

        // 1. Drain buffered bytes first.
        if (w.end > 0) {
            const to_send = @min(w.end, budget);
            const sent = try self.writeChunkToSink(w.buffer[0..to_send]);
            if (sent < w.end) {
                const rem = w.end - sent;
                std.mem.copyForwards(u8, w.buffer[0..rem], w.buffer[sent..w.end]);
                w.end = rem;
                return 0;
            }
            w.end = 0;
            budget -= sent;
            if (budget == 0) return 0;
        }

        // 2. Drain `data` slices (with last slice repeated `splat` times).
        if (data.len == 0) return 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            if (budget == 0) return consumed;
            const take = @min(slice.len, budget);
            const sent = try self.writeChunkToSink(slice[0..take]);
            consumed += sent;
            budget -= sent;
            if (sent < slice.len) return consumed;
        }

        const pattern = data[data.len - 1];
        if (pattern.len > 0) {
            var i: usize = 0;
            while (i < splat and budget > 0) : (i += 1) {
                const take = @min(pattern.len, budget);
                const sent = try self.writeChunkToSink(pattern[0..take]);
                consumed += sent;
                budget -= sent;
                if (sent < pattern.len) return consumed;
            }
        }
        return consumed;
    }

    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const self: *FaultWriter = @fieldParentPtr("interface", w);
        try std.Io.Writer.defaultFlush(w);
        switch (self.sink) {
            .fixed => {},
            .inner => |inner_w| try inner_w.flush(),
        }
    }
};

/// Declarative host-security policy enforced by `SimIo` across `std.Io`
/// filesystem and network calls on Linux, macOS, and Windows.
///
/// `loopback_only_binds` is enforced uniformly on all platforms. POSIX octal
/// mode enforcement (`max_dir_mode`, `max_file_mode`, where `dirSetFilePermissions`
/// checks `max_file_mode`) and octal mode injection (`inject_insecure_modes`) apply
/// on POSIX targets where `std.Io.File.Permissions` exposes `toMode`/`fromMode`;
/// on Windows, mode checks are a no-op and injected stats use default attributes.
pub const HostPolicy = struct {
    /// When `true`, `dirStat`, `dirStatFile`, and `fileStat` report permissive
    /// modes (`injected_dir_mode` / `injected_file_mode`) so callers can
    /// deterministically test fail-closed permission checks (`0700`/`0600`).
    inject_insecure_modes: bool = false,
    /// Octal POSIX mode injected for directory stats when `inject_insecure_modes` is `true`.
    injected_dir_mode: u16 = 0o755,
    /// Octal POSIX mode injected for file stats when `inject_insecure_modes` is `true`.
    injected_file_mode: u16 = 0o644,
    /// Optional upper-bound POSIX permission mask (for example `0o700`) enforced on
    /// directory creation and permission updates; modes with bits outside this mask
    /// fail closed with `error.AccessDenied`.
    max_dir_mode: ?u16 = null,
    /// Optional upper-bound POSIX permission mask (for example `0o600`) enforced on
    /// file creation and permission updates; modes with bits outside this mask
    /// fail closed with `error.AccessDenied`.
    max_file_mode: ?u16 = null,
    /// When `true`, `netListenIp` and `netBindIp` fail closed with `error.AccessDenied`
    /// for any non-loopback address (`0.0.0.0`, `::`, LAN/bridge IPs).
    loopback_only_binds: bool = false,

    /// Strict local-only preset enforcing `0700` directories, `0600` files,
    /// and loopback-only socket binds.
    pub const strict_local: HostPolicy = .{
        .inject_insecure_modes = false,
        .max_dir_mode = 0o700,
        .max_file_mode = 0o600,
        .loopback_only_binds = true,
    };
};

/// Counters and last-violation diagnostics recorded by `SimIo` under a `HostPolicy`.
pub const HostPolicyCounters = struct {
    non_loopback_bind_attempts: u64 = 0,
    loopback_bind_checks: u64 = 0,
    last_rejected_ip: ?std.Io.net.IpAddress = null,
    insecure_modes_injected: u64 = 0,
    permissive_mode_attempts: u64 = 0,
    last_rejected_mode: ?u16 = null,

    pub fn hasViolations(self: HostPolicyCounters) bool {
        return self.non_loopback_bind_attempts > 0 or self.permissive_mode_attempts > 0;
    }
};

/// Returns `true` iff `address` is an IPv4 loopback (`127.0.0.0/8`), IPv6
/// loopback (`::1`), or IPv4-mapped IPv6 loopback (`::ffff:127.0.0.0/104`).
pub fn isLoopbackIp(address: *const std.Io.net.IpAddress) bool {
    return switch (address.*) {
        .ip4 => |v4| v4.bytes[0] == 127,
        .ip6 => |v6| blk: {
            const is_v6_loopback =
                std.mem.allEqual(u8, v6.bytes[0..15], 0) and v6.bytes[15] == 1;
            if (is_v6_loopback) break :blk true;
            const is_v4_mapped_loopback =
                std.mem.allEqual(u8, v6.bytes[0..10], 0) and
                v6.bytes[10] == 0xff and
                v6.bytes[11] == 0xff and
                v6.bytes[12] == 127;
            break :blk is_v4_mapped_loopback;
        },
    };
}

/// Minimal `std.Io` implementation backed by a `*VirtualClock` and optional
/// declarative `HostPolicy` so production retry loops, timeout logic,
/// permission checks, and loopback bind guards execute deterministically.
///
/// When `inner` is `null`, unsupported `std.Io` operations inherit
/// `std.Io.failing`'s vtable so accidental real-OS I/O fails loudly instead
/// of escaping the simulation. When `inner` is set via `initWrapping`,
/// policy-approved filesystem and socket calls delegate to `inner`.
/// Keep `SimIo` pinned in place once `sim_io.io()` is handed out.
pub const SimIo = struct {
    clock: *VirtualClock,
    policy: HostPolicy = .{},
    inner: ?std.Io = null,
    host_stats: HostPolicyCounters = .{},
    sleep_calls: u64 = 0,
    total_slept_ns: u64 = 0,
    canceled: bool = false,
    max_sleep_calls: ?u64 = null,

    fn forwardSlot(comptime field_name: []const u8) @FieldType(std.Io.VTable, field_name) {
        const FnPtr = @FieldType(std.Io.VTable, field_name);
        const fn_info = @typeInfo(@typeInfo(FnPtr).pointer.child).@"fn";
        const P = fn_info.param_types;
        const R = fn_info.return_type.?;
        return switch (P.len) {
            2 => &struct {
                fn call(userdata: ?*anyopaque, a1: P[1].?) R {
                    const self: *SimIo = @ptrCast(@alignCast(userdata.?));
                    if (self.inner) |inner| return @field(inner.vtable, field_name)(inner.userdata, a1);
                    if (R == void) return;
                    return @field(std.Io.failing.vtable, field_name)(std.Io.failing.userdata, a1);
                }
            }.call,
            3 => &struct {
                fn call(userdata: ?*anyopaque, a1: P[1].?, a2: P[2].?) R {
                    const self: *SimIo = @ptrCast(@alignCast(userdata.?));
                    if (self.inner) |inner| return @field(inner.vtable, field_name)(inner.userdata, a1, a2);
                    if (R == void) return;
                    return @field(std.Io.failing.vtable, field_name)(std.Io.failing.userdata, a1, a2);
                }
            }.call,
            4 => &struct {
                fn call(userdata: ?*anyopaque, a1: P[1].?, a2: P[2].?, a3: P[3].?) R {
                    const self: *SimIo = @ptrCast(@alignCast(userdata.?));
                    if (self.inner) |inner| return @field(inner.vtable, field_name)(inner.userdata, a1, a2, a3);
                    if (R == void) return;
                    return @field(std.Io.failing.vtable, field_name)(std.Io.failing.userdata, a1, a2, a3);
                }
            }.call,
            5 => &struct {
                fn call(userdata: ?*anyopaque, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?) R {
                    const self: *SimIo = @ptrCast(@alignCast(userdata.?));
                    if (self.inner) |inner| return @field(inner.vtable, field_name)(inner.userdata, a1, a2, a3, a4);
                    if (R == void) return;
                    return @field(std.Io.failing.vtable, field_name)(std.Io.failing.userdata, a1, a2, a3, a4);
                }
            }.call,
            6 => &struct {
                fn call(userdata: ?*anyopaque, a1: P[1].?, a2: P[2].?, a3: P[3].?, a4: P[4].?, a5: P[5].?) R {
                    const self: *SimIo = @ptrCast(@alignCast(userdata.?));
                    if (self.inner) |inner| return @field(inner.vtable, field_name)(inner.userdata, a1, a2, a3, a4, a5);
                    if (R == void) return;
                    return @field(std.Io.failing.vtable, field_name)(std.Io.failing.userdata, a1, a2, a3, a4, a5);
                }
            }.call,
            else => @compileError("unsupported std.Io.VTable slot arity: " ++ field_name),
        };
    }

    const vtable: std.Io.VTable = blk: {
        var vt = std.Io.failing.vtable.*;
        // Forward all filesystem and network slots to `inner` when wrapping is active
        // (keeping `std.Io.failing` fallbacks or safe void no-ops when `inner == null`).
        for (std.meta.fieldNames(std.Io.VTable)) |field_name| {
            if (std.mem.startsWith(u8, field_name, "dir") or
                std.mem.startsWith(u8, field_name, "file") or
                std.mem.startsWith(u8, field_name, "net"))
            {
                @field(vt, field_name) = forwardSlot(field_name);
            }
        }
        // Virtual-clock and cancellation overrides (always deterministic, never delegated).
        vt.now = now;
        vt.clockResolution = clockResolution;
        vt.sleep = sleep;
        vt.checkCancel = checkCancel;
        // Streaming file/socket operations via `operate` and batch helpers.
        vt.operate = operate;
        vt.batchAwaitAsync = batchAwaitAsync;
        vt.batchAwaitConcurrent = batchAwaitConcurrent;
        vt.batchCancel = batchCancel;
        // Policy-enforcing overrides.
        vt.dirCreateDir = dirCreateDir;
        vt.dirCreateDirPath = dirCreateDirPath;
        vt.dirCreateDirPathOpen = dirCreateDirPathOpen;
        vt.dirStat = dirStat;
        vt.dirStatFile = dirStatFile;
        vt.dirCreateFile = dirCreateFile;
        vt.dirCreateFileAtomic = dirCreateFileAtomic;
        vt.dirSetPermissions = dirSetPermissions;
        vt.dirSetFilePermissions = dirSetFilePermissions;
        vt.fileStat = fileStat;
        vt.fileSetPermissions = fileSetPermissions;
        vt.netListenIp = netListenIp;
        vt.netBindIp = netBindIp;
        break :blk vt;
    };

    pub fn init(clock: *VirtualClock) SimIo {
        return .{ .clock = clock };
    }

    pub fn initWithPolicy(clock: *VirtualClock, policy: HostPolicy) SimIo {
        return .{
            .clock = clock,
            .policy = policy,
        };
    }

    pub fn initWrapping(clock: *VirtualClock, inner: std.Io, policy: HostPolicy) SimIo {
        return .{
            .clock = clock,
            .policy = policy,
            .inner = inner,
        };
    }

    pub fn io(self: *SimIo) std.Io {
        return .{
            .userdata = self,
            .vtable = &vtable,
        };
    }

    fn isPosixModeDisallowed(perms: std.Io.File.Permissions, max_mode_opt: ?u16) bool {
        const max_mode = max_mode_opt orelse return false;
        if (comptime @hasDecl(std.Io.File.Permissions, "toMode")) {
            const raw_mode: u16 = @intCast(perms.toMode() & 0o7777);
            return (raw_mode & ~max_mode) != 0;
        }
        return false;
    }

    fn checkPosixMode(self: *SimIo, perms: std.Io.File.Permissions, max_mode_opt: ?u16) error{AccessDenied}!void {
        const max_mode = max_mode_opt orelse return;
        if (comptime @hasDecl(std.Io.File.Permissions, "toMode")) {
            const raw_mode: u16 = @intCast(perms.toMode() & 0o7777);
            if ((raw_mode & ~max_mode) != 0) {
                self.host_stats.permissive_mode_attempts +|= 1;
                self.host_stats.last_rejected_mode = raw_mode;
                return error.AccessDenied;
            }
        }
    }

    fn makeInjectedPermissions(mode: u16, is_dir: bool) std.Io.File.Permissions {
        if (comptime @hasDecl(std.Io.File.Permissions, "fromMode")) {
            return std.Io.File.Permissions.fromMode(@intCast(mode & 0o7777));
        }
        return if (is_dir) .default_dir else .default_file;
    }

    fn makeSyntheticStat(self: *const SimIo, kind: std.Io.File.Kind, mode: u16) std.Io.File.Stat {
        const ts: std.Io.Timestamp = .{ .nanoseconds = @as(i96, self.clock.nowWallNs()) };
        return .{
            .inode = 1,
            .nlink = 1,
            .size = 0,
            .permissions = makeInjectedPermissions(mode, kind == .directory),
            .kind = kind,
            .atime = null,
            .mtime = ts,
            .ctime = ts,
            .block_size = 4096,
        };
    }

    fn operate(userdata: ?*anyopaque, operation: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            switch (operation) {
                .file_read_streaming,
                .file_write_streaming,
                .net_read,
                .net_write,
                .net_receive,
                .net_send,
                => return inner.vtable.operate(inner.userdata, operation),
                .device_io_control => {},
            }
        }
        return std.Io.failing.vtable.operate(std.Io.failing.userdata, operation);
    }

    fn batchAwaitAsync(userdata: ?*anyopaque, batch: *std.Io.Batch) std.Io.Cancelable!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            return inner.vtable.batchAwaitAsync(inner.userdata, batch);
        }
        return error.Canceled;
    }

    fn batchAwaitConcurrent(
        userdata: ?*anyopaque,
        batch: *std.Io.Batch,
        timeout: std.Io.Timeout,
    ) std.Io.Batch.AwaitConcurrentError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            return inner.vtable.batchAwaitConcurrent(inner.userdata, batch, timeout);
        }
        return error.ConcurrencyUnavailable;
    }

    fn batchCancel(userdata: ?*anyopaque, batch: *std.Io.Batch) void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            inner.vtable.batchCancel(inner.userdata, batch);
        }
    }

    fn dirCreateDir(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        permissions: std.Io.Dir.Permissions,
    ) std.Io.Dir.CreateDirError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(permissions, self.policy.max_dir_mode);
        if (self.inner) |inner| {
            return inner.vtable.dirCreateDir(inner.userdata, dir, sub_path, permissions);
        }
        return std.Io.failing.vtable.dirCreateDir(std.Io.failing.userdata, dir, sub_path, permissions);
    }

    fn dirCreateDirPath(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        permissions: std.Io.Dir.Permissions,
    ) std.Io.Dir.CreateDirPathError!std.Io.Dir.CreatePathStatus {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(permissions, self.policy.max_dir_mode);
        if (self.inner) |inner| {
            return inner.vtable.dirCreateDirPath(inner.userdata, dir, sub_path, permissions);
        }
        return std.Io.failing.vtable.dirCreateDirPath(std.Io.failing.userdata, dir, sub_path, permissions);
    }

    fn dirCreateDirPathOpen(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        permissions: std.Io.Dir.Permissions,
        open_options: std.Io.Dir.OpenOptions,
    ) std.Io.Dir.CreateDirPathOpenError!std.Io.Dir {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(permissions, self.policy.max_dir_mode);
        if (self.inner) |inner| {
            return inner.vtable.dirCreateDirPathOpen(inner.userdata, dir, sub_path, permissions, open_options);
        }
        return std.Io.failing.vtable.dirCreateDirPathOpen(std.Io.failing.userdata, dir, sub_path, permissions, open_options);
    }

    fn dirStat(userdata: ?*anyopaque, dir: std.Io.Dir) std.Io.Dir.StatError!std.Io.Dir.Stat {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            var st = try inner.vtable.dirStat(inner.userdata, dir);
            if (self.policy.inject_insecure_modes) {
                st.permissions = makeInjectedPermissions(self.policy.injected_dir_mode, true);
                self.host_stats.insecure_modes_injected +|= 1;
            }
            return st;
        }
        if (self.policy.inject_insecure_modes) {
            self.host_stats.insecure_modes_injected +|= 1;
            return self.makeSyntheticStat(.directory, self.policy.injected_dir_mode);
        }
        return std.Io.failing.vtable.dirStat(std.Io.failing.userdata, dir);
    }

    fn dirStatFile(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        options: std.Io.Dir.StatFileOptions,
    ) std.Io.Dir.StatFileError!std.Io.File.Stat {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            var st = try inner.vtable.dirStatFile(inner.userdata, dir, sub_path, options);
            if (self.policy.inject_insecure_modes) {
                const is_dir = st.kind == .directory;
                const mode = if (is_dir) self.policy.injected_dir_mode else self.policy.injected_file_mode;
                st.permissions = makeInjectedPermissions(mode, is_dir);
                self.host_stats.insecure_modes_injected +|= 1;
            }
            return st;
        }
        if (self.policy.inject_insecure_modes) {
            self.host_stats.insecure_modes_injected +|= 1;
            return self.makeSyntheticStat(.file, self.policy.injected_file_mode);
        }
        return std.Io.failing.vtable.dirStatFile(std.Io.failing.userdata, dir, sub_path, options);
    }

    fn dirCreateFile(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        flags: std.Io.Dir.CreateFileOptions,
    ) std.Io.File.OpenError!std.Io.File {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(flags.permissions, self.policy.max_file_mode);
        if (self.inner) |inner| {
            return inner.vtable.dirCreateFile(inner.userdata, dir, sub_path, flags);
        }
        return std.Io.failing.vtable.dirCreateFile(std.Io.failing.userdata, dir, sub_path, flags);
    }

    fn dirCreateFileAtomic(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        options: std.Io.Dir.CreateFileAtomicOptions,
    ) std.Io.Dir.CreateFileAtomicError!std.Io.File.Atomic {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(options.permissions, self.policy.max_file_mode);
        const implicit_dir_disallowed =
            options.make_path and
            std.Io.Dir.path.dirname(sub_path) != null and
            isPosixModeDisallowed(.default_dir, self.policy.max_dir_mode);
        if (self.inner) |inner| {
            if (implicit_dir_disallowed) {
                var no_mkpath = options;
                no_mkpath.make_path = false;
                return inner.vtable.dirCreateFileAtomic(inner.userdata, dir, sub_path, no_mkpath) catch |err| switch (err) {
                    error.FileNotFound => {
                        try self.checkPosixMode(.default_dir, self.policy.max_dir_mode);
                        return error.FileNotFound;
                    },
                    else => return err,
                };
            }
            return inner.vtable.dirCreateFileAtomic(inner.userdata, dir, sub_path, options);
        }
        if (implicit_dir_disallowed) {
            try self.checkPosixMode(.default_dir, self.policy.max_dir_mode);
        }
        return std.Io.failing.vtable.dirCreateFileAtomic(std.Io.failing.userdata, dir, sub_path, options);
    }

    fn dirSetPermissions(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        permissions: std.Io.Dir.Permissions,
    ) std.Io.Dir.SetPermissionsError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(permissions, self.policy.max_dir_mode);
        if (self.inner) |inner| {
            return inner.vtable.dirSetPermissions(inner.userdata, dir, permissions);
        }
        return std.Io.failing.vtable.dirSetPermissions(std.Io.failing.userdata, dir, permissions);
    }

    fn dirSetFilePermissions(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        permissions: std.Io.File.Permissions,
        options: std.Io.Dir.SetFilePermissionsOptions,
    ) std.Io.Dir.SetFilePermissionsError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(permissions, self.policy.max_file_mode);
        if (self.inner) |inner| {
            return inner.vtable.dirSetFilePermissions(inner.userdata, dir, sub_path, permissions, options);
        }
        return std.Io.failing.vtable.dirSetFilePermissions(std.Io.failing.userdata, dir, sub_path, permissions, options);
    }

    fn fileStat(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.StatError!std.Io.File.Stat {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            var st = try inner.vtable.fileStat(inner.userdata, file);
            if (self.policy.inject_insecure_modes) {
                const is_dir = st.kind == .directory;
                const mode = if (is_dir) self.policy.injected_dir_mode else self.policy.injected_file_mode;
                st.permissions = makeInjectedPermissions(mode, is_dir);
                self.host_stats.insecure_modes_injected +|= 1;
            }
            return st;
        }
        if (self.policy.inject_insecure_modes) {
            self.host_stats.insecure_modes_injected +|= 1;
            return self.makeSyntheticStat(.file, self.policy.injected_file_mode);
        }
        return std.Io.failing.vtable.fileStat(std.Io.failing.userdata, file);
    }

    fn fileSetPermissions(
        userdata: ?*anyopaque,
        file: std.Io.File,
        permissions: std.Io.File.Permissions,
    ) std.Io.File.SetPermissionsError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        try self.checkPosixMode(permissions, self.policy.max_file_mode);
        if (self.inner) |inner| {
            return inner.vtable.fileSetPermissions(inner.userdata, file, permissions);
        }
        return std.Io.failing.vtable.fileSetPermissions(std.Io.failing.userdata, file, permissions);
    }

    fn netListenIp(
        userdata: ?*anyopaque,
        address: *const std.Io.net.IpAddress,
        options: std.Io.net.IpAddress.ListenOptions,
    ) std.Io.net.IpAddress.ListenError!std.Io.net.Socket {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.policy.loopback_only_binds) {
            self.host_stats.loopback_bind_checks +|= 1;
            if (!isLoopbackIp(address)) {
                self.host_stats.non_loopback_bind_attempts +|= 1;
                self.host_stats.last_rejected_ip = address.*;
                return error.AccessDenied;
            }
        }
        if (self.inner) |inner| {
            return inner.vtable.netListenIp(inner.userdata, address, options);
        }
        return std.Io.failing.vtable.netListenIp(std.Io.failing.userdata, address, options);
    }

    fn netBindIp(
        userdata: ?*anyopaque,
        address: *const std.Io.net.IpAddress,
        options: std.Io.net.IpAddress.BindOptions,
    ) std.Io.net.IpAddress.BindError!std.Io.net.Socket {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.policy.loopback_only_binds) {
            self.host_stats.loopback_bind_checks +|= 1;
            if (!isLoopbackIp(address)) {
                self.host_stats.non_loopback_bind_attempts +|= 1;
                self.host_stats.last_rejected_ip = address.*;
                return error.AccessDenied;
            }
        }
        if (self.inner) |inner| {
            return inner.vtable.netBindIp(inner.userdata, address, options);
        }
        return std.Io.failing.vtable.netBindIp(std.Io.failing.userdata, address, options);
    }

    fn readClockNs(clock: *const VirtualClock, which: std.Io.Clock) i96 {
        return switch (which) {
            .real => @as(i96, clock.nowWallNs()),
            .awake, .boot, .cpu_process, .cpu_thread => @as(i96, clock.nowMonoNs()),
        };
    }

    fn now(userdata: ?*anyopaque, which: std.Io.Clock) std.Io.Timestamp {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        return .{ .nanoseconds = readClockNs(self.clock, which) };
    }

    fn clockResolution(_: ?*anyopaque, which: std.Io.Clock) std.Io.Clock.ResolutionError!std.Io.Duration {
        return switch (which) {
            .real, .awake, .boot => std.Io.Duration.fromNanoseconds(1),
            .cpu_process, .cpu_thread => error.ClockUnavailable,
        };
    }

    fn checkCancel(userdata: ?*anyopaque) std.Io.Cancelable!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.canceled) return error.Canceled;
    }

    fn sleep(userdata: ?*anyopaque, timeout: std.Io.Timeout) std.Io.Cancelable!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.canceled) return error.Canceled;
        if (self.max_sleep_calls) |cap| {
            if (self.sleep_calls >= cap) return error.Canceled;
        }

        const delta_i96: i96 = switch (timeout) {
            .none => return error.Canceled,
            .duration => |d| d.raw.nanoseconds,
            .deadline => |dl| dl.raw.nanoseconds -| readClockNs(self.clock, dl.clock),
        };

        self.sleep_calls +|= 1;
        if (delta_i96 <= 0) return;

        const delta_u64: u64 = if (delta_i96 > @as(i96, std.math.maxInt(u64)))
            std.math.maxInt(u64)
        else
            @intCast(delta_i96);
        const wall_delta: i64 = if (delta_u64 > @as(u64, std.math.maxInt(i64)))
            std.math.maxInt(i64)
        else
            @intCast(delta_u64);

        self.clock.advance(delta_u64, wall_delta);
        self.total_slept_ns +|= delta_u64;
    }
};

/// Re-exports `std.testing.checkAllAllocationFailures` for exhaustive
/// allocation-failure testing over deterministic test functions.
pub const checkAllAllocationFailures = std.testing.checkAllAllocationFailures;

test "VirtualClock forward monotonic and signed wall-clock jumps" {
    var clock = VirtualClock.init(1_000, 1_700_000_000_000_000_000);
    clock.advance(500, -2_000_000_000);
    try std.testing.expectEqual(@as(u64, 1_500), clock.nowMonoNs());
    try std.testing.expectEqual(@as(i64, 1_699_999_998_000_000_000), clock.nowWallNs());

    // Saturating bounds on extreme jumps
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

    // Growing resize fails when armed
    try std.testing.expect(!a.resize(first_buf, 32));

    // Second allocation in this step must fail with OutOfMemory
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 32));
    try std.testing.expect(env.alloc.hasInducedFailure());

    // Stream op 0 hits partial(7); stream op 1 is allowed
    try std.testing.expectEqual(StreamOpOutcome{ .allow = 7 }, env.nextStreamOp());
    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, env.nextStreamOp());

    // Disk op 0 is allowed; disk op 1 hits fsync_err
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

    // Unreached fault targets and unknown fault tags get normalized cleanly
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

    // Op 0 exceeds backing FBA capacity and fails in the backing allocator (not induced).
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 64));
    try std.testing.expect(!env.alloc.hasInducedFailure());
    try std.testing.expect(!env.odometer.oom_injected);

    // Op 1 fits in backing FBA capacity (8 bytes <= 32 bytes), so it must fail due to
    // the armed fault at op 1 rather than shifting the armed failure to op 2.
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

    // 1. Channel-scoped StepFaultPlan round-trips through toBytes/fromBytes and isolates read vs write.
    const plan = StepFaultPlan.withChannelStreamFault(.read, .rst, 1, 0);
    try std.testing.expectEqual(StreamChannel.read, plan.streamChannel());
    try std.testing.expectEqual(plan, StepFaultPlan.fromBytes(plan.toBytes()));

    // Attach extra directional rules: write op 0 partial(3), read op 0..1 would_block
    // (overlaps primary plan on read op 1, where primary plan .rst must take precedence).
    try env.beginStepWithStreamRules(plan, &.{
        .{ .channel = .write, .kind = .partial, .target_op = 0, .max_bytes = 3 },
        .{ .channel = .read, .kind = .would_block, .target_op = 0, .repeat_extra = 1 },
        .{ .channel = .write, .kind = .peer_eof, .target_op = 2 },
    });

    // Write op 0 hits partial(3) without disturbing read op counter.
    try std.testing.expectEqual(StreamOpOutcome{ .allow = 3 }, env.nextStreamOpOn(.write));
    // Read op 0 hits extra rule would_block.
    try std.testing.expectEqual(StreamOpOutcome.would_block, env.nextStreamOpOn(.read));
    // Write op 1 is allowed.
    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, env.nextStreamOpOn(.write));
    // Read op 1 hits primary plan .rst.
    try std.testing.expectEqual(StreamOpOutcome.rst, env.nextStreamOpOn(.read));
    // Write op 2 hits extra rule .peer_eof.
    try std.testing.expectEqual(StreamOpOutcome.peer_eof, env.nextStreamOpOn(.write));

    const odo = env.endStep();
    try std.testing.expectEqual(@as(u32, 5), odo.stream_ops);
    try std.testing.expectEqual(@as(u32, 2), odo.stream_read_ops);
    try std.testing.expectEqual(@as(u32, 3), odo.stream_write_ops);
    try std.testing.expect(odo.reachedStreamOn(.read, 1));
    try std.testing.expect(!odo.reachedStreamOn(.read, 2));
    try std.testing.expect(odo.reachedStreamOn(.write, 2));
    try std.testing.expectEqual(plan, plan.stripUnreached(odo));

    // Unreached read fault gets stripped cleanly (including resetting stream_channel to .any).
    const unreached_read = StepFaultPlan.withChannelStreamFault(.read, .rst, 5, 0);
    const stripped = unreached_read.stripUnreached(odo);
    try std.testing.expectEqual(StreamFaultKind.none, stripped.streamKind());
    try std.testing.expectEqual(StreamChannel.any, stripped.streamChannel());
}

test "FaultReader and FaultWriter map partial, partial(0), would_block, peer_eof, and rst cleanly" {
    var env = Env.initSeeded(0x3333_4444);

    // 1. FaultReader over slice: op 0 partial(0) -> 0 bytes, op 1 would_block -> 0 bytes,
    //    op 2 partial(4) -> "hell", op 3 allowed -> "o", op 4 peer_eof -> EndOfStream, op 5 rst -> ReadFailed.
    try env.beginStepWithStreamRules(
        StepFaultPlan.withChannelStreamFault(.read, .partial, 0, 0),
        &.{
            .{ .channel = .read, .kind = .would_block, .target_op = 1 },
            .{ .channel = .read, .kind = .partial, .target_op = 2, .max_bytes = 4 },
            .{ .channel = .read, .kind = .peer_eof, .target_op = 4 },
            .{ .channel = .read, .kind = .rst, .target_op = 5 },
        },
    );

    var fr = FaultReader.initSlice(&env, "hello world", &.{});
    const r = fr.reader();

    var sink_buf: [16]u8 = undefined;
    var sink_w: std.Io.Writer = .fixed(&sink_buf);

    // op 0: partial(0) yields 0 bytes without EndOfStream.
    try std.testing.expectEqual(@as(usize, 0), try r.stream(&sink_w, .unlimited));
    // op 1: would_block yields 0 bytes without EndOfStream.
    try std.testing.expectEqual(@as(usize, 0), try r.stream(&sink_w, .unlimited));
    // op 2: partial(4) yields "hell".
    try std.testing.expectEqual(@as(usize, 4), try r.stream(&sink_w, .unlimited));
    try std.testing.expectEqualStrings("hell", sink_w.buffered());
    // op 3: allowed yields "o" (limited to 1).
    try std.testing.expectEqual(@as(usize, 1), try r.stream(&sink_w, .limited(1)));
    try std.testing.expectEqualStrings("hello", sink_w.buffered());
    // op 4: peer_eof yields EndOfStream.
    try std.testing.expectError(error.EndOfStream, r.stream(&sink_w, .unlimited));
    // op 5: rst yields ReadFailed.
    try std.testing.expectError(error.ReadFailed, r.stream(&sink_w, .unlimited));

    // 2. FaultWriter over fixed destination: op 0 partial(0) -> 0, op 1 would_block -> 0,
    //    op 2 partial(3) -> 3 bytes, op 3 allowed -> remainder, op 4 rst -> WriteFailed.
    try env.beginStepWithStreamRules(
        StepFaultPlan.withChannelStreamFault(.write, .partial, 0, 0),
        &.{
            .{ .channel = .write, .kind = .would_block, .target_op = 1 },
            .{ .channel = .write, .kind = .partial, .target_op = 2, .max_bytes = 3 },
            .{ .channel = .write, .kind = .rst, .target_op = 4 },
        },
    );

    var out_buf: [16]u8 = undefined;
    var fw = FaultWriter.initFixed(&env, &out_buf, &.{});
    const w = fw.writer();

    try std.testing.expectEqual(@as(usize, 0), try w.write("abcdef"));
    try std.testing.expectEqual(@as(usize, 0), try w.write("abcdef"));
    try std.testing.expectEqual(@as(usize, 3), try w.write("abcdef"));
    try std.testing.expectEqualStrings("abc", fw.written());
    try std.testing.expectEqual(@as(usize, 3), try w.write("def"));
    try std.testing.expectEqualStrings("abcdef", fw.written());
    try std.testing.expectError(error.WriteFailed, w.write("z"));
}

test "SimIo drives std.Io.Clock.now and std.Io.sleep deterministically over VirtualClock" {
    var clock = VirtualClock.init(1_000_000, 1_700_000_000_000_000_000);
    var sim = SimIo.init(&clock);
    const io = sim.io();

    // Reads monotonic (.awake/.boot) and wall (.real) clocks accurately.
    try std.testing.expectEqual(@as(i96, 1_000_000), std.Io.Clock.awake.now(io).nanoseconds);
    try std.testing.expectEqual(@as(i96, 1_700_000_000_000_000_000), std.Io.Clock.real.now(io).nanoseconds);

    // std.Io.sleep advances VirtualClock deterministically with zero real-time wait.
    try std.Io.sleep(io, .fromMilliseconds(250), .awake);
    try std.testing.expectEqual(@as(u64, 1), sim.sleep_calls);
    try std.testing.expectEqual(@as(u64, 250 * std.time.ns_per_ms), sim.total_slept_ns);
    try std.testing.expectEqual(@as(u64, 1_000_000 + 250 * std.time.ns_per_ms), clock.nowMonoNs());
    try std.testing.expectEqual(@as(i64, 1_700_000_000_000_000_000 + 250 * std.time.ns_per_ms), clock.nowWallNs());

    // Deadline-based sleep advances to exact target timestamp; past deadline is a 0-ns sleep.
    const target_dl: std.Io.Clock.Timestamp = .{
        .clock = .awake,
        .raw = .{ .nanoseconds = @as(i96, clock.nowMonoNs()) + 50 * std.time.ns_per_ms },
    };
    try std.Io.Timeout.sleep(.{ .deadline = target_dl }, io);
    try std.testing.expectEqual(@as(u64, 2), sim.sleep_calls);
    try std.testing.expectEqual(@as(u64, 300 * std.time.ns_per_ms), sim.total_slept_ns);

    // Timeout.none and max_sleep_calls return error.Canceled without advancing clock.
    try std.testing.expectError(error.Canceled, std.Io.Timeout.sleep(.none, io));
    sim.max_sleep_calls = 2;
    try std.testing.expectError(error.Canceled, std.Io.sleep(io, .fromMilliseconds(10), .awake));
    try std.testing.expectEqual(@as(u64, 2), sim.sleep_calls);
}

test "FaultWriter fixed sink overflow keeps interface buffer synchronized" {
    var env = Env.init(.{ .backing_allocator = std.testing.allocator, .seed = 0xCAFE });
    env.beginStep(.{});

    var sink_buf: [5]u8 = undefined;
    var io_buf: [16]u8 = undefined;
    var fw = FaultWriter.initFixed(&env, &sink_buf, &io_buf);
    const w = fw.writer();

    try w.writeAll("abcdefgh");
    try std.testing.expectError(error.WriteFailed, w.flush());
    try std.testing.expectEqualStrings("abcde", fw.written());
    try std.testing.expectEqual(@as(usize, 5), fw.bytes_written);
    try std.testing.expectEqualStrings("fgh", w.buffered());

    // Multi-slice writeVec reports partial fixed-sink progress before failing on a full sink.
    var vec_buf: [5]u8 = undefined;
    var fw_vec = FaultWriter.initFixed(&env, &vec_buf, &.{});
    const wv = fw_vec.writer();
    const parts = [_][]const u8{ "abcde", "f" };
    try std.testing.expectEqual(@as(usize, 5), try wv.writeVec(&parts));
    try std.testing.expectEqualStrings("abcde", fw_vec.written());
    try std.testing.expectError(error.WriteFailed, wv.write("f"));
}

test "SimIo saturating deadline math, clockResolution, and checkCancel" {
    var clock = VirtualClock.init(100, -50);
    var sim = SimIo.init(&clock);
    const io = sim.io();

    const res = try std.Io.Clock.awake.resolution(io);
    try std.testing.expectEqual(@as(i96, 1), res.nanoseconds);
    try std.testing.expectEqual(@as(i96, 1), (try std.Io.Clock.real.resolution(io)).nanoseconds);
    try std.testing.expectError(error.ClockUnavailable, std.Io.Clock.cpu_thread.resolution(io));
    try std.testing.expectError(error.ClockUnavailable, std.Io.Clock.cpu_process.resolution(io));
    try io.checkCancel();

    // Extreme past deadline with positive monotonic clock must not underflow.
    try (std.Io.Timeout{ .deadline = .{
        .raw = .{ .nanoseconds = std.math.minInt(i96) },
        .clock = .awake,
    } }).sleep(io);
    try std.testing.expectEqual(@as(u64, 100), clock.nowMonoNs());

    // Extreme future deadline with negative wall clock must not overflow.
    try (std.Io.Timeout{ .deadline = .{
        .raw = .{ .nanoseconds = std.math.maxInt(i96) },
        .clock = .real,
    } }).sleep(io);
    try std.testing.expectEqual(std.math.maxInt(u64), clock.nowMonoNs());

    sim.canceled = true;
    try std.testing.expectError(error.Canceled, io.checkCancel());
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
    // Clock and odometer must remain untouched after error.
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

    // Chaining overrides only the targeted fields and leaves all others intact.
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

    // andClock updates both deltas on an existing fault plan.
    const oom_with_clock = StepFaultPlan.withOom(0).andClock(42, -7);
    try std.testing.expectEqual(@as(u64, 42), oom_with_clock.mono_delta_ns);
    try std.testing.expectEqual(@as(i64, -7), oom_with_clock.wall_delta_ns);
    try std.testing.expectEqual(@as(?u16, 0), oom_with_clock.oomIndex());

    // Round-trip through SBTR 32-byte wire representation.
    try std.testing.expectEqual(combined, StepFaultPlan.fromBytes(combined.toBytes()));
}

test "SimIo HostPolicy enforces loopback-only binds across IPv4, IPv6, and IPv4-mapped addresses" {
    const v4_loop = try std.Io.net.IpAddress.parse("127.0.0.1", 8080);
    const v4_loop_alt = try std.Io.net.IpAddress.parse("127.1.2.3", 8080);
    const v4_any = try std.Io.net.IpAddress.parse("0.0.0.0", 8080);
    const v4_lan = try std.Io.net.IpAddress.parse("192.168.1.10", 8080);
    const v6_loop = try std.Io.net.IpAddress.parse("::1", 8080);
    const v6_any = try std.Io.net.IpAddress.parse("::", 8080);
    const v6_mapped_loop = try std.Io.net.IpAddress.parse("::ffff:127.0.0.1", 8080);
    const v6_mapped_pub = try std.Io.net.IpAddress.parse("::ffff:10.0.0.1", 8080);

    try std.testing.expect(isLoopbackIp(&v4_loop));
    try std.testing.expect(isLoopbackIp(&v4_loop_alt));
    try std.testing.expect(!isLoopbackIp(&v4_any));
    try std.testing.expect(!isLoopbackIp(&v4_lan));
    try std.testing.expect(isLoopbackIp(&v6_loop));
    try std.testing.expect(!isLoopbackIp(&v6_any));
    try std.testing.expect(isLoopbackIp(&v6_mapped_loop));
    try std.testing.expect(!isLoopbackIp(&v6_mapped_pub));

    var clock = VirtualClock.init(0, 0);
    var sim = SimIo.initWithPolicy(&clock, HostPolicy.strict_local);
    const io = sim.io();

    // Non-loopback listens and binds fail closed with AccessDenied and record violations.
    try std.testing.expectError(error.AccessDenied, v4_any.listen(io, .{}));
    try std.testing.expectError(error.AccessDenied, v6_any.listen(io, .{}));
    try std.testing.expectError(error.AccessDenied, v4_lan.bind(io, .{ .mode = .dgram }));
    try std.testing.expectEqual(@as(u64, 3), sim.host_stats.non_loopback_bind_attempts);
    try std.testing.expectEqual(@as(u64, 3), sim.host_stats.loopback_bind_checks);
    try std.testing.expect(sim.host_stats.hasViolations());
    try std.testing.expectEqual(v4_lan, sim.host_stats.last_rejected_ip.?);

    // Loopback listen passes the policy check and then hits std.Io.failing (error.NetworkDown)
    // when no inner std.Io is wrapped, without incrementing non_loopback_bind_attempts.
    try std.testing.expectError(error.NetworkDown, v4_loop.listen(io, .{}));
    try std.testing.expectError(error.NetworkDown, v6_loop.bind(io, .{ .mode = .dgram }));
    try std.testing.expectEqual(@as(u64, 3), sim.host_stats.non_loopback_bind_attempts);
    try std.testing.expectEqual(@as(u64, 5), sim.host_stats.loopback_bind_checks);
}

test "SimIo HostPolicy injects insecure modes on stat and rejects permissive create modes" {
    var clock = VirtualClock.init(100, 1_700_000_000_000_000_000);
    var sim = SimIo.initWithPolicy(&clock, .{
        .inject_insecure_modes = true,
        .injected_dir_mode = 0o755,
        .injected_file_mode = 0o644,
        .max_dir_mode = 0o700,
        .max_file_mode = 0o600,
    });
    const io = sim.io();

    const dummy_dir: std.Io.Dir = .{ .handle = undefined };
    const dummy_file: std.Io.File = .{ .handle = undefined, .flags = .{ .nonblocking = false } };

    // Pure virtual stat injection returns deterministic permissive modes without touching host OS.
    const dir_st = try dummy_dir.stat(io);
    const file_st = try dummy_file.stat(io);
    const sub_st = try dummy_dir.statFile(io, "secret.key", .{});
    try std.testing.expectEqual(std.Io.File.Kind.directory, dir_st.kind);
    try std.testing.expectEqual(std.Io.File.Kind.file, file_st.kind);
    try std.testing.expectEqual(std.Io.File.Kind.file, sub_st.kind);
    try std.testing.expectEqual(@as(u64, 3), sim.host_stats.insecure_modes_injected);

    if (comptime @hasDecl(std.Io.File.Permissions, "toMode")) {
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o755), dir_st.permissions.toMode());
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o644), file_st.permissions.toMode());
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o644), sub_st.permissions.toMode());

        // Permissive create/chmod calls fail closed with AccessDenied.
        try std.testing.expectError(
            error.AccessDenied,
            dummy_dir.createDir(io, "state", std.Io.File.Permissions.fromMode(0o755)),
        );
        try std.testing.expectError(
            error.AccessDenied,
            dummy_dir.createFile(io, "secret.key", .{ .permissions = std.Io.File.Permissions.fromMode(0o644) }),
        );
        try std.testing.expectEqual(@as(u64, 2), sim.host_stats.permissive_mode_attempts);
        try std.testing.expectEqual(@as(?u16, 0o644), sim.host_stats.last_rejected_mode);
        try std.testing.expect(sim.host_stats.hasViolations());

        // Private 0700/0600 modes pass the policy gate (hitting std.Io.failing without inner Io).
        try std.testing.expectError(
            error.NoSpaceLeft,
            dummy_dir.createDir(io, "private_state", std.Io.File.Permissions.fromMode(0o700)),
        );
        try std.testing.expectError(
            error.NoSpaceLeft,
            dummy_dir.createFile(io, "private.key", .{ .permissions = std.Io.File.Permissions.fromMode(0o600) }),
        );
        try std.testing.expectEqual(@as(u64, 2), sim.host_stats.permissive_mode_attempts);

        // file.setPermissions (fchmod) enforces max_file_mode identically.
        try std.testing.expectError(
            error.AccessDenied,
            dummy_file.setPermissions(io, std.Io.File.Permissions.fromMode(0o644)),
        );
        try std.testing.expectEqual(@as(u64, 3), sim.host_stats.permissive_mode_attempts);
        try std.testing.expectError(
            error.FileNotFound,
            dummy_file.setPermissions(io, std.Io.File.Permissions.fromMode(0o600)),
        );
        try std.testing.expectEqual(@as(u64, 3), sim.host_stats.permissive_mode_attempts);
    }

    // Closing dummy handles when inner == null is a safe no-op (never unreachable).
    dummy_dir.close(io);
    dummy_file.close(io);
}

test "SimIo.initWrapping delegates allowed ops to inner std.Io while injecting insecure stat modes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(0, 0);
    var sim = SimIo.initWrapping(&clock, std.testing.io, .{
        .inject_insecure_modes = true,
        .injected_dir_mode = 0o755,
        .injected_file_mode = 0o644,
        .max_dir_mode = 0o700,
        .max_file_mode = 0o600,
        .loopback_only_binds = true,
    });
    const io = sim.io();

    const priv_dir_perms = if (comptime @hasDecl(std.Io.File.Permissions, "fromMode"))
        std.Io.File.Permissions.fromMode(0o700)
    else
        std.Io.File.Permissions.default_dir;
    const priv_file_perms = if (comptime @hasDecl(std.Io.File.Permissions, "fromMode"))
        std.Io.File.Permissions.fromMode(0o600)
    else
        std.Io.File.Permissions.default_file;

    try tmp.dir.createDir(io, "vault", priv_dir_perms);
    var sub = try tmp.dir.openDir(io, "vault", .{});
    defer sub.close(io);

    var f = try sub.createFile(io, "token.bin", .{ .read = true, .permissions = priv_file_perms });
    defer f.close(io);

    // Streaming file write delegates through SimIo.operate to inner std.Io.
    try f.writeStreamingAll(io, "secret");

    const st = try f.stat(io);
    try std.testing.expectEqual(@as(u64, 1), sim.host_stats.insecure_modes_injected);
    try std.testing.expect(!sim.host_stats.hasViolations());
    if (comptime @hasDecl(std.Io.File.Permissions, "toMode")) {
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o644), st.permissions.toMode());
        try f.setPermissions(io, std.Io.File.Permissions.fromMode(0o600));
        // Atomic make_path with a nested parent uses default_dir (0o777), which max_dir_mode (0o700) must reject.
        try std.testing.expectError(
            error.AccessDenied,
            sub.createFileAtomic(io, "nested/atomic.bin", .{
                .permissions = priv_file_perms,
                .make_path = true,
                .replace = true,
            }),
        );
        try std.testing.expectEqual(@as(u64, 1), sim.host_stats.permissive_mode_attempts);
    }

    // Atomic file creation + replace with make_path succeeds when parent already exists.
    var atomic = try tmp.dir.createFileAtomic(io, "vault/atomic.bin", .{
        .permissions = priv_file_perms,
        .make_path = true,
        .replace = true,
    });
    defer atomic.deinit(io);
    try atomic.replace(io);

    // Pure-virtual batchAwaitConcurrent returns ConcurrencyUnavailable instead of trapping.
    var pv_sim = SimIo.initWithPolicy(&clock, HostPolicy.strict_local);
    var batch_storage: [1]std.Io.Operation.Storage = undefined;
    var empty_batch: std.Io.Batch = .init(&batch_storage);
    try std.testing.expectError(
        error.ConcurrencyUnavailable,
        empty_batch.awaitConcurrent(pv_sim.io(), .{ .duration = .{ .raw = .fromMilliseconds(1), .clock = .awake } }),
    );

    // File lock/unlock and non-empty deleteTree delegate cleanly through forwardSlot.
    var locked = try sub.createFile(io, "locked.bin", .{
        .permissions = priv_file_perms,
        .lock = .exclusive,
    });
    locked.unlock(io);
    locked.close(io);

    try sub.createDir(io, "tree", priv_dir_perms);
    var tree_dir = try sub.openDir(io, "tree", .{});
    try tree_dir.createDir(io, "child", priv_dir_perms);
    var child_dir = try tree_dir.openDir(io, "child", .{});
    var payload = try child_dir.createFile(io, "payload", .{ .permissions = priv_file_perms });
    payload.close(io);
    child_dir.close(io);
    tree_dir.close(io);
    try sub.deleteTree(io, "tree");
}

test "StepFaultReader owns per-step odometer and tracks planned stream/disk fault reachability" {
    const plan = StepFaultPlan.withChannelStreamFault(.read, .rst, 1, 0)
        .andDiskFault(.fsync_err, 0, 0);
    var reader = StepFaultReader.init(plan);

    try std.testing.expect(!reader.reachedPlannedStreamFault());
    try std.testing.expect(!reader.reachedPlannedDiskFault());

    // Write-channel op does not advance read-channel target or reach the read fault.
    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, reader.nextStreamOpOn(.write));
    try std.testing.expect(!reader.reachedPlannedStreamFault());

    // Read op 0 allowed; read op 1 hits .rst and marks the planned stream fault reached.
    try std.testing.expectEqual(StreamOpOutcome{ .allow = std.math.maxInt(usize) }, reader.nextStreamOpOn(.read));
    try std.testing.expect(!reader.reachedPlannedStreamFault());
    try std.testing.expectEqual(StreamOpOutcome.rst, reader.nextStreamOpOn(.read));
    try std.testing.expect(reader.reachedPlannedStreamFault());
    try std.testing.expectEqual(@as(u32, 3), reader.odometer.stream_ops);
    try std.testing.expectEqual(@as(u32, 2), reader.odometer.stream_read_ops);
    try std.testing.expectEqual(@as(u32, 1), reader.odometer.stream_write_ops);

    // Disk op 0 hits .fsync_err and marks planned disk fault reached.
    try std.testing.expectEqual(DiskOpOutcome.fsync_err, reader.nextDiskOp());
    try std.testing.expect(reader.reachedPlannedDiskFault());

    // Reset clears both cursor and odometer state.
    reader.reset(.none);
    try std.testing.expectEqual(@as(u32, 0), reader.odometer.stream_ops);
    try std.testing.expectEqual(@as(u32, 0), reader.odometer.disk_ops);
    try std.testing.expect(!reader.reachedPlannedStreamFault());
    try std.testing.expect(!reader.reachedPlannedDiskFault());
}
