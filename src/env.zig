const std = @import("std");
const builtin = @import("builtin");

/// Dual-clock deterministic time source tracking monotonic nanoseconds (`u64`)
/// and signed wall-clock nanoseconds (`i64`, supporting backward NTP/clock jumps).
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

/// Step-local odometer recording faultable operations, reached fault-point
/// bitmasks (indices `0..63`), and whether an armed step-scoped OOM fired.
pub const StepOdometer = struct {
    alloc_ops: u32 = 0,
    stream_ops: u32 = 0,
    disk_ops: u32 = 0,
    alloc_reached_mask: u64 = 0,
    stream_reached_mask: u64 = 0,
    disk_reached_mask: u64 = 0,
    oom_injected: bool = false,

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

    pub fn reachedDisk(self: StepOdometer, idx: u16) bool {
        if (idx < 64) {
            return (self.disk_reached_mask & (@as(u64, 1) << @intCast(idx))) != 0;
        }
        return @as(u32, idx) < self.disk_ops;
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
    _reserved: [2]u8 = .{ 0, 0 },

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
        return .{
            .stream_fault_kind = @backingInt(kind),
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
        out._reserved = .{ 0, 0 };
        if (out.oomIndex()) |idx| {
            if (!odometer.reachedAlloc(idx)) {
                out.oom_on_nth_alloc = no_oom;
            }
        }
        const sk = out.streamKind();
        if (sk == .none or !odometer.reachedStream(out.stream_target_op)) {
            out.stream_fault_kind = @backingInt(StreamFaultKind.none);
            out.stream_target_op = 0;
            out.stream_max_bytes = std.math.maxInt(u32);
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
            ._reserved = .{ 0, 0 },
        };
    }
};

/// Step-local cursor evaluating pure stream and disk fault decisions.
pub const StepFaultCursor = struct {
    plan: StepFaultPlan = .none,

    pub fn reset(self: *StepFaultCursor, plan: StepFaultPlan) void {
        self.plan = plan;
    }

    pub fn nextStreamOp(self: *const StepFaultCursor, odometer: *StepOdometer) StreamOpOutcome {
        const idx = odometer.recordStreamOp();
        const kind = self.plan.streamKind();
        if (kind == .none or idx != @as(u32, self.plan.stream_target_op)) {
            return .{ .allow = std.math.maxInt(usize) };
        }
        return switch (kind) {
            .none => .{ .allow = std.math.maxInt(usize) },
            .partial => .{ .allow = @intCast(self.plan.stream_max_bytes) },
            .would_block => .would_block,
            .peer_eof => .peer_eof,
            .rst => .rst,
        };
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

    pub fn nextStreamOp(self: *Env) StreamOpOutcome {
        return self.faults.nextStreamOp(&self.odometer);
    }

    pub fn nextDiskOp(self: *Env) DiskOpOutcome {
        return self.faults.nextDiskOp(&self.odometer);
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
