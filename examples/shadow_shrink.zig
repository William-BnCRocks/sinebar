const std = @import("std");
const builtin = @import("builtin");
const sinebar = @import("sinebar");

pub const JobAction = union(enum) {
    submit: struct { slot: u8, priority: u16 },
    cancel: u8,
    promote: u8,
    tick,
    arm_easy_guard,
    disarm_easy_guard,
};

pub fn JobQueueModel(comptime seeded_bugs: bool) type {
    return struct {
        pub const max_slots: usize = 8;

        pub const State = struct {
            active: [max_slots]bool = @splat(false),
            priority: [max_slots]u16 = @splat(0),
            promoted: [max_slots]bool = @splat(false),
            easy_guard_armed: bool = false,
            easy_bug_tripped: bool = false,
            priority_corrupted: bool = false,
            rejections: u32 = 0,
            oom_rollbacks: u32 = 0,
            last_mono_ns: u64 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn initNearLimit(cfg: sinebar.NearLimitConfig) State {
            var s: State = .{};
            const fill = cfg.initialFillForCapacity(max_slots);
            for (0..fill) |i| {
                s.active[i] = true;
                s.priority[i] = @intCast(i + 1);
            }
            return s;
        }

        pub fn step(
            s: *State,
            clock: *const sinebar.VirtualClock,
            action: JobAction,
        ) error{ InvalidSlot, SlotOccupied, SlotEmpty }!void {
            const now = clock.nowMonoNs();
            switch (action) {
                .submit => |sub| {
                    if (sub.slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    if (s.active[sub.slot]) {
                        s.rejections +|= 1;
                        return error.SlotOccupied;
                    }
                    s.active[sub.slot] = true;
                    s.priority[sub.slot] = sub.priority;
                    s.promoted[sub.slot] = false;
                },
                .cancel => |slot| {
                    if (slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    if (!s.active[slot]) {
                        s.rejections +|= 1;
                        return error.SlotEmpty;
                    }
                    s.active[slot] = false;
                    s.priority[slot] = 0;
                    s.promoted[slot] = false;
                },
                .promote => |slot| {
                    if (slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    if (!s.active[slot]) {
                        s.rejections +|= 1;
                        return error.SlotEmpty;
                    }
                    if (seeded_bugs and s.easy_guard_armed) {
                        s.easy_bug_tripped = true;
                    }
                    s.promoted[slot] = true;
                    s.priority[slot] +|= 5;
                },
                .tick => {
                    const elapsed = now -| s.last_mono_ns;
                    s.last_mono_ns = now;
                    if (seeded_bugs and elapsed >= 100) {
                        for (0..max_slots) |i| {
                            if (s.active[i] and s.promoted[i] and s.priority[i] >= 15) {
                                s.priority_corrupted = true;
                                break;
                            }
                        }
                    }
                },
                .arm_easy_guard => {
                    s.easy_guard_armed = true;
                },
                .disarm_easy_guard => {
                    s.easy_guard_armed = false;
                },
            }
        }

        pub fn onOom(s: *State, _: JobAction) void {
            s.oom_rollbacks +|= 1;
        }

        pub fn inv_easy_guard(s: *const State) bool {
            return !s.easy_bug_tripped;
        }

        pub fn inv_priority_conservation(s: *const State) bool {
            return !s.priority_corrupted;
        }

        pub fn inv_inactive_slots_clean(s: *const State) bool {
            for (0..max_slots) |i| {
                if (!s.active[i] and (s.priority[i] != 0 or s.promoted[i])) return false;
            }
            return true;
        }
    };
}

pub fn JobQueueSut(comptime seeded_bugs: bool) type {
    const Model = JobQueueModel(seeded_bugs);

    const JobEntry = struct {
        priority: u16,
        promoted: bool,
    };

    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        slots: [Model.max_slots]?*JobEntry = @splat(null),
        easy_guard_armed: bool = false,
        easy_bug_tripped: bool = false,
        priority_corrupted: bool = false,
        rejections: u32 = 0,
        oom_rollbacks: u32 = 0,
        last_mono_ns: u64 = 0,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn initNearLimit(
            allocator: std.mem.Allocator,
            cfg: sinebar.NearLimitConfig,
        ) error{OutOfMemory}!Self {
            var self = Self{ .allocator = allocator };
            errdefer self.deinit();
            const fill = cfg.initialFillForCapacity(Model.max_slots);
            for (0..fill) |i| {
                const entry = try allocator.create(JobEntry);
                entry.* = .{
                    .priority = @intCast(i + 1),
                    .promoted = false,
                };
                self.slots[i] = entry;
            }
            return self;
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.*) |entry| {
                    self.allocator.destroy(entry);
                    slot.* = null;
                }
            }
        }

        pub fn step(
            self: *Self,
            env_inst: *sinebar.Env,
            action: JobAction,
        ) error{ InvalidSlot, SlotOccupied, SlotEmpty, OutOfMemory }!void {
            const now = env_inst.clock.nowMonoNs();
            switch (action) {
                .submit => |sub| {
                    if (sub.slot >= Model.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    if (self.slots[sub.slot] != null) {
                        self.rejections +|= 1;
                        return error.SlotOccupied;
                    }
                    const entry = self.allocator.create(JobEntry) catch |err| {
                        self.oom_rollbacks +|= 1;
                        return err;
                    };
                    entry.* = .{
                        .priority = sub.priority,
                        .promoted = false,
                    };
                    self.slots[sub.slot] = entry;
                },
                .cancel => |slot| {
                    if (slot >= Model.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    const entry = self.slots[slot] orelse {
                        self.rejections +|= 1;
                        return error.SlotEmpty;
                    };
                    self.allocator.destroy(entry);
                    self.slots[slot] = null;
                },
                .promote => |slot| {
                    if (slot >= Model.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    const old = self.slots[slot] orelse {
                        self.rejections +|= 1;
                        return error.SlotEmpty;
                    };
                    const updated = self.allocator.create(JobEntry) catch |err| {
                        self.oom_rollbacks +|= 1;
                        return err;
                    };
                    updated.* = .{
                        .priority = old.priority +| 5,
                        .promoted = true,
                    };
                    if (seeded_bugs and self.easy_guard_armed) {
                        self.easy_bug_tripped = true;
                    }
                    self.allocator.destroy(old);
                    self.slots[slot] = updated;
                },
                .tick => {
                    const elapsed = now -| self.last_mono_ns;
                    self.last_mono_ns = now;
                    if (seeded_bugs and elapsed >= 100) {
                        for (self.slots) |maybe_entry| {
                            if (maybe_entry) |entry| {
                                if (entry.promoted and entry.priority >= 15) {
                                    self.priority_corrupted = true;
                                    break;
                                }
                            }
                        }
                    }
                },
                .arm_easy_guard => {
                    self.easy_guard_armed = true;
                },
                .disarm_easy_guard => {
                    self.easy_guard_armed = false;
                },
            }
        }

        pub fn projectToModel(self: *const Self) Model.State {
            var out: Model.State = .{
                .easy_guard_armed = self.easy_guard_armed,
                .easy_bug_tripped = self.easy_bug_tripped,
                .priority_corrupted = self.priority_corrupted,
                .rejections = self.rejections,
                .oom_rollbacks = self.oom_rollbacks,
                .last_mono_ns = self.last_mono_ns,
            };
            for (0..Model.max_slots) |i| {
                if (self.slots[i]) |entry| {
                    out.active[i] = true;
                    out.priority[i] = entry.priority;
                    out.promoted[i] = entry.promoted;
                }
            }
            return out;
        }
    };
}

test "M3 exit gate: healthy JobQueueSut passes OOM-injected transitions with zero leaks and valid state" {
    const Model = JobQueueModel(false);
    const Sut = JobQueueSut(false);
    const Runner = sinebar.ShadowRunner(Model, Sut, JobAction);

    const steps = [_]Runner.Step{
        .{ .fault_plan = sinebar.StepFaultPlan.withOom(0), .action = .{ .submit = .{ .slot = 7, .priority = 20 } } },
        .{ .action = .{ .submit = .{ .slot = 7, .priority = 20 } } },
        .{ .fault_plan = sinebar.StepFaultPlan.withOom(0), .action = .{ .promote = 7 } },
        .{ .action = .{ .promote = 7 } },
        .{ .fault_plan = .{ .mono_delta_ns = 250, .wall_delta_ns = -500 }, .action = .tick },
        .{ .action = .{ .submit = .{ .slot = 99, .priority = 1 } } },
        .{ .action = .{ .cancel = 7 } },
        .{ .action = .{ .cancel = 7 } },
    };

    const summary = Runner.runTrace(&steps, .{
        .near_limit = .{},
    });
    try std.testing.expect(summary.passed);
    try std.testing.expectEqual(steps.len, summary.steps_executed);
    try std.testing.expectEqual(@as(usize, 2), summary.oom_injections);
    try std.testing.expectEqual(@as(usize, 2), summary.expected_rejections);

    const alloc_probe = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var sut = try Sut.initNearLimit(allocator, .{});
            defer sut.deinit();
            var env_inst = sinebar.Env.init(.{ .backing_allocator = allocator });
            try sut.step(&env_inst, .{ .submit = .{ .slot = 7, .priority = 12 } });
            try sut.step(&env_inst, .{ .promote = 7 });
            try sut.step(&env_inst, .{ .cancel = 7 });
        }
    };
    try sinebar.env.checkAllAllocationFailures(std.testing.allocator, alloc_probe.run, .{});
}

test "M3 exit gate: two-bug 400-step trace shrinks to <= 5 steps preserving signature and emitted .zig test compiles & reproduces" {
    const shrink_options = @import("shadow_shrink_options");
    const Model = JobQueueModel(true);
    const Sut = JobQueueSut(true);
    const Runner = sinebar.ShadowRunner(Model, Sut, JobAction);

    const alloc = std.testing.allocator;
    const steps = try alloc.alloc(Runner.Step, 400);
    defer alloc.free(steps);

    for (steps, 0..) |*s, i| {
        s.* = .{
            .fault_plan = .{ .mono_delta_ns = 1 },
            .action = if ((i % 2) == 0) .{ .cancel = 6 } else .{ .submit = .{ .slot = 9, .priority = @intCast(i % 50) } },
        };
    }

    steps[30] = .{ .action = .arm_easy_guard };
    steps[95] = .{ .action = .{ .submit = .{ .slot = 5, .priority = 420 } } };
    steps[160] = .{ .action = .disarm_easy_guard };
    steps[220] = .{ .action = .{ .promote = 5 } };
    steps[385] = .{
        .fault_plan = .{ .mono_delta_ns = 9_500 },
        .action = .tick,
    };

    const initial = Runner.runTrace(steps, .{});
    try std.testing.expect(!initial.passed);
    const original_sig = initial.signature().?;
    try std.testing.expectEqual(sinebar.FailureKind.invariant_violation, original_sig.failure_kind);
    try std.testing.expectEqualStrings("inv_priority_conservation", original_sig.failed_invariant_id);

    var shrunk = try Runner.shrinkFailure(alloc, steps, original_sig, .{}, .{});
    defer shrunk.deinit(alloc);

    try std.testing.expect(shrunk.signature.eql(original_sig));
    try std.testing.expect(shrunk.shrunk_len <= 5);
    try std.testing.expectEqual(@as(usize, 3), shrunk.shrunk_len);
    try std.testing.expectEqual(@as(u16, 10), shrunk.steps[0].action.submit.priority);
    try std.testing.expectEqual(@as(u64, 100), shrunk.steps[2].fault_plan.mono_delta_ns);

    const replay_body =
        \\    const std = @import("std");
        \\    const sinebar = @import("sinebar");
        \\    const fixture = @import("fixture");
        \\    const Runner = sinebar.ShadowRunner(
        \\        fixture.JobQueueModel(true),
        \\        fixture.JobQueueSut(true),
        \\        fixture.JobAction,
        \\    );
        \\    const decoded = try sinebar.trace.decodeTrace(
        \\        fixture.JobAction,
        \\        std.testing.allocator,
        \\        &regression_sbtr,
        \\    );
        \\    defer std.testing.allocator.free(decoded);
        \\    const summary = Runner.runTrace(decoded, .{});
        \\    try std.testing.expect(!summary.passed);
        \\    const sig = summary.signature().?;
        \\    try std.testing.expectEqual(sinebar.FailureKind.invariant_violation, sig.failure_kind);
        \\    try std.testing.expectEqualStrings("inv_priority_conservation", sig.failed_invariant_id);
        \\
    ;
    const emitted_zig = try sinebar.trace.emitZigRegressionTestWithReplay(
        JobAction,
        alloc,
        "shrunk two-bug regression reproduces inv_priority_conservation",
        shrunk.steps,
        replay_body,
    );
    defer alloc.free(emitted_zig);

    if (!shrink_options.is_native_target) return;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "repro_test.zig",
        .data = emitted_zig,
    });
    const repro_path = try tmp.dir.realPathFileAlloc(std.testing.io, "repro_test.zig", alloc);
    defer alloc.free(repro_path);

    try tmp.dir.createDirPath(std.testing.io, "local-cache");
    try tmp.dir.createDirPath(std.testing.io, "global-cache");
    const local_cache = try tmp.dir.realPathFileAlloc(std.testing.io, "local-cache", alloc);
    defer alloc.free(local_cache);
    const global_cache = try tmp.dir.realPathFileAlloc(std.testing.io, "global-cache", alloc);
    defer alloc.free(global_cache);

    const opt_flag = switch (builtin.mode) {
        .Debug => "-ODebug",
        .ReleaseSafe => "-OReleaseSafe",
        .ReleaseFast => "-OReleaseFast",
        .ReleaseSmall => "-OReleaseSmall",
    };

    const m_root = try std.fmt.allocPrint(alloc, "-Mroot={s}", .{repro_path});
    defer alloc.free(m_root);
    const m_sinebar = try std.fmt.allocPrint(alloc, "-Msinebar={s}", .{shrink_options.sinebar_root_path});
    defer alloc.free(m_sinebar);
    const m_fixture = try std.fmt.allocPrint(alloc, "-Mfixture={s}", .{shrink_options.fixture_root_path});
    defer alloc.free(m_fixture);

    const child_res = try std.process.run(alloc, std.testing.io, .{
        .argv = &.{
            shrink_options.zig_exe_path,
            "test",
            opt_flag,
            "--cache-dir",
            local_cache,
            "--global-cache-dir",
            global_cache,
            "--dep",
            "sinebar",
            "--dep",
            "fixture",
            m_root,
            m_sinebar,
            "--dep",
            "sinebar",
            m_fixture,
        },
    });
    defer alloc.free(child_res.stdout);
    defer alloc.free(child_res.stderr);

    if (!std.meta.eql(std.process.Child.Term{ .exited = 0 }, child_res.term)) {
        if (child_res.stdout.len > 0) {
            std.debug.print("emitted zig test stdout:\n{s}\n", .{child_res.stdout});
        }
        if (child_res.stderr.len > 0) {
            std.debug.print("emitted zig test stderr:\n{s}\n", .{child_res.stderr});
        }
    }
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, child_res.term);
}

test "dual-polarity verifyHarness certifies JobQueueSut and emits NDJSON when -Dsinebar-report=json" {
    const alloc = std.testing.allocator;
    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) sinebar.TraceStep(JobAction) {
            const pick = prng.next() % 10;
            const slot: u8 = @intCast(prng.next() % 8);
            return switch (pick) {
                0, 1, 2 => .{ .action = .{ .submit = .{ .slot = slot, .priority = @intCast((prng.next() % 20) + 1) } } },
                3, 4 => .{ .action = .{ .promote = slot } },
                5 => .{ .action = .{ .cancel = slot } },
                6, 7 => .{ .fault_plan = .{ .mono_delta_ns = 150 }, .action = .tick },
                8 => .{ .action = .arm_easy_guard },
                else => .{ .action = .disarm_easy_guard },
            };
        }
    };

    var res = try sinebar.verifyHarness(
        JobQueueModel(false),
        JobQueueSut(false),
        JobQueueModel(true),
        JobQueueSut(true),
        JobAction,
        alloc,
        .{
            .name = "job_queue",
            .planted_seeds = 8,
            .clean_seeds = 8,
            .steps_per_seed = 48,
            .shadow_config = .{ .backing_allocator = alloc },
            .planted_shadow_config = .{ .backing_allocator = alloc },
        },
        {},
        Gen.next,
    );
    defer res.deinit(alloc);

    try res.expectSurvived();
    try std.testing.expect(res.planted_bug_killed);
    try std.testing.expect(res.planted_shrunk_len > 0);
    try std.testing.expect(res.planted_shrunk_len <= 5);
}
