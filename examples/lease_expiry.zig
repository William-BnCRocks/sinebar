const std = @import("std");
const sinebar = @import("sinebar");

pub const NodeId = enum(u8) {
    node_a = 0,
    node_b = 1,

    pub fn bit(self: NodeId) u8 {
        return @as(u8, 1) << @intCast(@backingInt(self));
    }
};

pub const LeaseAction = union(enum) {
    acquire: NodeId,
    renew: NodeId,
    release: NodeId,
    advance_mono_ns: u64,
    jump_wall_ns: i64,
    reclaim_expired: NodeId,
    complete_epoch,
};

pub const FaultScenario = enum {
    healthy,
    seeded_safety_violation,
    seeded_deadlock,
    seeded_livelock,
};

pub const lease_ttl_ns: u64 = 100;

/// Canonical value state shared by `LeaseModel` and `LeaseCoordinator.projectToModel()`.
pub const LeaseState = struct {
    mono_ns: u64 = 0,
    wall_ns: i64 = 1_000,
    owner: ?NodeId = null,
    active_mask: u8 = 0,
    expires_mono_ns: u64 = 0,
    fencing_token: u32 = 0,
    reclaim_attempts: u8 = 0,
    fencing_lockdown: bool = false,
    epoch_completed: bool = false,
};

/// Zero-heap concrete system under test driven by `sinebar.Env` (`VirtualClock`).
pub const LeaseCoordinator = struct {
    scenario: FaultScenario,
    owner: ?NodeId = null,
    active_mask: u8 = 0,
    expires_mono_ns: u64 = 0,
    fencing_token: u32 = 0,
    reclaim_attempts: u8 = 0,
    fencing_lockdown: bool = false,
    epoch_completed: bool = false,

    pub fn init(scenario: FaultScenario) LeaseCoordinator {
        return .{ .scenario = scenario };
    }

    pub fn projectToModel(self: LeaseCoordinator, clock: sinebar.VirtualClock) LeaseState {
        return .{
            .mono_ns = clock.nowMonoNs(),
            .wall_ns = clock.nowWallNs(),
            .owner = self.owner,
            .active_mask = self.active_mask,
            .expires_mono_ns = self.expires_mono_ns,
            .fencing_token = self.fencing_token,
            .reclaim_attempts = self.reclaim_attempts,
            .fencing_lockdown = self.fencing_lockdown,
            .epoch_completed = self.epoch_completed,
        };
    }

    pub fn step(self: *LeaseCoordinator, env_ptr: *sinebar.Env, action: LeaseAction) bool {
        if (self.epoch_completed or self.fencing_lockdown) return false;

        const now_mono = env_ptr.clock.nowMonoNs();
        const now_wall = env_ptr.clock.nowWallNs();

        switch (action) {
            .acquire => |node| {
                if (self.owner == null) {
                    if (self.fencing_token >= 2) return false;
                    self.owner = node;
                    self.active_mask = node.bit();
                    self.expires_mono_ns = now_mono + lease_ttl_ns;
                    self.fencing_token += 1;
                    return true;
                }
                if (self.scenario == .seeded_deadlock and self.owner.? != node) {
                    self.fencing_lockdown = true;
                    return true;
                }
                return false;
            },
            .renew => |node| {
                const holder = self.owner orelse return false;
                if (holder != node) return false;
                if (now_mono >= self.expires_mono_ns) return false;
                if (now_mono + lease_ttl_ns <= self.expires_mono_ns) return false;
                if (self.expires_mono_ns >= 200) return false;
                self.expires_mono_ns = now_mono + lease_ttl_ns;
                return true;
            },
            .release => |node| {
                const holder = self.owner orelse return false;
                if (holder != node) return false;
                self.owner = null;
                self.active_mask = 0;
                self.expires_mono_ns = 0;
                return true;
            },
            .advance_mono_ns => |delta| {
                if (now_mono +| delta > 200) return false;
                env_ptr.clock.advanceMono(delta);
                return true;
            },
            .jump_wall_ns => |delta| {
                if (now_wall != 1_000) return false;
                env_ptr.clock.jumpWall(delta);
                return true;
            },
            .reclaim_expired => |challenger| {
                const holder = self.owner orelse return false;
                if (holder == challenger) return false;

                if (self.scenario == .seeded_safety_violation) {
                    const wall_expired = now_wall >= 1_100;
                    if (!wall_expired and now_mono < self.expires_mono_ns) return false;
                    self.owner = challenger;
                    self.active_mask |= challenger.bit();
                    self.expires_mono_ns = now_mono + lease_ttl_ns;
                    self.fencing_token += 1;
                    return true;
                }

                if (now_mono < self.expires_mono_ns) return false;

                if (self.scenario == .seeded_livelock) {
                    self.reclaim_attempts +%= 1;
                    return true;
                }

                if (self.fencing_token >= 2) return false;
                self.owner = challenger;
                self.active_mask = challenger.bit();
                self.expires_mono_ns = now_mono + lease_ttl_ns;
                self.fencing_token += 1;
                return true;
            },
            .complete_epoch => {
                if (self.owner != null or self.fencing_token == 0) return false;
                self.epoch_completed = true;
                return true;
            },
        }
    }
};

/// Parameterized zero-heap reference model for `BfsModelChecker`.
pub fn LeaseModel(comptime scenario: FaultScenario) type {
    return struct {
        pub const State = LeaseState;
        pub const max_actions: usize = 12;

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.epoch_completed;
        }

        pub fn progressMetric(state: *const State) u64 {
            var h = std.hash.Wyhash.init(0);
            sinebar.hash.hashValue(&h, .{
                state.mono_ns,
                state.owner,
                state.expires_mono_ns,
                state.fencing_token,
                state.epoch_completed,
            });
            return h.final();
        }

        pub fn traceFaultPlan(action: LeaseAction) sinebar.StepFaultPlan {
            return switch (action) {
                .advance_mono_ns => |delta| sinebar.StepFaultPlan.withClock(delta, 0),
                .jump_wall_ns => |delta| sinebar.StepFaultPlan.withClock(0, delta),
                else => .none,
            };
        }

        pub fn actions(state: *const State, out: []LeaseAction) []const LeaseAction {
            if (state.epoch_completed or state.fencing_lockdown) {
                return out[0..0];
            }

            if (scenario == .seeded_livelock and state.owner != null and state.mono_ns >= state.expires_mono_ns) {
                const challenger: NodeId = if (state.owner.? == .node_a) .node_b else .node_a;
                out[0] = .{ .reclaim_expired = challenger };
                return out[0..1];
            }

            var n: usize = 0;
            out[n] = .{ .acquire = .node_a };
            n += 1;
            out[n] = .{ .acquire = .node_b };
            n += 1;

            if (state.owner) |holder| {
                out[n] = .{ .renew = holder };
                n += 1;
                out[n] = .{ .release = holder };
                n += 1;

                const challenger: NodeId = if (holder == .node_a) .node_b else .node_a;
                out[n] = .{ .reclaim_expired = challenger };
                n += 1;
            }

            if (state.mono_ns < 200) {
                out[n] = .{ .advance_mono_ns = 50 };
                n += 1;
            }
            if (state.wall_ns == 1_000) {
                out[n] = .{ .jump_wall_ns = -150 };
                n += 1;
                out[n] = .{ .jump_wall_ns = 150 };
                n += 1;
            }
            if (state.owner == null and state.fencing_token > 0) {
                out[n] = .complete_epoch;
                n += 1;
            }
            return out[0..n];
        }

        pub fn step(state: *State, action: LeaseAction) bool {
            if (state.epoch_completed or state.fencing_lockdown) return false;

            switch (action) {
                .acquire => |node| {
                    if (state.owner == null) {
                        if (state.fencing_token >= 2) return false;
                        state.owner = node;
                        state.active_mask = node.bit();
                        state.expires_mono_ns = state.mono_ns + lease_ttl_ns;
                        state.fencing_token += 1;
                        return true;
                    }
                    if (scenario == .seeded_deadlock and state.owner.? != node) {
                        // Seeded deadlock: contested acquire locks down the coordinator
                        // in a non-terminal state with zero enabled actions.
                        state.fencing_lockdown = true;
                        return true;
                    }
                    return false;
                },
                .renew => |node| {
                    const holder = state.owner orelse return false;
                    if (holder != node) return false;
                    if (state.mono_ns >= state.expires_mono_ns) return false;
                    if (state.mono_ns + lease_ttl_ns <= state.expires_mono_ns) return false;
                    if (state.expires_mono_ns >= 200) return false;
                    state.expires_mono_ns = state.mono_ns + lease_ttl_ns;
                    return true;
                },
                .release => |node| {
                    const holder = state.owner orelse return false;
                    if (holder != node) return false;
                    state.owner = null;
                    state.active_mask = 0;
                    state.expires_mono_ns = 0;
                    return true;
                },
                .advance_mono_ns => |delta| {
                    if (state.mono_ns +| delta > 200) return false;
                    state.mono_ns +|= delta;
                    return true;
                },
                .jump_wall_ns => |delta| {
                    if (state.wall_ns != 1_000) return false;
                    state.wall_ns +|= delta;
                    return true;
                },
                .reclaim_expired => |challenger| {
                    const holder = state.owner orelse return false;
                    if (holder == challenger) return false;

                    if (scenario == .seeded_safety_violation) {
                        // Seeded safety bug: checks wall-clock time instead of monotonic time
                        // after a forward NTP wall jump and fails to clear the prior owner bit.
                        const wall_expired = state.wall_ns >= 1_100;
                        if (!wall_expired and state.mono_ns < state.expires_mono_ns) return false;
                        state.owner = challenger;
                        state.active_mask |= challenger.bit();
                        state.expires_mono_ns = state.mono_ns + lease_ttl_ns;
                        state.fencing_token += 1;
                        return true;
                    }

                    if (state.mono_ns < state.expires_mono_ns) return false;

                    if (scenario == .seeded_livelock) {
                        // Seeded livelock bug: spins on expiry poll without transferring the lease
                        // or advancing the fencing token (progressMetric stays constant).
                        state.reclaim_attempts +%= 1;
                        return true;
                    }

                    if (state.fencing_token >= 2) return false;
                    state.owner = challenger;
                    state.active_mask = challenger.bit();
                    state.expires_mono_ns = state.mono_ns + lease_ttl_ns;
                    state.fencing_token += 1;
                    return true;
                },
                .complete_epoch => {
                    if (state.owner != null or state.fencing_token == 0) return false;
                    state.epoch_completed = true;
                    return true;
                },
            }
        }

        pub fn inv_single_lease_owner(state: *const State) bool {
            return @popCount(state.active_mask) <= 1;
        }

        pub fn inv_owner_matches_mask(state: *const State) bool {
            if (state.owner) |holder| {
                return state.active_mask == holder.bit();
            }
            return state.active_mask == 0;
        }
    };
}

fn isChildReplayProcess() bool {
    return std.testing.environ.containsConstant("SINEBAR_CHILD_REPLAY_SBTR_HEX");
}

test "LeaseModel healthy scenario completes exhaustive BFS with dual-clock jumps and terminal states" {
    if (isChildReplayProcess()) return;

    const HealthyModel = LeaseModel(.healthy);
    const Checker = sinebar.bfs.BfsModelChecker(HealthyModel, LeaseAction);

    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 2048,
        .max_depth = 16,
        .max_stutter_steps = 6,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(sinebar.BfsStatus.completed, res.status);
    try std.testing.expect(res.explored_states > 10);

    // Verify concrete LeaseCoordinator SUT matches HealthyModel across a dual-clock expiry trace
    var sim_env = sinebar.Env.init(.{
        .initial_mono_ns = 0,
        .initial_wall_ns = 1_000,
    });
    var sut = LeaseCoordinator.init(.healthy);
    var model_state = HealthyModel.init();

    const trace_actions = [_]LeaseAction{
        .{ .acquire = .node_a },
        .{ .jump_wall_ns = -150 },
        .{ .advance_mono_ns = 50 },
        .{ .advance_mono_ns = 50 },
        .{ .reclaim_expired = .node_b },
        .{ .release = .node_b },
        .complete_epoch,
    };

    for (trace_actions) |act| {
        const model_ok = HealthyModel.step(&model_state, act);
        const sut_ok = sut.step(&sim_env, act);
        try std.testing.expectEqual(model_ok, sut_ok);
        try std.testing.expect(sinebar.hash.canonicalEql(model_state, sut.projectToModel(sim_env.clock)));
    }
    try std.testing.expect(HealthyModel.isTerminal(&model_state));
}

test "LeaseModel Exit Gate 4: seeded safety violation, seeded deadlock, and seeded livelock" {
    if (isChildReplayProcess()) return;

    // 1. Seeded safety violation (split-brain lease ownership after wall-clock jump)
    {
        const SafetyModel = LeaseModel(.seeded_safety_violation);
        const Checker = sinebar.bfs.BfsModelChecker(SafetyModel, LeaseAction);
        var res = try Checker.check(std.testing.allocator, .{
            .max_states = 1024,
            .max_depth = 12,
        });
        defer res.deinit(std.testing.allocator);

        try std.testing.expectEqual(sinebar.BfsStatus.safety_violation, res.status);
        try std.testing.expectEqualStrings("inv_single_lease_owner", res.failed_invariant.?);
        try std.testing.expect(res.counterexample.len > 0);
    }

    // 2. Seeded deadlock (contested acquire enters non-terminal fencing_lockdown)
    {
        const DeadlockModel = LeaseModel(.seeded_deadlock);
        const Checker = sinebar.bfs.BfsModelChecker(DeadlockModel, LeaseAction);
        var res = try Checker.check(std.testing.allocator, .{
            .max_states = 1024,
            .max_depth = 12,
        });
        defer res.deinit(std.testing.allocator);

        try std.testing.expectEqual(sinebar.BfsStatus.deadlock, res.status);
        try std.testing.expect(res.counterexample.len > 0);

        const replay = sinebar.bfs.replayTrace(DeadlockModel, LeaseAction, res.counterexample, .{});
        try std.testing.expectEqual(sinebar.BfsStatus.deadlock, replay.status);
    }

    // 3. Seeded livelock (reclaim_expired spins without advancing progressMetric)
    {
        const LivelockModel = LeaseModel(.seeded_livelock);
        const Checker = sinebar.bfs.BfsModelChecker(LivelockModel, LeaseAction);
        var res = try Checker.check(std.testing.allocator, .{
            .max_states = 1024,
            .max_depth = 16,
            .max_stutter_steps = 3,
        });
        defer res.deinit(std.testing.allocator);

        try std.testing.expectEqual(sinebar.BfsStatus.livelock, res.status);
        try std.testing.expect(res.counterexample.len >= 3);

        const replay = sinebar.bfs.replayTrace(LivelockModel, LeaseAction, res.counterexample, .{
            .max_stutter_steps = 3,
        });
        try std.testing.expectEqual(sinebar.BfsStatus.livelock, replay.status);
    }
}

test "LeaseModel Exit Gate 5: saved .sbtr trace reproduces exact failure in a fresh process and schema mismatch fails loudly" {
    const SafetyModel = LeaseModel(.seeded_safety_violation);

    var env_map = try std.testing.environ.createMap(std.testing.allocator);
    defer env_map.deinit();

    if (env_map.get("SINEBAR_CHILD_REPLAY_SBTR_HEX")) |hex_trace| {
        const expected_step_str = env_map.get("SINEBAR_CHILD_EXPECTED_STEP") orelse return error.MissingExpectedStep;
        const expected_step = try std.fmt.parseUnsigned(usize, expected_step_str, 10);

        const raw_len = hex_trace.len / 2;
        const sbtr_bytes = try std.testing.allocator.alloc(u8, raw_len);
        defer std.testing.allocator.free(sbtr_bytes);
        _ = try std.fmt.hexToBytes(sbtr_bytes, hex_trace);

        const decoded_steps = try sinebar.trace.decodeTrace(LeaseAction, std.testing.allocator, sbtr_bytes);
        defer std.testing.allocator.free(decoded_steps);

        const replay = sinebar.bfs.replayTrace(SafetyModel, LeaseAction, decoded_steps, .{});
        try std.testing.expectEqual(sinebar.BfsStatus.safety_violation, replay.status);
        try std.testing.expectEqualStrings("inv_single_lease_owner", replay.failed_invariant.?);
        try std.testing.expectEqual(@as(?usize, expected_step), replay.failed_step_index);

        // Also replay against the concrete LeaseCoordinator SUT in this fresh child process
        var sim_env = sinebar.Env.init(.{
            .initial_mono_ns = 0,
            .initial_wall_ns = 1_000,
        });
        var sut = LeaseCoordinator.init(.seeded_safety_violation);
        for (decoded_steps) |step_entry| {
            _ = sut.step(&sim_env, step_entry.action);
        }
        const final_projected = sut.projectToModel(sim_env.clock);
        try std.testing.expect(!SafetyModel.inv_single_lease_owner(&final_projected));
        return;
    }

    const Checker = sinebar.bfs.BfsModelChecker(SafetyModel, LeaseAction);
    var bfs_res = try Checker.check(std.testing.allocator, .{
        .max_states = 1024,
        .max_depth = 12,
    });
    defer bfs_res.deinit(std.testing.allocator);

    try std.testing.expectEqual(sinebar.BfsStatus.safety_violation, bfs_res.status);
    try std.testing.expectEqualStrings("inv_single_lease_owner", bfs_res.failed_invariant.?);
    try std.testing.expect(bfs_res.counterexample.len > 0);

    const sbtr_bytes = try sinebar.trace.encodeTrace(
        LeaseAction,
        std.testing.allocator,
        bfs_res.counterexample,
    );
    defer std.testing.allocator.free(sbtr_bytes);

    // Schema mismatch check: decoding against an altered Action union must fail loudly.
    const IncompatibleLeaseAction = union(enum) {
        acquire: NodeId,
        renew: NodeId,
        release: NodeId,
        advance_mono_ns: u32, // altered payload type (u64 -> u32)
        jump_wall_ns: i64,
        reclaim_expired: NodeId,
        complete_epoch,
    };
    try std.testing.expectError(
        error.ActionSchemaMismatch,
        sinebar.trace.decodeTrace(IncompatibleLeaseAction, std.testing.allocator, sbtr_bytes),
    );

    // Spawn a fresh child OS process and pass the serialized .sbtr trace to verify
    // independent reproduction with zero shared state.
    const hex_chars = "0123456789abcdef";
    const hex_buf = try std.testing.allocator.alloc(u8, sbtr_bytes.len * 2);
    defer std.testing.allocator.free(hex_buf);
    for (sbtr_bytes, 0..) |b, i| {
        hex_buf[i * 2] = hex_chars[b >> 4];
        hex_buf[i * 2 + 1] = hex_chars[b & 0x0f];
    }

    var step_num_buf: [32]u8 = undefined;
    var step_num_list = std.ArrayList(u8).initBuffer(&step_num_buf);
    try step_num_list.printBounded("{d}", .{bfs_res.counterexample.len - 1});

    try env_map.put("SINEBAR_CHILD_REPLAY_SBTR_HEX", hex_buf);
    try env_map.put("SINEBAR_CHILD_EXPECTED_STEP", step_num_list.items);

    const self_exe = try std.process.executablePathAlloc(std.testing.io, std.testing.allocator);
    defer std.testing.allocator.free(self_exe);

    const child_res = try std.process.run(std.testing.allocator, std.testing.io, .{
        .argv = &.{self_exe},
        .environ_map = &env_map,
    });
    defer std.testing.allocator.free(child_res.stdout);
    defer std.testing.allocator.free(child_res.stderr);

    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, child_res.term);
}
