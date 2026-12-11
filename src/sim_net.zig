const std = @import("std");
const env = @import("env.zig");
const hash = @import("hash.zig");

pub const NodeId = u8;

pub const min_drift_ppm: i32 = -500_000;
pub const max_drift_ppm: i32 = 500_000;

pub const ScaledDelta = struct {
    whole_ns: u64,
    remainder_ppm_ns: u32,
};

pub const NodeClockSkew = struct {
    mono_offset_ns: i64 = 0,
    wall_offset_ns: i64 = 0,
    drift_ppm: i32 = 0,

    pub fn clampedDriftPpm(self: NodeClockSkew) i32 {
        return std.math.clamp(self.drift_ppm, min_drift_ppm, max_drift_ppm);
    }

    pub fn normalized(self: NodeClockSkew) NodeClockSkew {
        return .{
            .mono_offset_ns = self.mono_offset_ns,
            .wall_offset_ns = self.wall_offset_ns,
            .drift_ppm = self.clampedDriftPpm(),
        };
    }

    pub fn applyTo(self: NodeClockSkew, base: env.VirtualClock) env.VirtualClock {
        const mono_ns: u64 = if (self.mono_offset_ns >= 0)
            base.mono_ns +| @as(u64, @intCast(self.mono_offset_ns))
        else
            base.mono_ns -| @abs(self.mono_offset_ns);
        const wall_ns: i64 = base.wall_ns +| self.wall_offset_ns;
        return env.VirtualClock.init(mono_ns, wall_ns);
    }

    pub fn scaleDeltaWithRemainder(self: NodeClockSkew, delta_ns: u64, remainder_ppm_ns: u32) ScaledDelta {
        const ppm: i64 = self.clampedDriftPpm();
        const factor: u128 = @intCast(@as(i64, 1_000_000) + ppm);
        const total: u128 = (@as(u128, delta_ns) * factor) + @as(u128, remainder_ppm_ns);
        const whole: u128 = total / 1_000_000;
        if (whole > std.math.maxInt(u64)) {
            return .{
                .whole_ns = std.math.maxInt(u64),
                .remainder_ppm_ns = 0,
            };
        }
        return .{
            .whole_ns = @intCast(whole),
            .remainder_ppm_ns = @intCast(total % 1_000_000),
        };
    }

    pub fn scaleDeltaNs(self: NodeClockSkew, delta_ns: u64) u64 {
        return self.scaleDeltaWithRemainder(delta_ns, 0).whole_ns;
    }
};

pub const NetError = error{
    InvalidNode,
    InvalidMessageIndex,
    LinkPartitioned,
    MessageNotReady,
    QueueFull,
    ClockOverflow,
    MonotonicClockRegression,
};

pub const NetAction = union(enum) {
    deliver: struct {
        index: u8,
    },
    drop: struct {
        index: u8,
    },
    duplicate: struct {
        index: u8,
    },
    delay: struct {
        index: u8,
        delta_ns: u64,
    },
    partition_link: struct {
        from: NodeId,
        to: NodeId,
    },
    heal_link: struct {
        from: NodeId,
        to: NodeId,
    },
    partition_symmetric: struct {
        a: NodeId,
        b: NodeId,
    },
    heal_symmetric: struct {
        a: NodeId,
        b: NodeId,
    },
    isolate_node: struct {
        node: NodeId,
    },
    heal_all,
    advance_all: struct {
        delta_ns: u64,
    },
    advance_node: struct {
        node: NodeId,
        mono_delta_ns: u64,
        wall_delta_ns: i64 = 0,
    },
    set_skew: struct {
        node: NodeId,
        skew: NodeClockSkew,
    },
    jump_wall: struct {
        node: NodeId,
        delta_ns: i64,
    },
};

fn pushDistinctType(comptime worklist: *[256]type, comptime len: *usize, comptime Candidate: type) void {
    for (worklist[0..len.*]) |existing| {
        if (existing == Candidate) return;
    }
    if (len.* >= worklist.len) {
        @compileError("SimNetwork: message type graph exceeds 256 distinct types");
    }
    worklist[len.*] = Candidate;
    len.* += 1;
}

pub fn isOwnedCanonicalMessage(comptime T: type) bool {
    return comptime blk: {
        if (!hash.isCanonicalType(T)) break :blk false;
        @setEvalBranchQuota(100_000);
        var worklist: [256]type = undefined;
        var len: usize = 0;
        pushDistinctType(&worklist, &len, T);

        var idx: usize = 0;
        while (idx < len) : (idx += 1) {
            const Current = worklist[idx];
            switch (@typeInfo(Current)) {
                .bool,
                .int,
                .float,
                .@"enum",
                .void,
                .error_set,
                .noreturn,
                .null,
                .undefined,
                .comptime_int,
                .comptime_float,
                .enum_literal,
                => {},
                .array => |arr| pushDistinctType(&worklist, &len, arr.child),
                .vector => |vec| pushDistinctType(&worklist, &len, vec.child),
                .optional => |opt| pushDistinctType(&worklist, &len, opt.child),
                .error_union => |eu| pushDistinctType(&worklist, &len, eu.payload),
                .@"struct" => |st| {
                    for (st.field_types, st.field_attrs) |FieldT, attrs| {
                        if (attrs.@"comptime") continue;
                        pushDistinctType(&worklist, &len, FieldT);
                    }
                },
                .@"union" => |un| {
                    for (un.field_types) |FieldT| {
                        pushDistinctType(&worklist, &len, FieldT);
                    }
                },
                else => break :blk false,
            }
        }
        break :blk true;
    };
}

pub fn SimNetwork(
    comptime Msg: type,
    comptime max_nodes: usize,
    comptime max_in_flight: usize,
) type {
    comptime {
        if (max_nodes == 0 or max_nodes > 64) {
            @compileError("SimNetwork: max_nodes must be in 1..=64");
        }
        if (max_in_flight == 0 or max_in_flight > 256) {
            @compileError("SimNetwork: max_in_flight must be in 1..=256");
        }
        if (!isOwnedCanonicalMessage(Msg)) {
            @compileError("SimNetwork: Msg must be pointer-free and satisfy sinebar.isCanonicalType(Msg)");
        }
    }

    return struct {
        const Self = @This();

        pub const capacity_nodes: usize = max_nodes;
        pub const capacity_in_flight: usize = max_in_flight;

        pub const Envelope = struct {
            from: NodeId,
            to: NodeId,
            deliver_after_ns: u64 = 0,
            payload: Msg,
        };

        pub const ApplyOutcome = union(enum) {
            none,
            delivered: Envelope,
        };

        pub const CanonicalView = struct {
            node_count: u8,
            blocked_links: []const u64,
            clocks: []const env.VirtualClock,
            skews: []const NodeClockSkew,
            drift_rem_ppm_ns: []const u32,
            in_flight: []const Envelope,
        };

        node_count: u8,
        blocked_links: [max_nodes]u64 = @splat(0),
        clocks: [max_nodes]env.VirtualClock = @splat(.{}),
        skews: [max_nodes]NodeClockSkew = @splat(.{}),
        drift_rem_ppm_ns: [max_nodes]u32 = @splat(0),
        in_flight_buf: [max_in_flight]Envelope = undefined,
        in_flight_len: u16 = 0,

        pub fn init(node_count: u8) NetError!Self {
            return initWithClock(node_count, .{});
        }

        pub fn initWithClock(node_count: u8, initial_clock: env.VirtualClock) NetError!Self {
            if (node_count == 0 or node_count > max_nodes) return error.InvalidNode;
            var net: Self = .{
                .node_count = node_count,
            };
            for (0..node_count) |i| {
                net.clocks[i] = initial_clock;
            }
            return net;
        }

        pub fn initWithSkews(
            node_count: u8,
            initial_clock: env.VirtualClock,
            initial_skews: []const NodeClockSkew,
        ) NetError!Self {
            if (node_count == 0 or node_count > max_nodes) return error.InvalidNode;
            if (initial_skews.len != node_count) return error.InvalidNode;
            var net = try initWithClock(node_count, initial_clock);
            for (0..node_count) |i| {
                net.skews[i] = initial_skews[i].normalized();
            }
            return net;
        }

        pub fn canonicalView(self: *const Self) CanonicalView {
            const n: usize = self.node_count;
            const m: usize = self.in_flight_len;
            return .{
                .node_count = self.node_count,
                .blocked_links = self.blocked_links[0..n],
                .clocks = self.clocks[0..n],
                .skews = self.skews[0..n],
                .drift_rem_ppm_ns = self.drift_rem_ppm_ns[0..n],
                .in_flight = self.in_flight_buf[0..m],
            };
        }

        pub fn inFlight(self: *const Self) []const Envelope {
            return self.in_flight_buf[0..self.in_flight_len];
        }

        pub fn inFlightCount(self: *const Self) usize {
            return self.in_flight_len;
        }

        pub fn isValidNode(self: *const Self, node: NodeId) bool {
            return node < self.node_count;
        }

        pub fn isPartitioned(self: *const Self, from: NodeId, to: NodeId) bool {
            if (!self.isValidNode(from) or !self.isValidNode(to)) return true;
            const mask: u64 = @as(u64, 1) << @intCast(to);
            return (self.blocked_links[from] & mask) != 0;
        }

        pub fn rawNodeClock(self: *const Self, node: NodeId) NetError!env.VirtualClock {
            if (!self.isValidNode(node)) return error.InvalidNode;
            return self.clocks[node];
        }

        pub fn nodeSkew(self: *const Self, node: NodeId) NetError!NodeClockSkew {
            if (!self.isValidNode(node)) return error.InvalidNode;
            return self.skews[node];
        }

        pub fn nodeClock(self: *const Self, node: NodeId) NetError!env.VirtualClock {
            if (!self.isValidNode(node)) return error.InvalidNode;
            return self.nodeClockUnchecked(node);
        }

        pub fn isDeliverable(self: *const Self, index: u8) bool {
            if (index >= self.in_flight_len) return false;
            const msg = self.in_flight_buf[index];
            if (self.isPartitioned(msg.from, msg.to)) return false;
            return self.nodeClockUnchecked(msg.to).mono_ns >= msg.deliver_after_ns;
        }

        pub fn nextDeliverableIndex(self: *const Self) ?u8 {
            var i: usize = 0;
            while (i < self.in_flight_len) : (i += 1) {
                const idx: u8 = @intCast(i);
                if (self.isDeliverable(idx)) return idx;
            }
            return null;
        }

        pub fn send(self: *Self, from: NodeId, to: NodeId, payload: Msg) NetError!void {
            return self.sendDelayed(from, to, payload, 0);
        }

        pub fn sendDelayed(
            self: *Self,
            from: NodeId,
            to: NodeId,
            payload: Msg,
            delay_ns: u64,
        ) NetError!void {
            if (!self.isValidNode(from) or !self.isValidNode(to)) return error.InvalidNode;
            if (self.isPartitioned(from, to)) return;
            if (self.in_flight_len >= max_in_flight) return error.QueueFull;
            const ready_at = std.math.add(u64, self.nodeClockUnchecked(to).mono_ns, delay_ns) catch {
                return error.ClockOverflow;
            };
            self.insertCanonical(.{
                .from = from,
                .to = to,
                .deliver_after_ns = ready_at,
                .payload = payload,
            });
        }

        pub fn apply(self: *Self, action: NetAction) NetError!ApplyOutcome {
            switch (action) {
                .deliver => |d| {
                    if (d.index >= self.in_flight_len) return error.InvalidMessageIndex;
                    const env_msg = self.in_flight_buf[d.index];
                    if (self.isPartitioned(env_msg.from, env_msg.to)) return error.LinkPartitioned;
                    if (self.nodeClockUnchecked(env_msg.to).mono_ns < env_msg.deliver_after_ns) {
                        return error.MessageNotReady;
                    }
                    self.removeAt(d.index);
                    return .{ .delivered = env_msg };
                },
                .drop => |d| {
                    if (d.index >= self.in_flight_len) return error.InvalidMessageIndex;
                    self.removeAt(d.index);
                    return .none;
                },
                .duplicate => |d| {
                    if (d.index >= self.in_flight_len) return error.InvalidMessageIndex;
                    if (self.in_flight_len >= max_in_flight) return error.QueueFull;
                    const copy = self.in_flight_buf[d.index];
                    self.insertCanonical(copy);
                    return .none;
                },
                .delay => |d| {
                    if (d.index >= self.in_flight_len) return error.InvalidMessageIndex;
                    var env_msg = self.in_flight_buf[d.index];
                    env_msg.deliver_after_ns = std.math.add(u64, env_msg.deliver_after_ns, d.delta_ns) catch {
                        return error.ClockOverflow;
                    };
                    self.removeAt(d.index);
                    self.insertCanonical(env_msg);
                    return .none;
                },
                .partition_link => |p| {
                    if (!self.isValidNode(p.from) or !self.isValidNode(p.to)) return error.InvalidNode;
                    self.blocked_links[p.from] |= (@as(u64, 1) << @intCast(p.to));
                    return .none;
                },
                .heal_link => |p| {
                    if (!self.isValidNode(p.from) or !self.isValidNode(p.to)) return error.InvalidNode;
                    self.blocked_links[p.from] &= ~(@as(u64, 1) << @intCast(p.to));
                    return .none;
                },
                .partition_symmetric => |p| {
                    if (!self.isValidNode(p.a) or !self.isValidNode(p.b)) return error.InvalidNode;
                    self.blocked_links[p.a] |= (@as(u64, 1) << @intCast(p.b));
                    self.blocked_links[p.b] |= (@as(u64, 1) << @intCast(p.a));
                    return .none;
                },
                .heal_symmetric => |p| {
                    if (!self.isValidNode(p.a) or !self.isValidNode(p.b)) return error.InvalidNode;
                    self.blocked_links[p.a] &= ~(@as(u64, 1) << @intCast(p.b));
                    self.blocked_links[p.b] &= ~(@as(u64, 1) << @intCast(p.a));
                    return .none;
                },
                .isolate_node => |iso| {
                    if (!self.isValidNode(iso.node)) return error.InvalidNode;
                    const all_mask: u64 = if (self.node_count == 64)
                        std.math.maxInt(u64)
                    else
                        (@as(u64, 1) << @intCast(self.node_count)) - 1;
                    const self_bit: u64 = @as(u64, 1) << @intCast(iso.node);
                    self.blocked_links[iso.node] |= (all_mask & ~self_bit);
                    for (0..self.node_count) |i| {
                        if (i == iso.node) continue;
                        self.blocked_links[i] |= self_bit;
                    }
                    return .none;
                },
                .heal_all => {
                    for (0..self.node_count) |i| {
                        self.blocked_links[i] = 0;
                    }
                    return .none;
                },
                .advance_all => |a| {
                    for (0..self.node_count) |i| {
                        const step = self.skews[i].scaleDeltaWithRemainder(a.delta_ns, self.drift_rem_ppm_ns[i]);
                        self.drift_rem_ppm_ns[i] = step.remainder_ppm_ns;
                        const next_wall_i128: i128 = @as(i128, self.clocks[i].wall_ns) + @as(i128, step.whole_ns);
                        const clamped_wall: i64 = @intCast(std.math.clamp(
                            next_wall_i128,
                            @as(i128, std.math.minInt(i64)),
                            @as(i128, std.math.maxInt(i64)),
                        ));
                        self.clocks[i].mono_ns +|= step.whole_ns;
                        self.clocks[i].wall_ns = clamped_wall;
                    }
                    return .none;
                },
                .advance_node => |a| {
                    if (!self.isValidNode(a.node)) return error.InvalidNode;
                    self.clocks[a.node].advance(a.mono_delta_ns, a.wall_delta_ns);
                    return .none;
                },
                .set_skew => |s| {
                    if (!self.isValidNode(s.node)) return error.InvalidNode;
                    const next_skew = s.skew.normalized();
                    const current_mono = self.nodeClockUnchecked(s.node).mono_ns;
                    const next_mono = next_skew.applyTo(self.clocks[s.node]).mono_ns;
                    if (next_mono < current_mono) return error.MonotonicClockRegression;
                    self.skews[s.node] = next_skew;
                    return .none;
                },
                .jump_wall => |j| {
                    if (!self.isValidNode(j.node)) return error.InvalidNode;
                    self.clocks[j.node].jumpWall(j.delta_ns);
                    return .none;
                },
            }
        }

        pub fn appendDeliverableActions(self: *const Self, out: []NetAction) []NetAction {
            var count: usize = 0;
            var i: usize = 0;
            while (i < self.in_flight_len and count < out.len) : (i += 1) {
                const idx: u8 = @intCast(i);
                if (self.isDeliverable(idx)) {
                    out[count] = .{ .deliver = .{ .index = idx } };
                    count += 1;
                }
            }
            return out[0..count];
        }

        pub fn appendDropActions(self: *const Self, out: []NetAction) []NetAction {
            var count: usize = 0;
            var i: usize = 0;
            while (i < self.in_flight_len and count < out.len) : (i += 1) {
                out[count] = .{ .drop = .{ .index = @intCast(i) } };
                count += 1;
            }
            return out[0..count];
        }

        fn nodeClockUnchecked(self: *const Self, node: NodeId) env.VirtualClock {
            return self.skews[node].applyTo(self.clocks[node]);
        }

        fn insertCanonical(self: *Self, env_msg: Envelope) void {
            const len: usize = self.in_flight_len;
            var pos: usize = len;
            while (pos > 0) : (pos -= 1) {
                if (hash.canonicalOrder(Envelope, self.in_flight_buf[pos - 1], env_msg) != .gt) {
                    break;
                }
                self.in_flight_buf[pos] = self.in_flight_buf[pos - 1];
            }
            self.in_flight_buf[pos] = env_msg;
            self.in_flight_len += 1;
        }

        fn removeAt(self: *Self, index: usize) void {
            const len: usize = self.in_flight_len;
            var i: usize = index;
            while (i + 1 < len) : (i += 1) {
                self.in_flight_buf[i] = self.in_flight_buf[i + 1];
            }
            self.in_flight_len -= 1;
        }
    };
}

test "isOwnedCanonicalMessage rejects borrowed slice payloads even with canonicalView" {
    const BorrowedMsg = struct {
        data: []const u8,
        pub fn canonicalView(self: *const @This()) []const u8 {
            return self.data;
        }
    };
    const OwnedMsg = struct {
        buf: [4]u8,
        len: u8,
        pub fn canonicalView(self: *const @This()) []const u8 {
            return self.buf[0..self.len];
        }
    };

    try std.testing.expect(hash.isCanonicalType(BorrowedMsg));
    try std.testing.expect(!isOwnedCanonicalMessage(BorrowedMsg));
    try std.testing.expect(isOwnedCanonicalMessage(OwnedMsg));
    try std.testing.expect(isOwnedCanonicalMessage(u32));
}

test "SimNetwork validates node counts and node IDs at runtime" {
    const Net = SimNetwork(u8, 4, 4);
    try std.testing.expectError(error.InvalidNode, Net.init(0));
    try std.testing.expectError(error.InvalidNode, Net.init(5));
    try std.testing.expectError(error.InvalidNode, Net.initWithClock(0, .{}));
    try std.testing.expectError(error.InvalidNode, Net.initWithClock(5, .{}));

    const bad_skews = [_]NodeClockSkew{.{}};
    try std.testing.expectError(error.InvalidNode, Net.initWithSkews(2, .{}, &bad_skews));

    const net = try Net.init(2);
    try std.testing.expectError(error.InvalidNode, net.rawNodeClock(2));
    try std.testing.expectError(error.InvalidNode, net.nodeSkew(2));
    try std.testing.expectError(error.InvalidNode, net.nodeClock(2));
    try std.testing.expectError(error.InvalidNode, net.nodeClock(100));
}

test "SimNetwork is canonicalHash-safe and order-independent across in-flight messages" {
    const Msg = union(enum) {
        ping: u16,
        vote: struct { term: u8, granted: bool },
    };
    const Net = SimNetwork(Msg, 4, 8);

    try std.testing.expect(hash.isCanonicalType(Net));
    try std.testing.expect(hash.isCanonicalType(NetAction));

    var a = try Net.init(3);
    try a.send(0, 1, .{ .ping = 7 });
    try a.send(2, 0, .{ .vote = .{ .term = 2, .granted = true } });

    var b = try Net.init(3);
    try b.send(2, 0, .{ .vote = .{ .term = 2, .granted = true } });
    try b.send(0, 1, .{ .ping = 7 });

    try std.testing.expectEqual(hash.canonicalHash(a), hash.canonicalHash(b));
    try std.testing.expect(hash.canonicalEql(a, b));

    _ = try a.apply(.{ .duplicate = .{ .index = 0 } });
    try std.testing.expectEqual(@as(usize, 3), a.inFlightCount());
    try std.testing.expect(!hash.canonicalEql(a, b));

    _ = try a.apply(.{ .drop = .{ .index = 0 } });
    try std.testing.expect(hash.canonicalEql(a, b));
}

test "SimNetwork handles asymmetric partitions, symmetric partitions, isolation, and 64-node boundary" {
    const Net = SimNetwork(u8, 64, 8);
    var net = try Net.init(64);

    try net.send(0, 63, 42);
    try std.testing.expectEqual(@as(usize, 1), net.inFlightCount());

    _ = try net.apply(.{ .partition_link = .{ .from = 0, .to = 63 } });
    try std.testing.expect(net.isPartitioned(0, 63));
    try std.testing.expect(!net.isPartitioned(63, 0));
    try std.testing.expect(!net.isDeliverable(0));
    try std.testing.expectError(error.LinkPartitioned, net.apply(.{ .deliver = .{ .index = 0 } }));

    try net.send(0, 63, 99);
    try std.testing.expectEqual(@as(usize, 1), net.inFlightCount());

    _ = try net.apply(.{ .heal_link = .{ .from = 0, .to = 63 } });
    const delivered = try net.apply(.{ .deliver = .{ .index = 0 } });
    try std.testing.expectEqual(@as(u8, 42), delivered.delivered.payload);

    _ = try net.apply(.{ .isolate_node = .{ .node = 63 } });
    try std.testing.expect(net.isPartitioned(0, 63));
    try std.testing.expect(net.isPartitioned(63, 0));
    try std.testing.expect(!net.isPartitioned(63, 63));
    try std.testing.expect(!net.isPartitioned(0, 1));

    _ = try net.apply(.heal_all);
    try std.testing.expect(!net.isPartitioned(0, 63));
    try std.testing.expect(!net.isPartitioned(63, 0));

    _ = try net.apply(.{ .partition_symmetric = .{ .a = 1, .b = 2 } });
    try std.testing.expect(net.isPartitioned(1, 2));
    try std.testing.expect(net.isPartitioned(2, 1));
    _ = try net.apply(.{ .heal_symmetric = .{ .a = 1, .b = 2 } });
    try std.testing.expect(!net.isPartitioned(1, 2));
    try std.testing.expect(!net.isPartitioned(2, 1));
}

test "SimNetwork per-node VirtualClock skew, fractional drift, monotonicity, overflow, and wall clamping" {
    const Net = SimNetwork(u8, 3, 4);
    const skews = [_]NodeClockSkew{
        .{ .mono_offset_ns = std.math.minInt(i64), .wall_offset_ns = -500, .drift_ppm = -1_000_000 },
        .{ .mono_offset_ns = 250, .wall_offset_ns = 100, .drift_ppm = 100_000 },
        .{},
    };
    var net = try Net.initWithSkews(3, env.VirtualClock.init(1_000, 10_000), &skews);

    try std.testing.expectEqual(@as(u64, 0), (try net.nodeClock(0)).mono_ns);
    try std.testing.expectEqual(@as(i64, 9_500), (try net.nodeClock(0)).wall_ns);
    try std.testing.expectEqual(min_drift_ppm, (try net.nodeSkew(0)).drift_ppm);
    try std.testing.expectEqual(@as(u64, 1_250), (try net.nodeClock(1)).mono_ns);

    try std.testing.expectError(
        error.MonotonicClockRegression,
        net.apply(.{ .set_skew = .{ .node = 1, .skew = .{ .mono_offset_ns = 249 } } }),
    );
    try std.testing.expectEqual(@as(u64, 1_250), (try net.nodeClock(1)).mono_ns);

    try net.sendDelayed(0, 1, 7, 1_000);
    try std.testing.expectError(error.MessageNotReady, net.apply(.{ .deliver = .{ .index = 0 } }));
    try std.testing.expectEqual(@as(?u8, null), net.nextDeliverableIndex());

    _ = try net.apply(.{ .advance_all = .{ .delta_ns = 1_000 } });
    try std.testing.expectEqual(@as(u64, 2_350), (try net.nodeClock(1)).mono_ns);
    try std.testing.expectEqual(@as(?u8, 0), net.nextDeliverableIndex());

    _ = try net.apply(.{ .delay = .{ .index = 0, .delta_ns = 500 } });
    try std.testing.expectError(error.MessageNotReady, net.apply(.{ .deliver = .{ .index = 0 } }));

    _ = try net.apply(.{ .advance_node = .{ .node = 1, .mono_delta_ns = 400, .wall_delta_ns = 400 } });
    const out = try net.apply(.{ .deliver = .{ .index = 0 } });
    try std.testing.expectEqual(@as(u8, 7), out.delivered.payload);

    _ = try net.apply(.{ .jump_wall = .{ .node = 1, .delta_ns = -5_000 } });
    try std.testing.expectEqual(@as(i64, 6_600), (try net.nodeClock(1)).wall_ns);

    var split = try Net.initWithSkews(2, .{}, &.{
        .{ .drift_ppm = min_drift_ppm },
        .{},
    });
    var combined = try Net.initWithSkews(2, .{}, &.{
        .{ .drift_ppm = min_drift_ppm },
        .{},
    });
    try split.sendDelayed(1, 0, 5, 1);
    try combined.sendDelayed(1, 0, 5, 1);

    _ = try split.apply(.{ .advance_all = .{ .delta_ns = 1 } });
    try std.testing.expectEqual(@as(u64, 0), (try split.nodeClock(0)).mono_ns);
    try std.testing.expect(!split.isDeliverable(0));
    _ = try split.apply(.{ .advance_all = .{ .delta_ns = 1 } });
    _ = try combined.apply(.{ .advance_all = .{ .delta_ns = 2 } });

    try std.testing.expectEqual(@as(u64, 1), (try split.nodeClock(0)).mono_ns);
    try std.testing.expect(split.isDeliverable(0));
    try std.testing.expectEqual(hash.canonicalHash(split), hash.canonicalHash(combined));
    try std.testing.expect(hash.canonicalEql(split, combined));

    var neg_wall = try Net.initWithClock(1, env.VirtualClock.init(0, std.math.minInt(i64)));
    _ = try neg_wall.apply(.{ .advance_all = .{ .delta_ns = @as(u64, 1) << 63 } });
    try std.testing.expectEqual(@as(i64, 0), (try neg_wall.nodeClock(0)).wall_ns);

    var neg_clamp = try Net.initWithClock(1, env.VirtualClock.init(0, -100));
    _ = try neg_clamp.apply(.{ .advance_all = .{ .delta_ns = (@as(u64, 1) << 63) + 99 } });
    try std.testing.expectEqual(std.math.maxInt(i64), (try neg_clamp.nodeClock(0)).wall_ns);

    var max_mono = try Net.initWithClock(2, env.VirtualClock.init(std.math.maxInt(u64), 0));
    try std.testing.expectError(error.ClockOverflow, max_mono.sendDelayed(0, 1, 1, 1));
    try std.testing.expectEqual(@as(usize, 0), max_mono.inFlightCount());
    try max_mono.sendDelayed(0, 1, 1, 0);
    try std.testing.expectEqual(@as(usize, 1), max_mono.inFlightCount());
    try std.testing.expectError(error.ClockOverflow, max_mono.apply(.{ .delay = .{ .index = 0, .delta_ns = 1 } }));
    try std.testing.expectEqual(@as(usize, 1), max_mono.inFlightCount());
}

test "SimNetwork composes directly with BfsModelChecker to find partition-induced split-brain" {
    const bfs = @import("bfs.zig");

    const Msg = enum(u8) { heartbeat };
    const Net = SimNetwork(Msg, 2, 4);
    const Action = union(enum) {
        send_heartbeat,
        follower_timeout_takeover,
        net: NetAction,
    };

    const makeModel = struct {
        fn build(comptime allow_partition: bool) type {
            return struct {
                pub const State = struct {
                    net: Net,
                    leader_active: [2]bool = .{ true, false },
                    heartbeat_sent: bool = false,
                };

                pub fn init() State {
                    return .{ .net = Net.init(2) catch unreachable };
                }

                pub fn actions(s: *const State, out: []Action) []Action {
                    var n: usize = 0;
                    if (!s.heartbeat_sent and n < out.len) {
                        out[n] = .send_heartbeat;
                        n += 1;
                    }
                    if (allow_partition and !s.net.isPartitioned(0, 1) and n < out.len) {
                        out[n] = .{ .net = .{ .partition_link = .{ .from = 0, .to = 1 } } };
                        n += 1;
                    }
                    if (!s.leader_active[1] and s.net.isPartitioned(0, 1) and n < out.len) {
                        out[n] = .follower_timeout_takeover;
                        n += 1;
                    }
                    var net_buf: [4]NetAction = undefined;
                    const deliverables = s.net.appendDeliverableActions(&net_buf);
                    for (deliverables) |act| {
                        if (n >= out.len) break;
                        out[n] = .{ .net = act };
                        n += 1;
                    }
                    return out[0..n];
                }

                pub fn step(s: *State, a: Action) NetError!void {
                    switch (a) {
                        .send_heartbeat => {
                            try s.net.send(0, 1, .heartbeat);
                            s.heartbeat_sent = true;
                        },
                        .follower_timeout_takeover => {
                            if (s.net.isPartitioned(0, 1)) {
                                s.leader_active[1] = true;
                            }
                        },
                        .net => |na| {
                            _ = try s.net.apply(na);
                        },
                    }
                }

                pub fn isTerminal(s: *const State) bool {
                    return s.heartbeat_sent and s.net.inFlightCount() == 0 and !s.net.isPartitioned(0, 1);
                }

                pub fn inv_single_leader(s: *const State) bool {
                    return !(s.leader_active[0] and s.leader_active[1]);
                }
            };
        }
    }.build;

    var safe_res = try bfs.BfsModelChecker(makeModel(false), Action).check(std.testing.allocator, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer safe_res.deinit(std.testing.allocator);
    try std.testing.expectEqual(bfs.BfsStatus.completed, safe_res.status);

    var res = try bfs.BfsModelChecker(makeModel(true), Action).check(std.testing.allocator, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(bfs.BfsStatus.safety_violation, res.status);
    try std.testing.expectEqualStrings("inv_single_leader", res.failed_invariant.?);
    var saw_partition = false;
    for (res.counterexample) |step| {
        if (step.action == .net and step.action.net == .partition_link) {
            saw_partition = true;
            break;
        }
    }
    try std.testing.expect(saw_partition);
}

test "SimNetwork NetAction works with ShadowRunner, shrinkTrace, and SBTR round-trip" {
    const trace = @import("trace.zig");
    const shadow = @import("shadow.zig");

    const Msg = enum(u8) { bump };
    const Net = SimNetwork(Msg, 2, 4);
    const Action = union(enum) {
        send_bump,
        net: NetAction,
    };

    const Model = struct {
        pub const State = struct {
            net: Net,
            delivered_count: u8 = 0,
        };
        pub fn init() State {
            return .{ .net = Net.init(2) catch unreachable };
        }
        pub fn step(s: *State, a: Action) NetError!void {
            switch (a) {
                .send_bump => try s.net.send(0, 1, .bump),
                .net => |na| {
                    const out = try s.net.apply(na);
                    if (out == .delivered) {
                        s.delivered_count +|= 1;
                    }
                },
            }
        }
    };

    const BuggySut = struct {
        s: Model.State,
        pub fn init() @This() {
            return .{ .s = Model.init() };
        }
        pub fn step(self: *@This(), a: Action) NetError!void {
            try Model.step(&self.s, a);
            if (self.s.delivered_count == 1) {
                self.s.delivered_count = 99;
            }
        }
        pub fn projectToModel(self: *const @This()) Model.State {
            return self.s;
        }
    };

    const steps = [_]trace.TraceStep(Action){
        trace.TraceStep(Action).init(.{ .net = .{ .advance_all = .{ .delta_ns = 100 } } }),
        trace.TraceStep(Action).init(.send_bump),
        trace.TraceStep(Action).init(.{ .net = .{ .advance_all = .{ .delta_ns = 50 } } }),
        trace.TraceStep(Action).init(.{ .net = .{ .deliver = .{ .index = 0 } } }),
    };

    const encoded = try trace.encodeTrace(Action, std.testing.allocator, &steps);
    defer std.testing.allocator.free(encoded);
    const decoded = try trace.decodeTrace(Action, std.testing.allocator, encoded);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqual(steps.len, decoded.len);
    for (steps, decoded) |expected, actual| {
        try std.testing.expect(hash.canonicalEql(expected.action, actual.action));
    }

    const Runner = shadow.ShadowRunner(Model, BuggySut, Action);
    const summary = Runner.runTrace(decoded, .{});
    try std.testing.expect(!summary.passed);

    var shrunk = try Runner.shrinkFailure(
        std.testing.allocator,
        decoded,
        summary.signature().?,
        .{},
        .{},
    );
    defer shrunk.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), shrunk.shrunk_len);
}
