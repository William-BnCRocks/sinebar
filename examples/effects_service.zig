const std = @import("std");
const sinebar = @import("sinebar");
const effects = sinebar.effects;

pub const production_wiring =
    \\Production code builds one operating system bundle under `cmd/` and passes it to
    \\the same service. Only that file touches `std.Io`:
    \\
    \\    const OsBundle = struct {
    \\        pub const Clock = struct {
    \\            io: std.Io,
    \\
    \\            pub fn monoNs(self: *Clock) u64 {
    \\                return @intCast(std.Io.Clock.awake.now(self.io).nanoseconds);
    \\            }
    \\            pub fn wallNs(self: *Clock) i64 {
    \\                return @intCast(std.Io.Clock.real.now(self.io).nanoseconds);
    \\            }
    \\            pub fn sleepNs(self: *Clock, ns: u64) std.Io.Cancelable!void {
    \\                try self.io.sleep(.fromNanoseconds(ns), .awake);
    \\            }
    \\        };
    \\        pub const Net = UdpNet;    // maps Address to socket addresses
    \\        pub const Fs = DataDir;    // resolves paths inside one directory
    \\        pub const Rng = OsRandom;  // fills from io.random
    \\
    \\        clock: Clock,
    \\        net: Net,
    \\        fs: Fs,
    \\        rng: Rng,
    \\    };
    \\
    \\`HeartbeatService(OsBundle)` then reports any missing or mistyped method as a
    \\compile error, and each effect compiles to a direct call.
;

pub const service_address: effects.Address = 1;
pub const monitor_address: effects.Address = 2;
pub const log_path = "heartbeat.log";

pub fn HeartbeatService(comptime Svc: type) type {
    comptime effects.validateServiceBundle(Svc);
    return struct {
        const Self = @This();

        pub const MAX_ATTEMPTS: u32 = 5;
        pub const poll_ns: u64 = 1 * std.time.ns_per_ms;
        pub const MAX_POLLS_PER_ATTEMPT: u32 = 10;
        pub const MAX_REPLY_BYTES: usize = effects.MAX_NET_PAYLOAD_BYTES;

        svc: *Svc,

        pub fn beat(self: Self) !u32 {
            var token: [8]u8 = undefined;
            self.svc.rng.fill(&token);
            var attempt: u32 = 1;
            while (attempt <= MAX_ATTEMPTS) : (attempt += 1) {
                try self.svc.net.send(service_address, monitor_address, &token);
                if (!try self.awaitAck(token)) continue;
                var line: [64]u8 = undefined;
                try self.svc.fs.append(log_path, try std.fmt.bufPrint(&line, "wall_ns={d} attempts={d}\n", .{
                    self.svc.clock.wallNs(),
                    attempt,
                }));
                return attempt;
            }
            return error.MonitorUnreachable;
        }

        fn awaitAck(self: Self, token: [8]u8) !bool {
            for (0..MAX_POLLS_PER_ATTEMPT) |_| {
                try self.svc.clock.sleepNs(poll_ns);
                var reply: [MAX_REPLY_BYTES]u8 = undefined;
                while (try self.svc.net.recv(service_address, &reply)) |datagram| {
                    if (datagram.from == monitor_address and std.mem.eql(u8, reply[0..datagram.len], &token)) return true;
                }
            }
            return false;
        }
    };
}

fn runDemo(layer: *effects.TestLayer) !u32 {
    layer.init(.{ .seed = 42 });
    try layer.net.planFault(0, .drop);
    try layer.net.planFault(1, .{ .delay_ns = 3 * std.time.ns_per_ms });

    var expected_rng = effects.DeterministicRng.init(42);
    var token: [8]u8 = undefined;
    expected_rng.fill(&token);
    try layer.net.send(monitor_address, service_address, &token);
    try layer.net.send(monitor_address, service_address, &token);

    const service: HeartbeatService(effects.TestLayer) = .{ .svc = layer };
    return service.beat();
}

pub fn main() !void {
    var layer: effects.TestLayer = undefined;
    const attempts = try runDemo(&layer);
    var log: [256]u8 = undefined;
    const log_len = try layer.fs.readAt(log_path, 0, &log);
    std.debug.print("heartbeat acknowledged after {d} attempt(s) at mono_ns={d}\n{s}", .{
        attempts,
        layer.clock.monoNs(),
        log[0..log_len],
    });
}

test "heartbeat ignores the dropped ack and accepts the delayed one" {
    var layer: effects.TestLayer = undefined;
    try std.testing.expectEqual(@as(u32, 1), try runDemo(&layer));
    try std.testing.expectEqual(@as(u64, 3 * std.time.ns_per_ms), layer.clock.monoNs());
    var log: [64]u8 = undefined;
    const log_len = try layer.fs.readAt(log_path, 0, &log);
    try std.testing.expectEqualStrings("wall_ns=3000000 attempts=1\n", log[0..log_len]);
}

test "heartbeat drains oversized datagrams and accepts the ack behind them" {
    for ([_]usize{ 9, effects.MAX_NET_PAYLOAD_BYTES }) |oversized_len| {
        var layer: effects.TestLayer = undefined;
        layer.init(.{ .seed = 7 });
        var expected_rng = effects.DeterministicRng.init(7);
        var token: [8]u8 = undefined;
        expected_rng.fill(&token);

        var oversized: [effects.MAX_NET_PAYLOAD_BYTES]u8 = @splat(0);
        @memcpy(oversized[0..token.len], &token);
        const unrelated_address: effects.Address = 3;
        try layer.net.send(unrelated_address, service_address, oversized[0..oversized_len]);
        try layer.net.send(monitor_address, service_address, oversized[0..oversized_len]);
        try layer.net.send(monitor_address, service_address, &token);

        const service: HeartbeatService(effects.TestLayer) = .{ .svc = &layer };
        try std.testing.expectEqual(@as(u32, 1), try service.beat());
        try std.testing.expectEqual(@as(usize, 1), layer.net.queuedCount());
    }
}

test "heartbeat stops after its attempt limit without real time passing" {
    var layer: effects.TestLayer = undefined;
    layer.init(.{});
    const Service = HeartbeatService(effects.TestLayer);
    const service: Service = .{ .svc = &layer };
    try std.testing.expectError(error.MonitorUnreachable, service.beat());
    const waited_ns = Service.MAX_ATTEMPTS * Service.MAX_POLLS_PER_ATTEMPT * Service.poll_ns;
    try std.testing.expectEqual(waited_ns, layer.clock.monoNs());
    try std.testing.expectError(error.FileNotFound, layer.fs.size(log_path));
}
