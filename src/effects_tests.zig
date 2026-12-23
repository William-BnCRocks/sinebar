const std = @import("std");
const effects = @import("effects.zig");

const testing = std.testing;
const Address = effects.Address;
const TestLayer = effects.TestLayer;

const client_address: Address = 1;
const server_address: Address = 2;
const journal_path = "journal";

fn RetryClient(comptime Svc: type) type {
    comptime effects.validateServiceBundle(Svc);
    return struct {
        const Self = @This();

        const MAX_ATTEMPTS: u32 = 4;
        const timeout_ns: u64 = 100;

        const State = enum { idle, waiting, acknowledged, timed_out };

        svc: *Svc,
        state: State = .idle,
        request_id: u64 = 0,
        attempts: u32 = 0,
        deadline_ns: u64 = 0,
        stale_replies: u32 = 0,

        fn start(self: *Self) !void {
            std.debug.assert(self.state != .waiting);
            self.request_id = self.svc.rng.nextU64();
            self.attempts = 0;
            try self.transmit();
            self.state = .waiting;
        }

        fn poll(self: *Self) !void {
            if (self.state != .waiting) return;
            var reply: [8]u8 = undefined;
            while (try self.svc.net.recv(client_address, &reply)) |datagram| {
                const matches = datagram.from == server_address and datagram.len == reply.len and
                    std.mem.readInt(u64, &reply, .little) == self.request_id;
                if (matches) {
                    self.state = .acknowledged;
                    return;
                }
                self.stale_replies += 1;
            }
            if (self.svc.clock.monoNs() < self.deadline_ns) return;
            if (self.attempts == MAX_ATTEMPTS) {
                self.state = .timed_out;
                return;
            }
            try self.transmit();
        }

        fn transmit(self: *Self) !void {
            var request: [8]u8 = undefined;
            std.mem.writeInt(u64, &request, self.request_id, .little);
            try self.svc.net.send(client_address, server_address, &request);
            self.attempts += 1;
            self.deadline_ns = self.svc.clock.monoNs() + timeout_ns;
        }
    };
}

fn JournalServer(comptime Svc: type) type {
    comptime effects.validateServiceBundle(Svc);
    return struct {
        const Self = @This();

        svc: *Svc,

        fn poll(self: *Self) !void {
            var request: [8]u8 = undefined;
            while (try self.svc.net.recv(server_address, &request)) |datagram| {
                if (datagram.len != request.len) continue;
                if (!try self.isRecorded(request)) try self.svc.fs.append(journal_path, &request);
                try self.svc.net.send(server_address, datagram.from, &request);
            }
        }

        fn isRecorded(self: *Self, request: [8]u8) !bool {
            var record: [8]u8 = undefined;
            var offset: usize = 0;
            while (true) : (offset += record.len) {
                const count = self.svc.fs.readAt(journal_path, offset, &record) catch |err| switch (err) {
                    error.FileNotFound => return false,
                    else => return err,
                };
                if (count < record.len) return false;
                if (std.mem.eql(u8, &record, &request)) return true;
            }
        }
    };
}

const MAX_SIMULATION_STEPS: usize = 64;
const step_ns: u64 = 10;

fn runToCompletion(layer: *TestLayer, client: *RetryClient(TestLayer), server: ?*JournalServer(TestLayer)) !void {
    for (0..MAX_SIMULATION_STEPS) |_| {
        if (server) |live| try live.poll();
        try client.poll();
        if (client.state != .waiting) return;
        try layer.clock.sleepNs(step_ns);
    }
    return error.SimulationDidNotFinish;
}

test "retry protocol acknowledges on the first attempt over a healthy network" {
    var layer: TestLayer = undefined;
    layer.init(.{ .seed = 7 });
    var client: RetryClient(TestLayer) = .{ .svc = &layer };
    var server: JournalServer(TestLayer) = .{ .svc = &layer };

    try client.start();
    try runToCompletion(&layer, &client, &server);

    try testing.expectEqual(.acknowledged, client.state);
    try testing.expectEqual(@as(u32, 1), client.attempts);
    try testing.expectEqual(@as(u64, 0), layer.clock.monoNs());
    try testing.expectEqual(@as(usize, 8), try layer.fs.size(journal_path));
}

test "retry protocol survives a dropped request and a dropped reply without a duplicate record" {
    var layer: TestLayer = undefined;
    layer.init(.{ .seed = 7 });
    try layer.net.planFault(0, .drop);
    try layer.net.planFault(2, .drop);
    var client: RetryClient(TestLayer) = .{ .svc = &layer };
    var server: JournalServer(TestLayer) = .{ .svc = &layer };

    try client.start();
    try runToCompletion(&layer, &client, &server);

    try testing.expectEqual(.acknowledged, client.state);
    try testing.expectEqual(@as(u32, 3), client.attempts);
    try testing.expectEqual(@as(u64, 2), layer.net.drop_count);
    try testing.expectEqual(@as(usize, 8), try layer.fs.size(journal_path));
}

test "retry protocol gives up at the exact virtual deadline when no server answers" {
    var layer: TestLayer = undefined;
    layer.init(.{ .initial_mono_ns = 1_000, .initial_wall_ns = -50 });
    var client: RetryClient(TestLayer) = .{ .svc = &layer };

    try client.start();
    try runToCompletion(&layer, &client, null);

    try testing.expectEqual(.timed_out, client.state);
    try testing.expectEqual(@as(u32, 4), client.attempts);
    try testing.expectEqual(@as(u64, 1_400), layer.clock.monoNs());
    try testing.expectEqual(@as(i64, 350), layer.clock.wallNs());
    try testing.expectEqual(@as(usize, 4), layer.net.queuedCount());
}

test "late reply to an earlier request is not accepted for the next one" {
    var layer: TestLayer = undefined;
    layer.init(.{ .seed = 9 });
    try layer.net.planFault(1, .duplicate);
    var client: RetryClient(TestLayer) = .{ .svc = &layer };
    var server: JournalServer(TestLayer) = .{ .svc = &layer };

    try client.start();
    try runToCompletion(&layer, &client, &server);
    const first_id = client.request_id;
    try testing.expectEqual(@as(usize, 1), layer.net.queuedCount());

    try client.start();
    try runToCompletion(&layer, &client, &server);

    try testing.expect(client.request_id != first_id);
    try testing.expectEqual(.acknowledged, client.state);
    try testing.expectEqual(@as(u32, 1), client.stale_replies);
    try testing.expectEqual(@as(usize, 16), try layer.fs.size(journal_path));
}

test "server surfaces a full disk instead of acknowledging" {
    var layer: TestLayer = undefined;
    layer.init(.{ .disk_capacity_bytes = 7 });
    var client: RetryClient(TestLayer) = .{ .svc = &layer };
    var server: JournalServer(TestLayer) = .{ .svc = &layer };

    try client.start();
    try testing.expectError(error.NoSpaceLeft, server.poll());
    try client.poll();
    try testing.expectEqual(.waiting, client.state);
    try testing.expectError(error.FileNotFound, layer.fs.size(journal_path));
}

const RunOutcome = struct {
    request_id: u64,
    attempts: u32,
    finished_mono_ns: u64,
};

fn runSeeded(seed: u64) !RunOutcome {
    var layer: TestLayer = undefined;
    layer.init(.{ .seed = seed });
    for (0..4) |send_index| {
        if (layer.rng.nextU64() % 2 == 0) try layer.net.planFault(send_index, .drop);
    }
    var client: RetryClient(TestLayer) = .{ .svc = &layer };
    var server: JournalServer(TestLayer) = .{ .svc = &layer };
    try client.start();
    try runToCompletion(&layer, &client, &server);
    return .{
        .request_id = client.request_id,
        .attempts = client.attempts,
        .finished_mono_ns = layer.clock.monoNs(),
    };
}

test "same seed replays the same run and seeds cover different fault schedules" {
    var attempts_seen: [5]bool = @splat(false);
    for (0..32) |seed| {
        const first = try runSeeded(seed);
        try testing.expectEqual(first, try runSeeded(seed));
        attempts_seen[first.attempts] = true;
    }
    try testing.expect(attempts_seen[1] and attempts_seen[2] and attempts_seen[3]);
}

test "clock sleeps advance both clocks and wall jumps leave monotonic time alone" {
    var clock = effects.MemoryClock.init(5, 100);
    try clock.sleepNs(10);
    clock.jumpWall(-200);
    try testing.expectEqual(@as(u64, 15), clock.monoNs());
    try testing.expectEqual(@as(i64, -90), clock.wallNs());
}

test "clock overflow is an error and leaves the clock unchanged" {
    var mono_limit = effects.MemoryClock.init(std.math.maxInt(u64), 0);
    try testing.expectError(error.ClockOverflow, mono_limit.sleepNs(1));
    try testing.expectEqual(@as(i64, 0), mono_limit.wallNs());

    var wall_limit = effects.MemoryClock.init(0, std.math.maxInt(i64));
    try testing.expectError(error.ClockOverflow, wall_limit.sleepNs(1));
    try testing.expectError(error.ClockOverflow, wall_limit.sleepNs(std.math.maxInt(u64)));
    try testing.expectEqual(@as(u64, 0), wall_limit.monoNs());
}

fn expectNext(net: *effects.MemoryNet, at: Address, expected: ?[]const u8) !void {
    var buffer: [effects.MAX_NET_PAYLOAD_BYTES]u8 = undefined;
    const datagram = try net.recv(at, &buffer);
    if (expected) |bytes| {
        try testing.expectEqualStrings(bytes, buffer[0..(datagram orelse return error.MissingDatagram).len]);
    } else {
        try testing.expectEqual(null, datagram);
    }
}

test "network keeps send order per destination and reports the sender" {
    var clock: effects.MemoryClock = .{};
    var net = effects.MemoryNet.init(&clock);
    try net.send(1, 9, "a");
    try net.send(2, 8, "b");
    try net.send(3, 9, "c");

    var buffer: [1]u8 = undefined;
    const first = (try net.recv(9, &buffer)).?;
    try testing.expectEqual(effects.Datagram{ .from = 1, .len = 1 }, first);
    try expectNext(&net, 9, "c");
    try expectNext(&net, 9, null);
    try expectNext(&net, 8, "b");
    try testing.expectEqual(@as(usize, 0), net.queuedCount());
}

test "network applies drop, duplicate, overtake, and delay faults by send index" {
    var clock: effects.MemoryClock = .{};
    var net = effects.MemoryNet.init(&clock);
    try net.planFault(0, .{ .delay_ns = 50 });
    try net.planFault(2, .drop);
    try net.planFault(3, .duplicate);
    try net.planFault(4, .overtake_queued);
    for ([_][]const u8{ "delayed", "plain", "dropped", "twice", "first" }) |payload| {
        try net.send(1, 2, payload);
    }

    for ([_][]const u8{ "first", "plain", "twice", "twice" }) |payload| try expectNext(&net, 2, payload);
    try expectNext(&net, 2, null);
    try clock.sleepNs(49);
    try expectNext(&net, 2, null);
    try clock.sleepNs(1);
    try expectNext(&net, 2, "delayed");
    try testing.expectEqual(@as(u64, 1), net.drop_count);
}

test "network bounds are errors that leave queued packets intact" {
    var clock = effects.MemoryClock.init(1, 0);
    var net = effects.MemoryNet.init(&clock);
    const oversized: [effects.MAX_NET_PAYLOAD_BYTES + 1]u8 = @splat(0);
    try testing.expectError(error.PayloadTooLarge, net.send(1, 2, &oversized));
    try net.send(1, 2, oversized[0..effects.MAX_NET_PAYLOAD_BYTES]);

    var small: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, net.recv(2, &small));
    try testing.expectEqual(@as(usize, 1), net.queuedCount());

    try net.planFault(1, .{ .delay_ns = std.math.maxInt(u64) });
    try testing.expectError(error.ClockOverflow, net.send(1, 2, "x"));
    try testing.expectEqual(@as(usize, 1), net.queuedCount());
    try testing.expectEqual(@as(u64, 1), net.send_count);
}

test "full queue rejects a duplicate atomically and recovers after a receive" {
    var clock: effects.MemoryClock = .{};
    var net = effects.MemoryNet.init(&clock);
    const last_index = effects.MAX_NET_PACKETS - 1;
    try net.planFault(last_index, .duplicate);
    for (0..last_index) |_| try net.send(1, 2, "p");

    try testing.expectError(error.QueueFull, net.send(1, 2, "dup"));
    try testing.expectEqual(last_index, net.queuedCount());
    try expectNext(&net, 2, "p");
    try net.send(1, 2, "dup");
    try testing.expectEqual(effects.MAX_NET_PACKETS, net.queuedCount());
    try testing.expectError(error.QueueFull, net.send(1, 2, "p"));
}

test "fault plan rejects past, repeated, and excess entries" {
    var clock: effects.MemoryClock = .{};
    var net = effects.MemoryNet.init(&clock);
    try net.send(1, 2, "sent");
    try testing.expectError(error.SendAlreadyHappened, net.planFault(0, .drop));
    for (1..effects.MAX_NET_FAULTS + 1) |send_index| try net.planFault(send_index, .drop);
    try testing.expectError(error.FaultAlreadyPlanned, net.planFault(1, .duplicate));
    try testing.expectError(error.FaultPlanFull, net.planFault(effects.MAX_NET_FAULTS + 1, .drop));
}

fn expectContents(fs: *const effects.MemoryFs, path: []const u8, expected: []const u8) !void {
    var buffer: [effects.MAX_FS_FILE_BYTES]u8 = undefined;
    try testing.expectEqualStrings(expected, buffer[0..try fs.readAt(path, 0, &buffer)]);
}

test "filesystem writes, appends, reads ranges, truncates, and removes" {
    var fs = effects.MemoryFs.init(effects.MAX_FS_TOTAL_BYTES);
    try fs.write("a", "hello");
    try fs.append("a", " world");
    try fs.append("b", "created by append");
    try expectContents(&fs, "a", "hello world");

    var range: [3]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try fs.readAt("a", 4, &range));
    try testing.expectEqualStrings("o w", &range);
    try testing.expectEqual(@as(usize, 1), try fs.readAt("a", 10, &range));
    try testing.expectEqual(@as(usize, 0), try fs.readAt("a", 11, &range));

    try fs.write("a", "hi");
    try expectContents(&fs, "a", "hi");
    try fs.remove("a");
    try testing.expectError(error.FileNotFound, fs.size("a"));
    try testing.expectError(error.FileNotFound, fs.remove("a"));
    try expectContents(&fs, "b", "created by append");
    try testing.expectEqual("created by append".len, fs.used_bytes);
}

test "full filesystem errors keep the previous contents and removal frees space" {
    var fs = effects.MemoryFs.init(10);
    try fs.write("a", "123456");
    try fs.write("b", "7890");
    try testing.expectError(error.NoSpaceLeft, fs.append("b", "x"));
    try testing.expectError(error.NoSpaceLeft, fs.write("a", "1234567"));
    try testing.expectError(error.NoSpaceLeft, fs.write("c", "x"));
    try testing.expectError(error.FileNotFound, fs.size("c"));
    try expectContents(&fs, "a", "123456");
    try expectContents(&fs, "b", "7890");
    try fs.write("a", "654321");
    try fs.remove("b");
    try fs.write("c", "wxyz");
    try testing.expectEqual(@as(usize, 10), fs.used_bytes);
}

test "filesystem enforces path, file size, and file count bounds" {
    var fs = effects.MemoryFs.init(effects.MAX_FS_TOTAL_BYTES);
    const long_path: [effects.MAX_FS_PATH_BYTES + 1]u8 = @splat('p');
    try testing.expectError(error.InvalidPath, fs.write("", "x"));
    try testing.expectError(error.InvalidPath, fs.write("a\x00b", "x"));
    try testing.expectError(error.InvalidPath, fs.write(&long_path, "x"));

    const oversized: [effects.MAX_FS_FILE_BYTES + 1]u8 = @splat('d');
    try testing.expectError(error.FileTooLarge, fs.write("big", &oversized));
    try fs.write("big", oversized[0..effects.MAX_FS_FILE_BYTES]);
    try testing.expectError(error.FileTooLarge, fs.append("big", "d"));

    for (1..effects.MAX_FS_FILES) |index| try fs.write(long_path[0..index], "");
    try testing.expectError(error.TooManyFiles, fs.write("extra", ""));
    try testing.expectError(error.TooManyFiles, fs.append("extra", ""));
}

test "deterministic rng matches the SplitMix64 reference and replays from its seed" {
    var rng = effects.DeterministicRng.init(0);
    try testing.expectEqual(@as(u64, 0xe220a8397b1dcdaf), rng.nextU64());
    try testing.expectEqual(@as(u64, 0x6e789e6aa1b965f4), rng.nextU64());

    var filler = effects.DeterministicRng.init(0);
    var bytes: [11]u8 = undefined;
    filler.fill(&bytes);
    try testing.expectEqualSlices(u8, &.{ 0xaf, 0xcd, 0x1d, 0x7b, 0x39, 0xa8, 0x20, 0xe2, 0xf4, 0x65, 0xb9 }, &bytes);
    try testing.expectEqual(rng.nextU64(), filler.nextU64());

    var other = effects.DeterministicRng.init(1);
    try testing.expect(other.nextU64() != 0xe220a8397b1dcdaf);
}

fn loadJournal(comptime Svc: type, svc: *Svc, gpa: std.mem.Allocator) ![]u8 {
    comptime effects.validateServiceBundle(Svc);
    const bytes = try gpa.alloc(u8, try svc.fs.size(journal_path));
    errdefer gpa.free(bytes);
    if (try svc.fs.readAt(journal_path, 0, bytes) != bytes.len) return error.ShortRead;
    return bytes;
}

fn loadJournalOnce(gpa: std.mem.Allocator, layer: *TestLayer) !void {
    const bytes = try loadJournal(TestLayer, layer, gpa);
    defer gpa.free(bytes);
    try testing.expectEqualStrings("durable", bytes);
}

test "allocating service code is leak free and handles every allocation failure" {
    const layer = try testing.allocator.create(TestLayer);
    defer testing.allocator.destroy(layer);
    layer.init(.{});
    try layer.fs.write(journal_path, "durable");
    try testing.checkAllAllocationFailures(testing.allocator, loadJournalOnce, .{layer});
}

const SharedNetLayer = struct {
    pub const Clock = effects.MemoryClock;
    pub const Net = effects.MemoryNet;
    pub const Fs = effects.MemoryFs;
    pub const Rng = effects.DeterministicRng;

    clock: *Clock,
    net: *Net,
    fs: Fs,
    rng: Rng,
};

test "bundles may share services through pointer fields" {
    var clock: effects.MemoryClock = .{};
    var net = effects.MemoryNet.init(&clock);
    var client_layer: SharedNetLayer = .{ .clock = &clock, .net = &net, .fs = .init(0), .rng = .init(1) };
    var server_layer: SharedNetLayer = .{ .clock = &clock, .net = &net, .fs = .init(64), .rng = .init(2) };
    var client: RetryClient(SharedNetLayer) = .{ .svc = &client_layer };
    var server: JournalServer(SharedNetLayer) = .{ .svc = &server_layer };

    try client.start();
    try server.poll();
    try client.poll();

    try testing.expectEqual(.acknowledged, client.state);
    try testing.expectEqual(@as(usize, 8), try server_layer.fs.size(journal_path));
    try testing.expectError(error.FileNotFound, client_layer.fs.size(journal_path));
}

fn expectProblem(comptime Svc: type, comptime needle: []const u8) !void {
    const problem = comptime effects.serviceBundleProblem(Svc) orelse "";
    try testing.expect(std.mem.find(u8, problem, needle) != null);
}

fn BundleWithClock(comptime ClockType: type) type {
    return struct {
        pub const Clock = ClockType;
        pub const Net = effects.MemoryNet;
        pub const Fs = effects.MemoryFs;
        pub const Rng = effects.DeterministicRng;

        clock: Clock,
        net: Net,
        fs: Fs,
        rng: Rng,
    };
}

test "service bundle validation accepts complete bundles" {
    comptime effects.validateServiceBundle(TestLayer);
    comptime effects.validateServiceBundle(SharedNetLayer);
    comptime effects.validateServiceBundle(BundleWithClock(effects.MemoryClock));
}

test "service bundle validation names the missing or malformed part" {
    try expectProblem(u32, "must be a struct type");
    try expectProblem(struct {}, "missing service namespace 'Clock'");
    try expectProblem(struct {
        pub const Clock = 5;
    }, "service namespace 'Clock' must be a struct type");
    try expectProblem(struct {
        pub const Clock = u32;
    }, "service namespace 'Clock' must be a struct type");
    try expectProblem(struct {
        pub const Clock = effects.MemoryClock;
    }, "missing field 'clock: Clock'");
    try expectProblem(struct {
        pub const Clock = effects.MemoryClock;
        clock: u8,
    }, "field 'clock' must have type 'Clock' or '*Clock'");
    try expectProblem(struct {
        pub const Clock = effects.MemoryClock;
        clock: Clock,
    }, "missing service namespace 'Net'");

    try expectProblem(BundleWithClock(struct {
        pub fn monoNs(_: *@This()) u64 {
            return 0;
        }
    }), "missing method 'Clock.wallNs': expected 'pub fn wallNs(self: *Clock) i64'");
    try expectProblem(BundleWithClock(struct {
        pub fn monoNs(_: *@This()) i64 {
            return 0;
        }
    }), "method 'Clock.monoNs' has the wrong signature: expected 'pub fn monoNs(self: *Clock) u64'");
    try expectProblem(BundleWithClock(struct {
        pub const monoNs: u64 = 0;
    }), "method 'Clock.monoNs' has the wrong signature");
    try expectProblem(BundleWithClock(struct {
        pub fn monoNs(_: *@This()) u64 {
            return 0;
        }
        pub fn wallNs(_: *@This()) i64 {
            return 0;
        }
        pub fn sleepNs(_: *@This(), _: u64) void {}
    }), "method 'Clock.sleepNs' has the wrong signature: expected 'pub fn sleepNs(self: *Clock, u64) Error!void'");
}
