const std = @import("std");
const env = @import("env.zig");

pub const adoption_notes =
    \\A service bundle is a struct type with four namespaces and four matching fields:
    \\
    \\    pub const Bundle = struct {
    \\        pub const Clock = ...;  clock: Clock,
    \\        pub const Net = ...;    net: Net,
    \\        pub const Fs = ...;     fs: Fs,
    \\        pub const Rng = ...;    rng: Rng,
    \\    };
    \\
    \\A field may hold its namespace type or a single-item pointer to it. Code that
    \\needs effects takes `comptime Svc: type` and `svc: *Svc`, calls
    \\`validateServiceBundle(Svc)` at comptime, and uses only `svc.clock`, `svc.net`,
    \\`svc.fs`, and `svc.rng`. Every call is a direct call: there is no vtable and no
    \\function pointer.
    \\
    \\Network code: make pumps and transport state machines generic over `Svc`, map socket
    \\addresses to `Address` values where sockets are opened under `cmd/`, and run the
    \\same state machine on `TestLayer` for timeout, drop, and reorder tests.
    \\
    \\Storage code: route file and clock access through `Svc.Fs` and `Svc.Clock`, then use
    \\`Options.disk_capacity_bytes` to reach the full-disk paths without a real disk.
    \\
    \\Job schedulers: pass `Svc` into dispatch, lease, and retry logic so that deadlines and
    \\jitter come from `Svc.Clock` and `Svc.Rng` and a seed replays a whole run.
    \\
    \\In each project the operating system bundle lives at the `cmd/` boundary. From a
    \\Sinebar checkout, `zig build audit-effects -- <absolute-path>` reports direct I/O
    \\anywhere else in that project.
;

pub const MAX_NET_PACKETS: usize = 64;
pub const MAX_NET_PAYLOAD_BYTES: usize = 1024;
pub const MAX_NET_FAULTS: usize = 64;
pub const MAX_FS_FILES: usize = 16;
pub const MAX_FS_PATH_BYTES: usize = 128;
pub const MAX_FS_FILE_BYTES: usize = 4096;
pub const MAX_FS_TOTAL_BYTES: usize = MAX_FS_FILES * MAX_FS_FILE_BYTES;

pub const Address = u32;

pub const Datagram = struct {
    from: Address,
    len: usize,
};

const Method = struct {
    name: []const u8,
    params: []const type,
    payload: type,
    fallible: bool,
};

const Capability = struct {
    namespace: []const u8,
    field: []const u8,
    methods: []const Method,
};

const capabilities = [_]Capability{
    .{ .namespace = "Clock", .field = "clock", .methods = &.{
        .{ .name = "monoNs", .params = &.{}, .payload = u64, .fallible = false },
        .{ .name = "wallNs", .params = &.{}, .payload = i64, .fallible = false },
        .{ .name = "sleepNs", .params = &.{u64}, .payload = void, .fallible = true },
    } },
    .{ .namespace = "Net", .field = "net", .methods = &.{
        .{ .name = "send", .params = &.{ Address, Address, []const u8 }, .payload = void, .fallible = true },
        .{ .name = "recv", .params = &.{ Address, []u8 }, .payload = ?Datagram, .fallible = true },
    } },
    .{ .namespace = "Fs", .field = "fs", .methods = &.{
        .{ .name = "size", .params = &.{[]const u8}, .payload = usize, .fallible = true },
        .{ .name = "readAt", .params = &.{ []const u8, usize, []u8 }, .payload = usize, .fallible = true },
        .{ .name = "write", .params = &.{ []const u8, []const u8 }, .payload = void, .fallible = true },
        .{ .name = "append", .params = &.{ []const u8, []const u8 }, .payload = void, .fallible = true },
        .{ .name = "remove", .params = &.{[]const u8}, .payload = void, .fallible = true },
    } },
    .{ .namespace = "Rng", .field = "rng", .methods = &.{
        .{ .name = "nextU64", .params = &.{}, .payload = u64, .fallible = false },
        .{ .name = "fill", .params = &.{[]u8}, .payload = void, .fallible = false },
    } },
};

fn methodSignature(comptime namespace: []const u8, comptime method: Method) []const u8 {
    comptime {
        var text: []const u8 = "pub fn " ++ method.name ++ "(self: *" ++ namespace;
        for (method.params) |Param| text = text ++ ", " ++ @typeName(Param);
        return text ++ ") " ++ (if (method.fallible) "Error!" else "") ++ @typeName(method.payload);
    }
}

fn methodMatches(comptime Namespace: type, comptime method: Method) bool {
    comptime {
        const info = switch (@typeInfo(@TypeOf(@field(Namespace, method.name)))) {
            .@"fn" => |fn_info| fn_info,
            else => return false,
        };
        if (info.param_types.len != method.params.len + 1) return false;
        const Receiver = info.param_types[0] orelse return false;
        if (Receiver != *Namespace and Receiver != *const Namespace and Receiver != Namespace) return false;
        for (method.params, info.param_types[1..]) |Expected, actual| {
            if ((actual orelse return false) != Expected) return false;
        }
        const Return = info.return_type orelse return false;
        return switch (@typeInfo(Return)) {
            .error_union => |eu| method.fallible and eu.payload == method.payload,
            else => !method.fallible and Return == method.payload,
        };
    }
}

pub fn serviceBundleProblem(comptime Svc: type) ?[]const u8 {
    comptime {
        @setEvalBranchQuota(20_000);
        const bundle = "service bundle '" ++ @typeName(Svc) ++ "' ";
        if (@typeInfo(Svc) != .@"struct") return bundle ++ "must be a struct type";
        for (capabilities) |cap| {
            if (!@hasDecl(Svc, cap.namespace)) {
                return bundle ++ "is missing service namespace '" ++ cap.namespace ++
                    "': add 'pub const " ++ cap.namespace ++ " = struct { ... };'";
            }
            if (@TypeOf(@field(Svc, cap.namespace)) != type) {
                return bundle ++ "service namespace '" ++ cap.namespace ++ "' must be a struct type";
            }
            const Namespace: type = @field(Svc, cap.namespace);
            if (@typeInfo(Namespace) != .@"struct") {
                return bundle ++ "service namespace '" ++ cap.namespace ++ "' must be a struct type";
            }
            if (!@hasField(Svc, cap.field)) {
                return bundle ++ "is missing field '" ++ cap.field ++ ": " ++ cap.namespace ++ "'";
            }
            const Field = @FieldType(Svc, cap.field);
            if (Field != Namespace and Field != *Namespace) {
                return bundle ++ "field '" ++ cap.field ++ "' must have type '" ++ cap.namespace ++
                    "' or '*" ++ cap.namespace ++ "'";
            }
            for (cap.methods) |method| {
                const signature = methodSignature(cap.namespace, method);
                if (!@hasDecl(Namespace, method.name)) {
                    return bundle ++ "is missing method '" ++ cap.namespace ++ "." ++ method.name ++
                        "': expected '" ++ signature ++ "'";
                }
                if (!methodMatches(Namespace, method)) {
                    return bundle ++ "method '" ++ cap.namespace ++ "." ++ method.name ++
                        "' has the wrong signature: expected '" ++ signature ++ "'";
                }
            }
        }
        return null;
    }
}

pub fn validateServiceBundle(comptime Svc: type) void {
    comptime {
        if (serviceBundleProblem(Svc)) |problem| @compileError(problem);
    }
}

pub const MemoryClock = struct {
    pub const Error = error{ClockOverflow};

    virtual: env.VirtualClock = .{},

    pub fn init(initial_mono_ns: u64, initial_wall_ns: i64) MemoryClock {
        return .{ .virtual = env.VirtualClock.init(initial_mono_ns, initial_wall_ns) };
    }

    pub fn monoNs(self: *const MemoryClock) u64 {
        return self.virtual.nowMonoNs();
    }

    pub fn wallNs(self: *const MemoryClock) i64 {
        return self.virtual.nowWallNs();
    }

    pub fn sleepNs(self: *MemoryClock, duration_ns: u64) Error!void {
        const wall_delta = std.math.cast(i64, duration_ns) orelse return error.ClockOverflow;
        const mono_ns = std.math.add(u64, self.virtual.mono_ns, duration_ns) catch return error.ClockOverflow;
        const wall_ns = std.math.add(i64, self.virtual.wall_ns, wall_delta) catch return error.ClockOverflow;
        self.virtual = env.VirtualClock.init(mono_ns, wall_ns);
    }

    pub fn jumpWall(self: *MemoryClock, delta_ns: i64) void {
        self.virtual.jumpWall(delta_ns);
    }
};

pub const NetFault = union(enum) {
    drop,
    duplicate,
    overtake_queued,
    delay_ns: u64,
};

pub const MemoryNet = struct {
    pub const Error = error{ QueueFull, PayloadTooLarge, BufferTooSmall, ClockOverflow };
    pub const PlanError = error{ FaultPlanFull, FaultAlreadyPlanned, SendAlreadyHappened };

    const Packet = struct {
        from: Address,
        to: Address,
        ready_mono_ns: u64,
        len: usize,
        bytes: [MAX_NET_PAYLOAD_BYTES]u8,
    };

    const PlannedFault = struct {
        send_index: u64,
        fault: NetFault,
    };

    clock: *const MemoryClock,
    packets: [MAX_NET_PACKETS]Packet = undefined,
    packet_count: usize = 0,
    faults: [MAX_NET_FAULTS]PlannedFault = undefined,
    fault_count: usize = 0,
    send_count: u64 = 0,
    drop_count: u64 = 0,

    pub fn init(clock: *const MemoryClock) MemoryNet {
        return .{ .clock = clock };
    }

    pub fn planFault(self: *MemoryNet, send_index: u64, fault: NetFault) PlanError!void {
        if (send_index < self.send_count) return error.SendAlreadyHappened;
        if (self.plannedFault(send_index) != null) return error.FaultAlreadyPlanned;
        if (self.fault_count == MAX_NET_FAULTS) return error.FaultPlanFull;
        self.faults[self.fault_count] = .{ .send_index = send_index, .fault = fault };
        self.fault_count += 1;
    }

    pub fn send(self: *MemoryNet, from: Address, to: Address, payload: []const u8) Error!void {
        if (payload.len > MAX_NET_PAYLOAD_BYTES) return error.PayloadTooLarge;
        const now_ns = self.clock.monoNs();
        if (self.plannedFault(self.send_count)) |fault| switch (fault) {
            .drop => self.drop_count += 1,
            .duplicate => {
                if (MAX_NET_PACKETS - self.packet_count < 2) return error.QueueFull;
                try self.insertPacket(self.packet_count, from, to, now_ns, payload);
                try self.insertPacket(self.packet_count, from, to, now_ns, payload);
            },
            .overtake_queued => try self.insertPacket(0, from, to, now_ns, payload),
            .delay_ns => |delay_ns| {
                const ready_ns = std.math.add(u64, now_ns, delay_ns) catch return error.ClockOverflow;
                try self.insertPacket(self.packet_count, from, to, ready_ns, payload);
            },
        } else {
            try self.insertPacket(self.packet_count, from, to, now_ns, payload);
        }
        self.send_count += 1;
    }

    pub fn recv(self: *MemoryNet, at: Address, out: []u8) Error!?Datagram {
        const now_ns = self.clock.monoNs();
        for (self.packets[0..self.packet_count], 0..) |*packet, index| {
            if (packet.to != at or packet.ready_mono_ns > now_ns) continue;
            if (packet.len > out.len) return error.BufferTooSmall;
            @memcpy(out[0..packet.len], packet.bytes[0..packet.len]);
            const datagram: Datagram = .{ .from = packet.from, .len = packet.len };
            self.removePacket(index);
            return datagram;
        }
        return null;
    }

    pub fn queuedCount(self: *const MemoryNet) usize {
        return self.packet_count;
    }

    fn plannedFault(self: *const MemoryNet, send_index: u64) ?NetFault {
        for (self.faults[0..self.fault_count]) |planned| {
            if (planned.send_index == send_index) return planned.fault;
        }
        return null;
    }

    fn insertPacket(
        self: *MemoryNet,
        index: usize,
        from: Address,
        to: Address,
        ready_mono_ns: u64,
        payload: []const u8,
    ) error{QueueFull}!void {
        std.debug.assert(index <= self.packet_count);
        std.debug.assert(payload.len <= MAX_NET_PAYLOAD_BYTES);
        if (self.packet_count == MAX_NET_PACKETS) return error.QueueFull;
        var slot = self.packet_count;
        while (slot > index) : (slot -= 1) self.packets[slot] = self.packets[slot - 1];
        const packet = &self.packets[index];
        packet.from = from;
        packet.to = to;
        packet.ready_mono_ns = ready_mono_ns;
        packet.len = payload.len;
        @memcpy(packet.bytes[0..payload.len], payload);
        self.packet_count += 1;
    }

    fn removePacket(self: *MemoryNet, index: usize) void {
        std.debug.assert(index < self.packet_count);
        var slot = index;
        while (slot + 1 < self.packet_count) : (slot += 1) self.packets[slot] = self.packets[slot + 1];
        self.packet_count -= 1;
    }
};

pub const MemoryFs = struct {
    pub const Error = error{ InvalidPath, FileNotFound, TooManyFiles, FileTooLarge, NoSpaceLeft };

    const File = struct {
        path_len: usize,
        path: [MAX_FS_PATH_BYTES]u8,
        len: usize,
        bytes: [MAX_FS_FILE_BYTES]u8,

        fn pathSlice(self: *const File) []const u8 {
            return self.path[0..self.path_len];
        }
    };

    files: [MAX_FS_FILES]File = undefined,
    file_count: usize = 0,
    used_bytes: usize = 0,
    capacity_bytes: usize = MAX_FS_TOTAL_BYTES,

    pub fn init(capacity_bytes: usize) MemoryFs {
        std.debug.assert(capacity_bytes <= MAX_FS_TOTAL_BYTES);
        return .{ .capacity_bytes = capacity_bytes };
    }

    pub fn size(self: *const MemoryFs, path: []const u8) Error!usize {
        return self.files[try self.requireFile(path)].len;
    }

    pub fn readAt(self: *const MemoryFs, path: []const u8, offset: usize, out: []u8) Error!usize {
        const file = &self.files[try self.requireFile(path)];
        if (offset >= file.len) return 0;
        const count = @min(out.len, file.len - offset);
        @memcpy(out[0..count], file.bytes[offset..][0..count]);
        return count;
    }

    pub fn write(self: *MemoryFs, path: []const u8, bytes: []const u8) Error!void {
        const existing = try self.findFile(path);
        const old_len = if (existing) |index| self.files[index].len else 0;
        if (bytes.len > MAX_FS_FILE_BYTES) return error.FileTooLarge;
        if (bytes.len > self.capacity_bytes - (self.used_bytes - old_len)) return error.NoSpaceLeft;
        const file = &self.files[existing orelse try self.createFile(path)];
        @memcpy(file.bytes[0..bytes.len], bytes);
        file.len = bytes.len;
        self.used_bytes = self.used_bytes - old_len + bytes.len;
    }

    pub fn append(self: *MemoryFs, path: []const u8, bytes: []const u8) Error!void {
        const existing = try self.findFile(path);
        const old_len = if (existing) |index| self.files[index].len else 0;
        if (bytes.len > MAX_FS_FILE_BYTES - old_len) return error.FileTooLarge;
        if (bytes.len > self.capacity_bytes - self.used_bytes) return error.NoSpaceLeft;
        const file = &self.files[existing orelse try self.createFile(path)];
        @memcpy(file.bytes[old_len..][0..bytes.len], bytes);
        file.len = old_len + bytes.len;
        self.used_bytes += bytes.len;
    }

    pub fn remove(self: *MemoryFs, path: []const u8) Error!void {
        const index = try self.requireFile(path);
        self.used_bytes -= self.files[index].len;
        self.file_count -= 1;
        if (index != self.file_count) self.files[index] = self.files[self.file_count];
    }

    fn findFile(self: *const MemoryFs, path: []const u8) error{InvalidPath}!?usize {
        if (path.len == 0 or path.len > MAX_FS_PATH_BYTES) return error.InvalidPath;
        if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
        for (self.files[0..self.file_count], 0..) |*file, index| {
            if (std.mem.eql(u8, file.pathSlice(), path)) return index;
        }
        return null;
    }

    fn requireFile(self: *const MemoryFs, path: []const u8) error{ InvalidPath, FileNotFound }!usize {
        return try self.findFile(path) orelse error.FileNotFound;
    }

    fn createFile(self: *MemoryFs, path: []const u8) error{TooManyFiles}!usize {
        if (self.file_count == MAX_FS_FILES) return error.TooManyFiles;
        const index = self.file_count;
        const file = &self.files[index];
        file.path_len = path.len;
        @memcpy(file.path[0..path.len], path);
        file.len = 0;
        self.file_count += 1;
        return index;
    }
};

pub const DeterministicRng = struct {
    prng: std.Random.SplitMix64,

    pub fn init(seed: u64) DeterministicRng {
        return .{ .prng = std.Random.SplitMix64.init(seed) };
    }

    pub fn nextU64(self: *DeterministicRng) u64 {
        return self.prng.next();
    }

    pub fn fill(self: *DeterministicRng, out: []u8) void {
        var offset: usize = 0;
        while (offset < out.len) {
            var word: [8]u8 = undefined;
            std.mem.writeInt(u64, &word, self.nextU64(), .little);
            const count = @min(word.len, out.len - offset);
            @memcpy(out[offset..][0..count], word[0..count]);
            offset += count;
        }
    }
};

pub const TestLayer = struct {
    pub const Clock = MemoryClock;
    pub const Net = MemoryNet;
    pub const Fs = MemoryFs;
    pub const Rng = DeterministicRng;

    pub const init_notes =
        \\`net` keeps a pointer to `clock`, so a layer is initialized in place and must not
        \\be copied or moved afterwards.
    ;

    pub const Options = struct {
        seed: u64 = 0,
        initial_mono_ns: u64 = 0,
        initial_wall_ns: i64 = 0,
        disk_capacity_bytes: usize = MAX_FS_TOTAL_BYTES,
    };

    clock: Clock,
    net: Net,
    fs: Fs,
    rng: Rng,

    pub fn init(self: *TestLayer, options: Options) void {
        self.clock = MemoryClock.init(options.initial_mono_ns, options.initial_wall_ns);
        self.net = MemoryNet.init(&self.clock);
        self.fs = MemoryFs.init(options.disk_capacity_bytes);
        self.rng = DeterministicRng.init(options.seed);
    }
};

comptime {
    validateServiceBundle(TestLayer);
}

test {
    _ = @import("effects_tests.zig");
}
