const std = @import("std");
const env = @import("env.zig");
const VirtualClock = env.VirtualClock;

pub const HostPolicy = struct {
    inject_insecure_modes: bool = false,
    injected_dir_mode: u16 = 0o755,
    injected_file_mode: u16 = 0o644,
    max_dir_mode: ?u16 = null,
    max_file_mode: ?u16 = null,
    loopback_only_binds: bool = false,

    pub const strict_local: HostPolicy = .{
        .inject_insecure_modes = false,
        .max_dir_mode = 0o700,
        .max_file_mode = 0o600,
        .loopback_only_binds = true,
    };
};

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
        for (std.meta.fieldNames(std.Io.VTable)) |field_name| {
            if (std.mem.startsWith(u8, field_name, "dir") or
                std.mem.startsWith(u8, field_name, "file") or
                std.mem.startsWith(u8, field_name, "net"))
            {
                @field(vt, field_name) = forwardSlot(field_name);
            }
        }
        vt.now = now;
        vt.clockResolution = clockResolution;
        vt.sleep = sleep;
        vt.checkCancel = checkCancel;
        vt.operate = operate;
        vt.batchAwaitAsync = batchAwaitAsync;
        vt.batchAwaitConcurrent = batchAwaitConcurrent;
        vt.batchCancel = batchCancel;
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

test "SimIo drives std.Io.Clock.now and std.Io.sleep deterministically over VirtualClock" {
    var clock = VirtualClock.init(1_000_000, 1_700_000_000_000_000_000);
    var sim = SimIo.init(&clock);
    const io = sim.io();

    try std.testing.expectEqual(@as(i96, 1_000_000), std.Io.Clock.awake.now(io).nanoseconds);
    try std.testing.expectEqual(@as(i96, 1_700_000_000_000_000_000), std.Io.Clock.real.now(io).nanoseconds);

    try std.Io.sleep(io, .fromMilliseconds(250), .awake);
    try std.testing.expectEqual(@as(u64, 1), sim.sleep_calls);
    try std.testing.expectEqual(@as(u64, 250 * std.time.ns_per_ms), sim.total_slept_ns);
    try std.testing.expectEqual(@as(u64, 1_000_000 + 250 * std.time.ns_per_ms), clock.nowMonoNs());
    try std.testing.expectEqual(@as(i64, 1_700_000_000_000_000_000 + 250 * std.time.ns_per_ms), clock.nowWallNs());

    const target_dl: std.Io.Clock.Timestamp = .{
        .clock = .awake,
        .raw = .{ .nanoseconds = @as(i96, clock.nowMonoNs()) + 50 * std.time.ns_per_ms },
    };
    try std.Io.Timeout.sleep(.{ .deadline = target_dl }, io);
    try std.testing.expectEqual(@as(u64, 2), sim.sleep_calls);
    try std.testing.expectEqual(@as(u64, 300 * std.time.ns_per_ms), sim.total_slept_ns);

    try std.testing.expectError(error.Canceled, std.Io.Timeout.sleep(.none, io));
    sim.max_sleep_calls = 2;
    try std.testing.expectError(error.Canceled, std.Io.sleep(io, .fromMilliseconds(10), .awake));
    try std.testing.expectEqual(@as(u64, 2), sim.sleep_calls);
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

    try (std.Io.Timeout{ .deadline = .{
        .raw = .{ .nanoseconds = std.math.minInt(i96) },
        .clock = .awake,
    } }).sleep(io);
    try std.testing.expectEqual(@as(u64, 100), clock.nowMonoNs());

    try (std.Io.Timeout{ .deadline = .{
        .raw = .{ .nanoseconds = std.math.maxInt(i96) },
        .clock = .real,
    } }).sleep(io);
    try std.testing.expectEqual(std.math.maxInt(u64), clock.nowMonoNs());

    sim.canceled = true;
    try std.testing.expectError(error.Canceled, io.checkCancel());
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

    try std.testing.expectError(error.AccessDenied, v4_any.listen(io, .{}));
    try std.testing.expectError(error.AccessDenied, v6_any.listen(io, .{}));
    try std.testing.expectError(error.AccessDenied, v4_lan.bind(io, .{ .mode = .dgram }));
    try std.testing.expectEqual(@as(u64, 3), sim.host_stats.non_loopback_bind_attempts);
    try std.testing.expectEqual(@as(u64, 3), sim.host_stats.loopback_bind_checks);
    try std.testing.expect(sim.host_stats.hasViolations());
    try std.testing.expectEqual(v4_lan, sim.host_stats.last_rejected_ip.?);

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

        try std.testing.expectError(
            error.NoSpaceLeft,
            dummy_dir.createDir(io, "private_state", std.Io.File.Permissions.fromMode(0o700)),
        );
        try std.testing.expectError(
            error.NoSpaceLeft,
            dummy_dir.createFile(io, "private.key", .{ .permissions = std.Io.File.Permissions.fromMode(0o600) }),
        );
        try std.testing.expectEqual(@as(u64, 2), sim.host_stats.permissive_mode_attempts);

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

    try f.writeStreamingAll(io, "secret");

    const st = try f.stat(io);
    try std.testing.expectEqual(@as(u64, 1), sim.host_stats.insecure_modes_injected);
    try std.testing.expect(!sim.host_stats.hasViolations());
    if (comptime @hasDecl(std.Io.File.Permissions, "toMode")) {
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o644), st.permissions.toMode());
        try f.setPermissions(io, std.Io.File.Permissions.fromMode(0o600));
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

    var atomic = try tmp.dir.createFileAtomic(io, "vault/atomic.bin", .{
        .permissions = priv_file_perms,
        .make_path = true,
        .replace = true,
    });
    defer atomic.deinit(io);
    try atomic.replace(io);

    var pv_sim = SimIo.initWithPolicy(&clock, HostPolicy.strict_local);
    var batch_storage: [1]std.Io.Operation.Storage = undefined;
    var empty_batch: std.Io.Batch = .init(&batch_storage);
    try std.testing.expectError(
        error.ConcurrencyUnavailable,
        empty_batch.awaitConcurrent(pv_sim.io(), .{ .duration = .{ .raw = .fromMilliseconds(1), .clock = .awake } }),
    );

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
