const std = @import("std");
const env = @import("env.zig");
const crash_oracle = @import("crash_oracle.zig");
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

pub const max_tracked_handles: usize = 256;

const TrackedHandle = struct {
    raw_handle: u64 = 0,
    is_dir: bool = false,
    id: u64 = 0,
    offset: u64 = 0,
    offset_known: bool = true,
    active: bool = false,
};

pub const SimIo = struct {
    clock: *VirtualClock,
    policy: HostPolicy = .{},
    inner: ?std.Io = null,
    crash_log: ?*crash_oracle.CrashLog = null,
    host_stats: HostPolicyCounters = .{},
    sleep_calls: u64 = 0,
    total_slept_ns: u64 = 0,
    canceled: bool = false,
    max_sleep_calls: ?u64 = null,
    next_handle_id: u64 = 1,
    tracked_handles: [max_tracked_handles]TrackedHandle = @splat(.{}),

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
        vt.dirOpenDir = dirOpenDir;
        vt.dirStat = dirStat;
        vt.dirStatFile = dirStatFile;
        vt.dirCreateFile = dirCreateFile;
        vt.dirCreateFileAtomic = dirCreateFileAtomic;
        vt.dirOpenFile = dirOpenFile;
        vt.dirClose = dirClose;
        vt.dirDeleteFile = dirDeleteFile;
        vt.dirDeleteDir = dirDeleteDir;
        vt.dirRename = dirRename;
        vt.dirRenamePreserve = dirRenamePreserve;
        vt.dirSetPermissions = dirSetPermissions;
        vt.dirSetFilePermissions = dirSetFilePermissions;
        vt.fileStat = fileStat;
        vt.fileClose = fileClose;
        vt.fileWritePositional = fileWritePositional;
        vt.fileWriteFileStreaming = fileWriteFileStreaming;
        vt.fileWriteFilePositional = fileWriteFilePositional;
        vt.fileSeekBy = fileSeekBy;
        vt.fileSeekTo = fileSeekTo;
        vt.fileSync = fileSync;
        vt.fileSetLength = fileSetLength;
        vt.fileSetPermissions = fileSetPermissions;
        vt.fileHardLink = fileHardLink;
        vt.fileMemoryMapWrite = fileMemoryMapWrite;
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

    pub fn attachCrashLog(self: *SimIo, log: ?*crash_oracle.CrashLog) void {
        self.crash_log = log;
    }

    pub fn io(self: *SimIo) std.Io {
        return .{
            .userdata = self,
            .vtable = &vtable,
        };
    }

    fn rawHandleKey(handle: anytype) u64 {
        return switch (@typeInfo(@TypeOf(handle))) {
            .int => |info| @intCast(@as(@Int(.unsigned, info.bits), @bitCast(handle))),
            .pointer => @intFromPtr(handle),
            else => 0,
        };
    }

    fn findHandleEntry(self: *SimIo, raw: u64, is_dir: bool) ?*TrackedHandle {
        for (&self.tracked_handles) |*entry| {
            if (entry.active and entry.is_dir == is_dir and entry.raw_handle == raw) {
                return entry;
            }
        }
        return null;
    }

    fn registerHandle(
        self: *SimIo,
        handle: anytype,
        is_dir: bool,
        initial_offset: u64,
        offset_known: bool,
    ) u64 {
        const raw = rawHandleKey(handle);
        const id = self.next_handle_id;
        self.next_handle_id +|= 1;

        if (self.findHandleEntry(raw, is_dir)) |existing| {
            existing.* = .{
                .raw_handle = raw,
                .is_dir = is_dir,
                .id = id,
                .offset = initial_offset,
                .offset_known = offset_known,
                .active = true,
            };
            return id;
        }
        for (&self.tracked_handles) |*entry| {
            if (!entry.active) {
                entry.* = .{
                    .raw_handle = raw,
                    .is_dir = is_dir,
                    .id = id,
                    .offset = initial_offset,
                    .offset_known = offset_known,
                    .active = true,
                };
                return id;
            }
        }
        if (self.crash_log) |log| {
            log.recordUnsupportedOp();
        }
        return id;
    }

    fn resolveHandleId(self: *SimIo, handle: anytype, is_dir: bool) u64 {
        const raw = rawHandleKey(handle);
        if (self.findHandleEntry(raw, is_dir)) |entry| {
            return entry.id;
        }
        return self.registerHandle(handle, is_dir, 0, is_dir);
    }

    fn retireHandle(self: *SimIo, handle: anytype, is_dir: bool) void {
        const raw = rawHandleKey(handle);
        if (self.findHandleEntry(raw, is_dir)) |entry| {
            entry.active = false;
        }
    }

    fn recordCrashOp(self: *SimIo, op_in: crash_oracle.CrashOp, payload: []const u8) void {
        const log = self.crash_log orelse return;
        var op = op_in;
        op.timestamp_mono_ns = self.clock.nowMonoNs();
        log.recordOpBestEffort(op, payload);
    }

    fn recordCrashWriteVectors(
        self: *SimIo,
        op_in: crash_oracle.CrashOp,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        written: usize,
    ) void {
        const log = self.crash_log orelse return;
        var op = op_in;
        op.timestamp_mono_ns = self.clock.nowMonoNs();
        log.recordWriteVectorsBestEffort(op, header, data, splat, written);
    }

    fn inspectBatchBeforeAwait(self: *SimIo, batch: *std.Io.Batch) void {
        var idx = batch.submitted.head;
        while (idx != .none) {
            const sub = batch.storage[idx.toIndex()].submission;
            switch (sub.operation) {
                .file_write_streaming => |ws| {
                    if (self.findHandleEntry(rawHandleKey(ws.file.handle), false)) |entry| {
                        entry.offset_known = false;
                    }
                    if (self.crash_log) |log| {
                        log.recordUnsupportedOp();
                    }
                },
                .file_read_streaming => |rs| {
                    if (self.findHandleEntry(rawHandleKey(rs.file.handle), false)) |entry| {
                        entry.offset_known = false;
                    }
                },
                else => {},
            }
            idx = sub.node.next;
        }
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
                .file_write_streaming => |ws| {
                    const res = try inner.vtable.operate(inner.userdata, operation);
                    if (res.file_write_streaming) |written| {
                        const raw = rawHandleKey(ws.file.handle);
                        if (self.findHandleEntry(raw, false)) |entry| {
                            if (entry.offset_known) {
                                const write_offset = entry.offset;
                                entry.offset +|= written;
                                if (self.crash_log != null) {
                                    self.recordCrashWriteVectors(.{
                                        .kind = .write,
                                        .target_id = entry.id,
                                        .offset = write_offset,
                                        .length = written,
                                    }, ws.header, ws.data, ws.splat, written);
                                }
                            } else if (self.crash_log) |log| {
                                log.recordUnsupportedOp();
                                self.recordCrashWriteVectors(.{
                                    .kind = .write,
                                    .target_id = entry.id,
                                    .offset = 0,
                                    .length = written,
                                }, ws.header, ws.data, ws.splat, written);
                            }
                        } else if (self.crash_log) |log| {
                            const id = self.resolveHandleId(ws.file.handle, false);
                            log.recordUnsupportedOp();
                            self.recordCrashWriteVectors(.{
                                .kind = .write,
                                .target_id = id,
                                .offset = 0,
                                .length = written,
                            }, ws.header, ws.data, ws.splat, written);
                        }
                    } else |_| {}
                    return res;
                },
                .file_read_streaming => |rs| {
                    const res = try inner.vtable.operate(inner.userdata, operation);
                    if (res.file_read_streaming) |read_bytes| {
                        if (self.findHandleEntry(rawHandleKey(rs.file.handle), false)) |entry| {
                            if (entry.offset_known) {
                                entry.offset +|= read_bytes;
                            }
                        }
                    } else |_| {}
                    return res;
                },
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
            self.inspectBatchBeforeAwait(batch);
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
            self.inspectBatchBeforeAwait(batch);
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
            const opened = try inner.vtable.dirCreateDirPathOpen(inner.userdata, dir, sub_path, permissions, open_options);
            _ = self.registerHandle(opened.handle, true, 0, true);
            return opened;
        }
        return std.Io.failing.vtable.dirCreateDirPathOpen(std.Io.failing.userdata, dir, sub_path, permissions, open_options);
    }

    fn dirOpenDir(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        open_options: std.Io.Dir.OpenOptions,
    ) std.Io.Dir.OpenError!std.Io.Dir {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            const opened = try inner.vtable.dirOpenDir(inner.userdata, dir, sub_path, open_options);
            _ = self.registerHandle(opened.handle, true, 0, true);
            return opened;
        }
        return std.Io.failing.vtable.dirOpenDir(std.Io.failing.userdata, dir, sub_path, open_options);
    }

    fn dirClose(userdata: ?*anyopaque, dirs: []const std.Io.Dir) void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            inner.vtable.dirClose(inner.userdata, dirs);
        }
        for (dirs) |d| {
            self.retireHandle(d.handle, true);
        }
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
            const file = try inner.vtable.dirCreateFile(inner.userdata, dir, sub_path, flags);
            const file_id = self.registerHandle(file.handle, false, 0, true);
            if (self.crash_log != null) {
                var op: crash_oracle.CrashOp = .{
                    .kind = .create,
                    .target_id = file_id,
                    .secondary_target_id = self.resolveHandleId(dir.handle, true),
                };
                op.setPath(sub_path);
                self.recordCrashOp(op, &.{});
            }
            return file;
        }
        return std.Io.failing.vtable.dirCreateFile(std.Io.failing.userdata, dir, sub_path, flags);
    }

    fn dirOpenFile(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
        flags: std.Io.Dir.OpenFileOptions,
    ) std.Io.File.OpenError!std.Io.File {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            const file = try inner.vtable.dirOpenFile(inner.userdata, dir, sub_path, flags);
            _ = self.registerHandle(file.handle, false, 0, true);
            return file;
        }
        return std.Io.failing.vtable.dirOpenFile(std.Io.failing.userdata, dir, sub_path, flags);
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
            const atomic = if (implicit_dir_disallowed) blk: {
                var no_mkpath = options;
                no_mkpath.make_path = false;
                break :blk inner.vtable.dirCreateFileAtomic(inner.userdata, dir, sub_path, no_mkpath) catch |err| switch (err) {
                    error.FileNotFound => {
                        try self.checkPosixMode(.default_dir, self.policy.max_dir_mode);
                        return error.FileNotFound;
                    },
                    else => return err,
                };
            } else try inner.vtable.dirCreateFileAtomic(inner.userdata, dir, sub_path, options);
            const file_id = self.registerHandle(atomic.file.handle, false, 0, true);
            const atomic_dir_id = self.resolveHandleId(atomic.dir.handle, true);
            if (self.crash_log != null and atomic.file_exists) {
                const tmp_sub_path = std.fmt.hex(atomic.file_basename_hex);
                var op: crash_oracle.CrashOp = .{
                    .kind = .create,
                    .target_id = file_id,
                    .secondary_target_id = atomic_dir_id,
                };
                op.setPath(&tmp_sub_path);
                self.recordCrashOp(op, &.{});
            }
            return atomic;
        }
        if (implicit_dir_disallowed) {
            try self.checkPosixMode(.default_dir, self.policy.max_dir_mode);
        }
        return std.Io.failing.vtable.dirCreateFileAtomic(std.Io.failing.userdata, dir, sub_path, options);
    }

    fn dirDeleteFile(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
    ) std.Io.Dir.DeleteFileError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.dirDeleteFile(inner.userdata, dir, sub_path);
            if (self.crash_log != null) {
                var op: crash_oracle.CrashOp = .{
                    .kind = .unlink,
                    .target_id = self.resolveHandleId(dir.handle, true),
                };
                op.setPath(sub_path);
                self.recordCrashOp(op, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.dirDeleteFile(std.Io.failing.userdata, dir, sub_path);
    }

    fn dirDeleteDir(
        userdata: ?*anyopaque,
        dir: std.Io.Dir,
        sub_path: []const u8,
    ) std.Io.Dir.DeleteDirError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.dirDeleteDir(inner.userdata, dir, sub_path);
            if (self.crash_log != null) {
                var op: crash_oracle.CrashOp = .{
                    .kind = .unlink,
                    .target_id = self.resolveHandleId(dir.handle, true),
                };
                op.setPath(sub_path);
                self.recordCrashOp(op, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.dirDeleteDir(std.Io.failing.userdata, dir, sub_path);
    }

    fn dirRename(
        userdata: ?*anyopaque,
        old_dir: std.Io.Dir,
        old_sub_path: []const u8,
        new_dir: std.Io.Dir,
        new_sub_path: []const u8,
    ) std.Io.Dir.RenameError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.dirRename(inner.userdata, old_dir, old_sub_path, new_dir, new_sub_path);
            if (self.crash_log != null) {
                var op: crash_oracle.CrashOp = .{
                    .kind = .rename,
                    .target_id = self.resolveHandleId(old_dir.handle, true),
                    .secondary_target_id = self.resolveHandleId(new_dir.handle, true),
                };
                op.setPath(old_sub_path);
                op.setSecondaryPath(new_sub_path);
                self.recordCrashOp(op, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.dirRename(std.Io.failing.userdata, old_dir, old_sub_path, new_dir, new_sub_path);
    }

    fn dirRenamePreserve(
        userdata: ?*anyopaque,
        old_dir: std.Io.Dir,
        old_sub_path: []const u8,
        new_dir: std.Io.Dir,
        new_sub_path: []const u8,
    ) std.Io.Dir.RenamePreserveError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.dirRenamePreserve(inner.userdata, old_dir, old_sub_path, new_dir, new_sub_path);
            if (self.crash_log != null) {
                var op: crash_oracle.CrashOp = .{
                    .kind = .rename,
                    .target_id = self.resolveHandleId(old_dir.handle, true),
                    .secondary_target_id = self.resolveHandleId(new_dir.handle, true),
                };
                op.setPath(old_sub_path);
                op.setSecondaryPath(new_sub_path);
                self.recordCrashOp(op, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.dirRenamePreserve(std.Io.failing.userdata, old_dir, old_sub_path, new_dir, new_sub_path);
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

    fn fileClose(userdata: ?*anyopaque, files: []const std.Io.File) void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            inner.vtable.fileClose(inner.userdata, files);
        }
        for (files) |f| {
            self.retireHandle(f.handle, false);
        }
    }

    fn fileSeekTo(userdata: ?*anyopaque, file: std.Io.File, absolute_offset: u64) std.Io.File.SeekError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.fileSeekTo(inner.userdata, file, absolute_offset);
            if (self.findHandleEntry(rawHandleKey(file.handle), false)) |entry| {
                entry.offset = absolute_offset;
                entry.offset_known = true;
            }
            return;
        }
        return std.Io.failing.vtable.fileSeekTo(std.Io.failing.userdata, file, absolute_offset);
    }

    fn fileSeekBy(userdata: ?*anyopaque, file: std.Io.File, relative_offset: i64) std.Io.File.SeekError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.fileSeekBy(inner.userdata, file, relative_offset);
            if (self.findHandleEntry(rawHandleKey(file.handle), false)) |entry| {
                if (entry.offset_known) {
                    if (relative_offset >= 0) {
                        entry.offset +|= @intCast(relative_offset);
                    } else {
                        const back: u64 = @intCast(-@as(i128, relative_offset));
                        if (back <= entry.offset) {
                            entry.offset -= back;
                        } else {
                            entry.offset_known = false;
                        }
                    }
                }
            }
            return;
        }
        return std.Io.failing.vtable.fileSeekBy(std.Io.failing.userdata, file, relative_offset);
    }

    fn fileWritePositional(
        userdata: ?*anyopaque,
        file: std.Io.File,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        offset: u64,
    ) std.Io.File.WritePositionalError!usize {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            const written = try inner.vtable.fileWritePositional(inner.userdata, file, header, data, splat, offset);
            if (self.crash_log != null) {
                self.recordCrashWriteVectors(.{
                    .kind = .write,
                    .target_id = self.resolveHandleId(file.handle, false),
                    .offset = offset,
                    .length = written,
                }, header, data, splat, written);
            }
            return written;
        }
        return std.Io.failing.vtable.fileWritePositional(std.Io.failing.userdata, file, header, data, splat, offset);
    }

    fn fileWriteFileStreaming(
        userdata: ?*anyopaque,
        file: std.Io.File,
        header: []const u8,
        reader: *std.Io.File.Reader,
        limit: std.Io.Limit,
    ) std.Io.File.Writer.WriteFileError!usize {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            const written = try inner.vtable.fileWriteFileStreaming(inner.userdata, file, header, reader, limit);
            var write_offset: u64 = 0;
            if (self.findHandleEntry(rawHandleKey(file.handle), false)) |entry| {
                if (entry.offset_known) {
                    write_offset = entry.offset;
                    entry.offset +|= written;
                }
            }
            if (self.crash_log) |log| {
                if (written > 0) {
                    log.recordUnsupportedOp();
                }
                self.recordCrashOp(.{
                    .kind = .write,
                    .target_id = self.resolveHandleId(file.handle, false),
                    .offset = write_offset,
                    .length = written,
                    .payload_truncated = written > 0,
                }, &.{});
            }
            return written;
        }
        return std.Io.failing.vtable.fileWriteFileStreaming(std.Io.failing.userdata, file, header, reader, limit);
    }

    fn fileWriteFilePositional(
        userdata: ?*anyopaque,
        file: std.Io.File,
        header: []const u8,
        reader: *std.Io.File.Reader,
        limit: std.Io.Limit,
        offset: u64,
    ) std.Io.File.WriteFilePositionalError!usize {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            const written = try inner.vtable.fileWriteFilePositional(inner.userdata, file, header, reader, limit, offset);
            if (self.crash_log) |log| {
                if (written > 0) {
                    log.recordUnsupportedOp();
                }
                self.recordCrashOp(.{
                    .kind = .write,
                    .target_id = self.resolveHandleId(file.handle, false),
                    .offset = offset,
                    .length = written,
                    .payload_truncated = written > 0,
                }, &.{});
            }
            return written;
        }
        return std.Io.failing.vtable.fileWriteFilePositional(std.Io.failing.userdata, file, header, reader, limit, offset);
    }

    fn fileSync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.fileSync(inner.userdata, file);
            if (self.crash_log != null) {
                self.recordCrashOp(.{
                    .kind = .fsync,
                    .target_id = self.resolveHandleId(file.handle, false),
                }, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.fileSync(std.Io.failing.userdata, file);
    }

    fn fileSetLength(userdata: ?*anyopaque, file: std.Io.File, new_len: u64) std.Io.File.SetLengthError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.fileSetLength(inner.userdata, file, new_len);
            if (self.crash_log != null) {
                self.recordCrashOp(.{
                    .kind = .truncate,
                    .target_id = self.resolveHandleId(file.handle, false),
                    .length = new_len,
                }, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.fileSetLength(std.Io.failing.userdata, file, new_len);
    }

    fn fileHardLink(
        userdata: ?*anyopaque,
        file: std.Io.File,
        dir: std.Io.Dir,
        sub_path: []const u8,
        options: std.Io.File.HardLinkOptions,
    ) std.Io.File.HardLinkError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.fileHardLink(inner.userdata, file, dir, sub_path, options);
            if (self.crash_log != null) {
                var op: crash_oracle.CrashOp = .{
                    .kind = .create,
                    .target_id = self.resolveHandleId(file.handle, false),
                    .secondary_target_id = self.resolveHandleId(dir.handle, true),
                };
                op.setPath(sub_path);
                self.recordCrashOp(op, &.{});
            }
            return;
        }
        return std.Io.failing.vtable.fileHardLink(std.Io.failing.userdata, file, dir, sub_path, options);
    }

    fn fileMemoryMapWrite(
        userdata: ?*anyopaque,
        mm: *std.Io.File.MemoryMap,
    ) std.Io.File.WritePositionalError!void {
        const self: *SimIo = @ptrCast(@alignCast(userdata.?));
        if (self.inner) |inner| {
            try inner.vtable.fileMemoryMapWrite(inner.userdata, mm);
            if (self.crash_log) |log| {
                log.recordUnsupportedOp();
            }
            return;
        }
        return std.Io.failing.vtable.fileMemoryMapWrite(std.Io.failing.userdata, mm);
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

test "SimIo records durability operations into CrashLog and verifies them via CrashOracle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(1_000, 0);
    var ops_buf: [32]crash_oracle.CrashOp = undefined;
    var payload_buf: [256]u8 = undefined;
    var log = crash_oracle.CrashLog.initBuffer(&ops_buf, &payload_buf);

    var sim = SimIo.initWrapping(&clock, std.testing.io, .{});
    sim.attachCrashLog(&log);
    const io = sim.io();

    var f = try tmp.dir.createFile(io, "wal.tmp", .{ .read = true });
    try f.writeStreamingAll(io, "WAL1DATA");
    try f.setLength(io, 8);
    try f.sync(io);
    f.close(io);

    try tmp.dir.rename("wal.tmp", tmp.dir, "wal.live", io);
    try tmp.dir.deleteFile(io, "wal.live");

    const ops = log.items();
    try std.testing.expectEqual(@as(usize, 6), ops.len);
    try std.testing.expectEqual(crash_oracle.CrashOpKind.create, ops[0].kind);
    try std.testing.expectEqualStrings("wal.tmp", ops[0].path());
    try std.testing.expectEqual(crash_oracle.CrashOpKind.write, ops[1].kind);
    try std.testing.expectEqualStrings("WAL1DATA", log.payloadOf(ops[1]));
    try std.testing.expectEqual(crash_oracle.CrashOpKind.truncate, ops[2].kind);
    try std.testing.expectEqual(@as(u64, 8), ops[2].length);
    try std.testing.expectEqual(crash_oracle.CrashOpKind.fsync, ops[3].kind);
    try std.testing.expectEqual(crash_oracle.CrashOpKind.rename, ops[4].kind);
    try std.testing.expectEqualStrings("wal.tmp", ops[4].path());
    try std.testing.expectEqualStrings("wal.live", ops[4].secondaryPath());
    try std.testing.expectEqual(crash_oracle.CrashOpKind.unlink, ops[5].kind);
    try std.testing.expectEqualStrings("wal.live", ops[5].path());

    const checkFn = struct {
        fn check(_: void, state: *const crash_oracle.CrashState) crash_oracle.RecoveryOutcome {
            var tmp_has_data = false;
            var live_has_data = false;
            var live_exists = false;
            var it = state.visibleOpIterator();
            while (it.next()) |op| {
                switch (op.kind) {
                    .write => {
                        if (std.mem.eql(u8, state.log.payloadOf(op), "WAL1DATA")) {
                            tmp_has_data = true;
                        }
                    },
                    .rename => {
                        if (std.mem.eql(u8, op.secondaryPath(), "wal.live")) {
                            live_exists = true;
                            live_has_data = tmp_has_data;
                        }
                    },
                    .unlink => {
                        if (std.mem.eql(u8, op.path(), "wal.live")) {
                            live_exists = false;
                            live_has_data = false;
                        }
                    },
                    else => {},
                }
            }
            if (live_exists and !live_has_data) {
                return .{ .invariant_failed = "live_file_missing_payload" };
            }
            return .ok;
        }
    }.check;

    const oracle_res = crash_oracle.CrashOracle.run(&log, .{}, {}, checkFn);
    try std.testing.expectEqual(crash_oracle.CrashOracleStatus.passed, oracle_res.status);
    try std.testing.expect(oracle_res.states_checked >= 10);
}

test "SimIo assigns deterministic monotonic handle IDs without aliasing on close and reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(1_000, 0);
    var ops_buf: [16]crash_oracle.CrashOp = undefined;
    var payload_buf: [128]u8 = undefined;
    var log = crash_oracle.CrashLog.initBuffer(&ops_buf, &payload_buf);

    var sim = SimIo.initWrapping(&clock, std.testing.io, .{});
    sim.attachCrashLog(&log);
    const io = sim.io();

    var f1 = try tmp.dir.createFile(io, "first.bin", .{});
    try f1.writeStreamingAll(io, "AAA");
    f1.close(io);

    var f2 = try tmp.dir.createFile(io, "second.bin", .{});
    try f2.writeStreamingAll(io, "BBB");
    f2.close(io);

    const ops = log.items();
    try std.testing.expectEqual(@as(usize, 4), ops.len);
    try std.testing.expectEqual(@as(u64, 1), ops[0].target_id);
    try std.testing.expectEqual(@as(u64, 1), ops[1].target_id);
    try std.testing.expect(ops[2].target_id != ops[0].target_id);
    try std.testing.expectEqual(ops[2].target_id, ops[3].target_id);
    try std.testing.expect(ops[2].target_id > ops[0].target_id);
}

test "SimIo tracks streaming write offsets across sequential writes and seeks" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(1_000, 0);
    var ops_buf: [16]crash_oracle.CrashOp = undefined;
    var payload_buf: [128]u8 = undefined;
    var log = crash_oracle.CrashLog.initBuffer(&ops_buf, &payload_buf);

    var sim = SimIo.initWrapping(&clock, std.testing.io, .{});
    sim.attachCrashLog(&log);
    const io = sim.io();

    var f = try tmp.dir.createFile(io, "stream.bin", .{ .read = true });
    defer f.close(io);

    try f.writeStreamingAll(io, "ABCD");
    try f.writeStreamingAll(io, "EFGH");
    try io.vtable.fileSeekTo(io.userdata, f, 2);
    try f.writeStreamingAll(io, "ZZ");
    try io.vtable.fileSeekBy(io.userdata, f, 4);
    try f.writeStreamingAll(io, "99");

    const ops = log.items();
    try std.testing.expectEqual(@as(usize, 5), ops.len);
    try std.testing.expectEqual(@as(u64, 0), ops[1].offset);
    try std.testing.expectEqualStrings("ABCD", log.payloadOf(ops[1]));
    try std.testing.expectEqual(@as(u64, 4), ops[2].offset);
    try std.testing.expectEqualStrings("EFGH", log.payloadOf(ops[2]));
    try std.testing.expectEqual(@as(u64, 2), ops[3].offset);
    try std.testing.expectEqualStrings("ZZ", log.payloadOf(ops[3]));
    try std.testing.expectEqual(@as(u64, 8), ops[4].offset);
    try std.testing.expectEqualStrings("99", log.payloadOf(ops[4]));
    try std.testing.expect(log.isComplete());
}

test "SimIo captures writes larger than 4096 bytes without silent truncation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(1_000, 0);
    var ops_buf: [8]crash_oracle.CrashOp = undefined;
    var payload_buf: [8192]u8 = undefined;
    var log = crash_oracle.CrashLog.initBuffer(&ops_buf, &payload_buf);

    var sim = SimIo.initWrapping(&clock, std.testing.io, .{});
    sim.attachCrashLog(&log);
    const io = sim.io();

    var big_data: [5000]u8 = undefined;
    for (&big_data, 0..) |*b, i| {
        b.* = @intCast(i % 251);
    }

    var f = try tmp.dir.createFile(io, "large.bin", .{});
    defer f.close(io);
    try f.writeStreamingAll(io, &big_data);

    try std.testing.expect(log.isComplete());
    var total_captured: usize = 0;
    for (log.items()) |op| {
        if (op.kind == .write) {
            const p = log.payloadOf(op);
            try std.testing.expectEqual(@as(usize, @intCast(op.length)), p.len);
            try std.testing.expectEqualSlices(u8, big_data[total_captured .. total_captured + p.len], p);
            total_captured += p.len;
        }
    }
    try std.testing.expectEqual(@as(usize, 5000), total_captured);
}

test "SimIo dirCreateFileAtomic logs temporary hex path before replace and unlinks temp on abort" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(1_000, 0);
    var ops_buf: [16]crash_oracle.CrashOp = undefined;
    var payload_buf: [256]u8 = undefined;
    var log = crash_oracle.CrashLog.initBuffer(&ops_buf, &payload_buf);

    var sim = SimIo.initWrapping(&clock, std.testing.io, .{});
    sim.attachCrashLog(&log);
    const io = sim.io();

    var aborted = try tmp.dir.createFileAtomic(io, "never_live.bin", .{ .replace = true });
    try aborted.file.writeStreamingAll(io, "TEMP");
    aborted.deinit(io);

    const abort_ops = log.items();
    try std.testing.expectEqual(@as(usize, 3), abort_ops.len);
    try std.testing.expectEqual(crash_oracle.CrashOpKind.create, abort_ops[0].kind);
    try std.testing.expect(!std.mem.eql(u8, abort_ops[0].path(), "never_live.bin"));
    try std.testing.expectEqual(crash_oracle.CrashOpKind.unlink, abort_ops[2].kind);
    try std.testing.expectEqualStrings(abort_ops[0].path(), abort_ops[2].path());

    log.reset();

    var committed = try tmp.dir.createFileAtomic(io, "live.bin", .{ .replace = true });
    defer committed.deinit(io);
    try committed.file.writeStreamingAll(io, "GOOD");
    try committed.file.sync(io);
    try committed.replace(io);

    const commit_ops = log.items();
    try std.testing.expectEqual(@as(usize, 4), commit_ops.len);
    try std.testing.expectEqual(crash_oracle.CrashOpKind.create, commit_ops[0].kind);
    try std.testing.expect(!std.mem.eql(u8, commit_ops[0].path(), "live.bin"));
    try std.testing.expectEqual(crash_oracle.CrashOpKind.rename, commit_ops[3].kind);
    try std.testing.expectEqualStrings(commit_ops[0].path(), commit_ops[3].path());
    try std.testing.expectEqualStrings("live.bin", commit_ops[3].secondaryPath());
    try std.testing.expectEqual(commit_ops[0].secondary_target_id, commit_ops[3].target_id);
}

test "SimIo marks batched file writes unsupported so CrashOracle fails closed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var clock = VirtualClock.init(1_000, 0);
    var ops_buf: [16]crash_oracle.CrashOp = undefined;
    var payload_buf: [128]u8 = undefined;
    var log = crash_oracle.CrashLog.initBuffer(&ops_buf, &payload_buf);

    var sim = SimIo.initWrapping(&clock, std.testing.io, .{});
    sim.attachCrashLog(&log);
    const io = sim.io();

    var f = try tmp.dir.createFile(io, "batched.bin", .{});
    defer f.close(io);

    var storage: [1]std.Io.Operation.Storage = undefined;
    var batch = std.Io.Batch.init(&storage);
    const chunks = [_][]const u8{"BATCH"};
    _ = batch.add(.{
        .file_write_streaming = .{
            .file = f,
            .header = &.{},
            .data = &chunks,
            .splat = 1,
        },
    });
    try batch.awaitAsync(io);
    _ = batch.next();

    try std.testing.expect(!log.isComplete());
    try std.testing.expect(log.unsupported_ops >= 1);

    const alwaysOk = struct {
        fn check(_: void, _: *const crash_oracle.CrashState) crash_oracle.RecoveryOutcome {
            return .ok;
        }
    }.check;
    const res = crash_oracle.CrashOracle.run(&log, .{}, {}, alwaysOk);
    try std.testing.expectEqual(crash_oracle.CrashOracleStatus.failed, res.status);
    try std.testing.expectEqualStrings("crash_log_unsupported_op", res.failure.?.error_code.?);
}
