const std = @import("std");
const sinebar = @import("sinebar");
const raster = @import("raster_diff.zig");

const max_noise_lines = 20_000;

const Mode = enum {
    healthy,
    crash_on_trigger,
    panic_on_trigger,
    hang_on_trigger,
    bad_hello,
    bad_schema,
    startup_hang,
    shutdown_hang,
    shutdown_nonzero,
    close_stdout_then_hang,
    grandchild_hold_stdout,
    silent_sleep,
    divergent_digest,
    divergent_outcome,
    invariant_fail,
    exit_before_ack,
    exit_before_result,
    shutdown_exit_256,
};

const WorkerState = struct {
    mode: Mode,
    io: std.Io,
    exe_path: []const u8,
    armed: bool = false,
    acc: u64 = 0,

    fn onStep(self: *WorkerState, _: u32, step: sinebar.TraceStep(raster.WorkerAction)) sinebar.diff.StepResultPayload {
        switch (step.action) {
            .noop => {},
            .arm => |v| {
                if (v == 42) {
                    if (self.mode == .grandchild_hold_stdout and !self.armed) {
                        _ = std.process.spawn(self.io, .{
                            .argv = &.{ self.exe_path, "--mode=silent-sleep" },
                            .stdin = .ignore,
                            .stdout = .inherit,
                            .stderr = .ignore,
                        }) catch std.process.abort();
                    }
                    self.armed = true;
                }
                self.acc +%= v;
            },
            .accumulate => |v| {
                self.acc +%= v;
            },
            .trigger => |v| {
                self.acc +%= v;
                if (self.armed) {
                    switch (self.mode) {
                        .crash_on_trigger => std.process.abort(),
                        .panic_on_trigger => {
                            for (0..max_noise_lines) |i| std.debug.print("worker noise line {d}\n", .{i});
                            @panic("raster worker hit the armed trigger");
                        },
                        .hang_on_trigger => {
                            while (true) {
                                self.io.sleep(.fromMilliseconds(500), .awake) catch {};
                            }
                        },
                        .grandchild_hold_stdout => {
                            while (true) {
                                self.io.sleep(.fromMilliseconds(500), .awake) catch {};
                            }
                        },
                        .divergent_digest => {
                            return .{
                                .outcome = .ok,
                                .observable_digest = self.acc ^ 0xffff_ffff_0000_0001,
                            };
                        },
                        .divergent_outcome => {
                            return .{
                                .outcome = .expected_err,
                                .observable_digest = self.acc,
                            };
                        },
                        .invariant_fail => {
                            return .{
                                .outcome = .invariant_fail,
                                .observable_digest = self.acc,
                            };
                        },
                        else => {},
                    }
                }
            },
        }
        return .{
            .outcome = .ok,
            .observable_digest = self.acc,
        };
    }
};

fn parseMode(arg: []const u8) !Mode {
    if (std.mem.eql(u8, arg, "--mode=healthy")) return .healthy;
    if (std.mem.eql(u8, arg, "--mode=crash-on-trigger")) return .crash_on_trigger;
    if (std.mem.eql(u8, arg, "--mode=panic-on-trigger")) return .panic_on_trigger;
    if (std.mem.eql(u8, arg, "--mode=hang-on-trigger")) return .hang_on_trigger;
    if (std.mem.eql(u8, arg, "--mode=bad-hello")) return .bad_hello;
    if (std.mem.eql(u8, arg, "--mode=bad-schema")) return .bad_schema;
    if (std.mem.eql(u8, arg, "--mode=startup-hang")) return .startup_hang;
    if (std.mem.eql(u8, arg, "--mode=shutdown-hang")) return .shutdown_hang;
    if (std.mem.eql(u8, arg, "--mode=shutdown-nonzero")) return .shutdown_nonzero;
    if (std.mem.eql(u8, arg, "--mode=close-stdout-then-hang")) return .close_stdout_then_hang;
    if (std.mem.eql(u8, arg, "--mode=grandchild-hold-stdout")) return .grandchild_hold_stdout;
    if (std.mem.eql(u8, arg, "--mode=silent-sleep")) return .silent_sleep;
    if (std.mem.eql(u8, arg, "--mode=divergent-digest")) return .divergent_digest;
    if (std.mem.eql(u8, arg, "--mode=divergent-outcome")) return .divergent_outcome;
    if (std.mem.eql(u8, arg, "--mode=invariant-fail")) return .invariant_fail;
    if (std.mem.eql(u8, arg, "--mode=exit-before-ack")) return .exit_before_ack;
    if (std.mem.eql(u8, arg, "--mode=exit-before-result")) return .exit_before_result;
    if (std.mem.eql(u8, arg, "--mode=shutdown-exit-256")) return .shutdown_exit_256;
    return error.InvalidMode;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const mode: Mode = if (args.len >= 2) try parseMode(args[1]) else .healthy;

    if (mode == .silent_sleep) {
        init.io.sleep(.fromMilliseconds(2_500), .awake) catch {};
        return;
    }

    const stdout_file = std.Io.File.stdout();
    if (mode == .startup_hang) {
        while (true) {
            init.io.sleep(.fromMilliseconds(500), .awake) catch {};
        }
    }
    if (mode == .bad_hello) {
        var header: [5]u8 = .{ @backingInt(sinebar.diff.FrameType.hello), 14, 0, 0, 0 };
        var payload = sinebar.diff.encodeHelloPayload(sinebar.actionSchemaHash(raster.WorkerAction));
        payload[0] = 'X';
        try stdout_file.writeStreamingAll(init.io, &header);
        try stdout_file.writeStreamingAll(init.io, &payload);
        return;
    }
    if (mode == .bad_schema) {
        var header: [5]u8 = .{ @backingInt(sinebar.diff.FrameType.hello), 14, 0, 0, 0 };
        const payload = sinebar.diff.encodeHelloPayload(sinebar.actionSchemaHash(raster.WorkerAction) ^ 0x1);
        try stdout_file.writeStreamingAll(init.io, &header);
        try stdout_file.writeStreamingAll(init.io, &payload);
        return;
    }
    if (mode == .exit_before_ack) {
        var header: [5]u8 = .{ @backingInt(sinebar.diff.FrameType.hello), 14, 0, 0, 0 };
        const payload = sinebar.diff.encodeHelloPayload(sinebar.actionSchemaHash(raster.WorkerAction));
        try stdout_file.writeStreamingAll(init.io, &header);
        try stdout_file.writeStreamingAll(init.io, &payload);
        return;
    }
    if (mode == .exit_before_result) {
        var header: [5]u8 = .{ @backingInt(sinebar.diff.FrameType.hello), 14, 0, 0, 0 };
        const payload = sinebar.diff.encodeHelloPayload(sinebar.actionSchemaHash(raster.WorkerAction));
        try stdout_file.writeStreamingAll(init.io, &header);
        try stdout_file.writeStreamingAll(init.io, &payload);
        const stdin_file = std.Io.File.stdin();
        var hdr: [5]u8 = undefined;
        var got: usize = 0;
        while (got < hdr.len) {
            var bufs = [_][]u8{hdr[got..]};
            const n = try stdin_file.readStreaming(init.io, &bufs);
            if (n == 0) return;
            got += n;
        }
        const len = std.mem.readInt(u32, hdr[1..5], .little);
        var skip: usize = 0;
        var discard: [64]u8 = undefined;
        while (skip < len) {
            const want = @min(discard.len, len - skip);
            var bufs = [_][]u8{discard[0..want]};
            const n = try stdin_file.readStreaming(init.io, &bufs);
            if (n == 0) return;
            skip += n;
        }
        var ack_hdr: [5]u8 = .{ @backingInt(sinebar.diff.FrameType.ack_start), 4, 0, 0, 0 };
        var ack_payload: [4]u8 = .{ 0, 0, 0, 0 };
        try stdout_file.writeStreamingAll(init.io, &ack_hdr);
        try stdout_file.writeStreamingAll(init.io, &ack_payload);
        return;
    }

    var state: WorkerState = .{
        .mode = mode,
        .io = init.io,
        .exe_path = args[0],
    };
    try sinebar.SbppChild(raster.WorkerAction).serve(
        init.io,
        init.gpa,
        &state,
        WorkerState.onStep,
    );

    if (mode == .shutdown_hang) {
        while (true) {
            init.io.sleep(.fromMilliseconds(500), .awake) catch {};
        }
    }
    if (mode == .shutdown_nonzero) {
        std.process.exit(7);
    }
    if (mode == .shutdown_exit_256) {
        if (@import("builtin").os.tag == .windows) {
            const win = struct {
                extern "kernel32" fn ExitProcess(uExitCode: std.os.windows.UINT) callconv(.winapi) noreturn;
            };
            win.ExitProcess(256);
        } else {
            std.process.exit(7);
        }
    }
    if (mode == .close_stdout_then_hang) {
        stdout_file.close(init.io);
        while (true) {
            init.io.sleep(.fromMilliseconds(500), .awake) catch {};
        }
    }
}
