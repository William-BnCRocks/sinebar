const std = @import("std");
const sinebar = @import("sinebar");
const raster = @import("raster_diff.zig");

const Mode = enum {
    healthy,
    crash_on_trigger,
    hang_on_trigger,
    bad_hello,
    bad_schema,
    startup_hang,
    shutdown_hang,
    shutdown_nonzero,
    divergent_digest,
    divergent_outcome,
    invariant_fail,
};

const WorkerState = struct {
    mode: Mode,
    io: std.Io,
    armed: bool = false,
    acc: u64 = 0,

    fn onStep(self: *WorkerState, _: u32, step: sinebar.TraceStep(raster.WorkerAction)) sinebar.diff.StepResultPayload {
        switch (step.action) {
            .noop => {},
            .arm => |v| {
                if (v == 42) self.armed = true;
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
                        .hang_on_trigger => {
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
    if (std.mem.eql(u8, arg, "--mode=hang-on-trigger")) return .hang_on_trigger;
    if (std.mem.eql(u8, arg, "--mode=bad-hello")) return .bad_hello;
    if (std.mem.eql(u8, arg, "--mode=bad-schema")) return .bad_schema;
    if (std.mem.eql(u8, arg, "--mode=startup-hang")) return .startup_hang;
    if (std.mem.eql(u8, arg, "--mode=shutdown-hang")) return .shutdown_hang;
    if (std.mem.eql(u8, arg, "--mode=shutdown-nonzero")) return .shutdown_nonzero;
    if (std.mem.eql(u8, arg, "--mode=divergent-digest")) return .divergent_digest;
    if (std.mem.eql(u8, arg, "--mode=divergent-outcome")) return .divergent_outcome;
    if (std.mem.eql(u8, arg, "--mode=invariant-fail")) return .invariant_fail;
    return error.InvalidMode;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const mode: Mode = if (args.len >= 2) try parseMode(args[1]) else .healthy;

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

    var state: WorkerState = .{
        .mode = mode,
        .io = init.io,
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
}
