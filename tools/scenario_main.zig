const std = @import("std");
const sinebar = @import("sinebar");
const registry = @import("scenarios");

const Host = struct {
    io: std.Io,

    pub fn nowNs(self: Host) u64 {
        return @intCast(std.Io.Clock.awake.now(self.io).nanoseconds);
    }

    pub fn readFile(self: Host, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
        return std.Io.Dir.cwd().readFileAlloc(self.io, path, allocator, .limited(sinebar.replay.max_file_bytes));
    }

    pub fn writeFile(self: Host, path: []const u8, bytes: []const u8) !void {
        try std.Io.Dir.cwd().writeFile(self.io, .{ .sub_path = path, .data = bytes });
    }
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    const out = &stdout.interface;
    const code = sinebar.scenario.runCli(
        init.gpa,
        &registry.scenarios,
        if (args.len > 0) args[1..] else args,
        out,
        Host{ .io = init.io },
    ) catch |err| {
        try out.print("error: {s}\n", .{@errorName(err)});
        try out.flush();
        std.process.exit(@backingInt(sinebar.scenario.ExitCode.usage));
    };
    try out.flush();
    std.process.exit(@backingInt(code));
}
