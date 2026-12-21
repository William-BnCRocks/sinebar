const std = @import("std");

fn testNameFromLine(line: []const u8) ?[]const u8 {
    const slash = std.mem.findScalar(u8, line, '/') orelse return null;
    const space = std.mem.findScalarPos(u8, line, slash, ' ') orelse return null;
    _ = std.fmt.parseInt(usize, line[0..slash], 10) catch return null;
    _ = std.fmt.parseInt(usize, line[slash + 1 .. space], 10) catch return null;
    const rest = line[space + 1 ..];
    const end = std.mem.findLast(u8, rest, "...") orelse return null;
    return rest[0..end];
}

fn isUnnamedTest(name: []const u8) bool {
    const start = if (std.mem.findScalarLast(u8, name, '.')) |dot| dot + 1 else 0;
    const leaf = name[start..];
    if (!std.mem.startsWith(u8, leaf, "test_")) return false;
    _ = std.fmt.parseInt(usize, leaf["test_".len..], 10) catch return false;
    return true;
}

fn countMatches(output: []const u8, filter: []const u8) usize {
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |raw| {
        const name = testNameFromLine(std.mem.trimEnd(u8, raw, "\r")) orelse continue;
        if (isUnnamedTest(name)) continue;
        if (std.mem.find(u8, name, filter) != null) count += 1;
    }
    return count;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) {
        std.debug.print("usage: test_filter_tool <test-exe> [filter...]\n", .{});
        std.process.exit(2);
    }

    const result = try std.process.run(arena, init.io, .{ .argv = args[1..2] });
    const passed = std.meta.eql(std.process.Child.Term{ .exited = 0 }, result.term);
    if (!passed) {
        std.debug.print("{s}{s}", .{ result.stdout, result.stderr });
        std.process.exit(1);
    }

    var unmatched = false;
    for (args[2..]) |filter| {
        if (countMatches(result.stderr, filter) == 0) {
            std.debug.print("error: test filter '{s}' matched no tests\n", .{filter});
            unmatched = true;
        }
    }
    if (args.len == 2 and countMatches(result.stderr, "") == 0) {
        std.debug.print("error: no named tests were run\n", .{});
        unmatched = true;
    }
    if (unmatched) std.process.exit(1);
}

test "countMatches counts named tests only" {
    const output =
        "1/4 bfs.test_0...OK\n" ++
        "2/4 bfs_tests.test.bfs: finds a / b... quickly...OK\r\n" ++
        "3/4 shrink.test.keeps bfs order...FAIL (Unexpected)\n" ++
        "stray 9/9 bfs line without prefix...\n" ++
        "4/4 trace.test.decodes...SKIP\n" ++
        "All 3 tests passed.\n";
    try std.testing.expectEqual(@as(usize, 2), countMatches(output, "bfs"));
    try std.testing.expectEqual(@as(usize, 1), countMatches(output, "a / b... quickly"));
    try std.testing.expectEqual(@as(usize, 0), countMatches(output, "test_0"));
    try std.testing.expectEqual(@as(usize, 0), countMatches(output, "absent"));
    try std.testing.expectEqual(@as(usize, 3), countMatches(output, ""));
}
