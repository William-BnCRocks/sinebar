const builtin = @import("builtin");
const std = @import("std");

pub const Violation = struct {
    line: usize,
};

pub fn findFirstCommentViolation(alloc: std.mem.Allocator, source: [:0]const u8) !?Violation {
    var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
    defer tree.deinit(alloc);
    if (tree.errors.len > 0) return error.ZigParseFailed;

    const tags = tree.tokens.items(.tag);
    const starts = tree.tokens.items(.start);

    var prev_end: usize = 0;
    for (0..tags.len) |tok| {
        const tok_start: usize = starts[tok];
        if (findCommentInGap(source, prev_end, tok_start)) |line_no| {
            return .{ .line = line_no };
        }
        if (tags[tok] == .doc_comment or tags[tok] == .container_doc_comment) {
            const loc = tree.tokenLocation(0, @intCast(tok));
            return .{ .line = loc.line + 1 };
        }
        prev_end = tok_start + tree.tokenSlice(@intCast(tok)).len;
    }
    if (findCommentInGap(source, prev_end, source.len)) |line_no| {
        return .{ .line = line_no };
    }
    return null;
}

fn findCommentInGap(source: []const u8, start: usize, end: usize) ?usize {
    if (start >= end) return null;
    var i: usize = start;
    while (i + 1 < end) : (i += 1) {
        if (source[i] == '/' and source[i + 1] == '/') {
            return std.mem.count(u8, source[0..i], "\n") + 1;
        }
    }
    return null;
}

fn hasIgnoredComponent(rel_path: []const u8) bool {
    var it = std.mem.splitAny(u8, rel_path, if (builtin.os.tag == .windows) "/\\" else "/");
    while (it.next()) |comp| {
        if (std.mem.eql(u8, comp, ".git") or
            std.mem.eql(u8, comp, ".zig-cache") or
            std.mem.eql(u8, comp, "zig-out") or
            std.mem.eql(u8, comp, "zig-pkg"))
        {
            return true;
        }
    }
    return false;
}

fn checkFile(io: std.Io, alloc: std.mem.Allocator, dir: std.Io.Dir, sub_path: []const u8, display_path: []const u8) !void {
    const source = try dir.readFileAllocOptions(
        io,
        sub_path,
        alloc,
        .limited(16 * 1024 * 1024),
        .of(u8),
        0,
    );
    defer alloc.free(source);

    const violation = findFirstCommentViolation(alloc, source) catch |err| {
        std.log.err("no-comments: {s} failed Zig AST parse ({s})", .{ display_path, @errorName(err) });
        return error.CommentViolation;
    };
    if (violation) |v| {
        std.log.err("no-comments: {s}:{d} contains a forbidden comment", .{ display_path, v.line });
        return error.CommentViolation;
    }
}

fn checkPath(io: std.Io, alloc: std.mem.Allocator, raw_path: []const u8) !void {
    var dir = std.Io.Dir.cwd().openDir(io, raw_path, .{ .iterate = true }) catch |err| switch (err) {
        error.NotDir => {
            if (std.mem.endsWith(u8, raw_path, ".zig")) {
                try checkFile(io, alloc, std.Io.Dir.cwd(), raw_path, raw_path);
            }
            return;
        },
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(alloc);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.basename, ".zig")) continue;
        if (hasIgnoredComponent(entry.path)) continue;
        const display = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ raw_path, entry.path });
        defer alloc.free(display);
        try checkFile(io, alloc, dir, entry.path, display);
    }
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const alloc = arena.allocator();

    var args = try init.minimal.args.iterateAllocator(alloc);
    _ = args.next();

    var count: usize = 0;
    while (args.next()) |arg| {
        count += 1;
        try checkPath(init.io, alloc, arg);
    }
    if (count == 0) {
        std.log.err("usage: no_comments_tool <file-or-dir>...", .{});
        return error.InvalidArguments;
    }
}

test "allows clean zig code including slashes inside strings" {
    const clean: [:0]const u8 =
        \\const url = "https://example.com/a//b";
        \\const multi =
        \\    \\// not a comment
        \\;
        \\pub fn add(a: u32, b: u32) u32 {
        \\    _ = url;
        \\    _ = multi;
        \\    return a + b;
        \\}
    ;
    try std.testing.expectEqual(@as(?Violation, null), try findFirstCommentViolation(std.testing.allocator, clean));
}

test "rejects line, trailing, doc, and container doc comments" {
    const line_comment: [:0]const u8 =
        \\const x: u32 = 1;
        \\// forbidden
        \\const y: u32 = 2;
    ;
    try std.testing.expectEqual(@as(?Violation, .{ .line = 2 }), try findFirstCommentViolation(std.testing.allocator, line_comment));

    const trailing_comment: [:0]const u8 =
        \\const x: u32 = 1; // trailing
    ;
    try std.testing.expectEqual(@as(?Violation, .{ .line = 1 }), try findFirstCommentViolation(std.testing.allocator, trailing_comment));

    const doc_comment: [:0]const u8 =
        \\/// doc
        \\pub const x: u32 = 1;
    ;
    try std.testing.expectEqual(@as(?Violation, .{ .line = 1 }), try findFirstCommentViolation(std.testing.allocator, doc_comment));

    const container_doc: [:0]const u8 =
        \\//! module doc
        \\pub const x: u32 = 1;
    ;
    try std.testing.expectEqual(@as(?Violation, .{ .line = 1 }), try findFirstCommentViolation(std.testing.allocator, container_doc));
}
