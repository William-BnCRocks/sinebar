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

fn isIgnoredDirName(name: []const u8) bool {
    return std.mem.eql(u8, name, ".git") or
        std.mem.eql(u8, name, ".zig-cache") or
        std.mem.eql(u8, name, "zig-out") or
        std.mem.eql(u8, name, "zig-pkg");
}

fn checkFile(
    io: std.Io,
    gpa: std.mem.Allocator,
    dir: std.Io.Dir,
    sub_path: []const u8,
    display_path: []const u8,
    log_errors: bool,
) !void {
    var file_arena = std.heap.ArenaAllocator.init(gpa);
    defer file_arena.deinit();
    const file_alloc = file_arena.allocator();

    const source = try dir.readFileAllocOptions(
        io,
        sub_path,
        file_alloc,
        .limited(16 * 1024 * 1024),
        .of(u8),
        0,
    );

    const violation = findFirstCommentViolation(file_alloc, source) catch |err| {
        if (log_errors) {
            std.log.err("no-comments: {s} failed Zig AST parse ({s})", .{ display_path, @errorName(err) });
        }
        return error.CommentViolation;
    };
    if (violation) |v| {
        if (log_errors) {
            std.log.err("no-comments: {s}:{d} contains a forbidden comment", .{ display_path, v.line });
        }
        return error.CommentViolation;
    }
}

const DirStackEntry = struct {
    dir: std.Io.Dir,
    prefix: []u8,
};

fn checkPath(io: std.Io, gpa: std.mem.Allocator, raw_path: []const u8, log_errors: bool) !void {
    const root_dir = std.Io.Dir.cwd().openDir(io, raw_path, .{ .iterate = true }) catch |err| switch (err) {
        error.NotDir => {
            if (std.mem.endsWith(u8, raw_path, ".zig")) {
                try checkFile(io, gpa, std.Io.Dir.cwd(), raw_path, raw_path, log_errors);
            }
            return;
        },
        else => return err,
    };

    var stack: std.ArrayList(DirStackEntry) = .empty;
    defer {
        for (stack.items) |*item| {
            item.dir.close(io);
            gpa.free(item.prefix);
        }
        stack.deinit(gpa);
    }

    const root_prefix = gpa.dupe(u8, raw_path) catch |err| {
        var d = root_dir;
        d.close(io);
        return err;
    };
    stack.append(gpa, .{ .dir = root_dir, .prefix = root_prefix }) catch |err| {
        var d = root_dir;
        d.close(io);
        gpa.free(root_prefix);
        return err;
    };

    while (stack.pop()) |top| {
        var current_dir = top.dir;
        defer current_dir.close(io);
        defer gpa.free(top.prefix);

        var it = current_dir.iterate();
        while (try it.next(io)) |entry| {
            if (entry.kind == .directory) {
                if (isIgnoredDirName(entry.name)) continue;
                var sub_dir = try current_dir.openDir(io, entry.name, .{ .iterate = true });
                errdefer sub_dir.close(io);
                const sub_prefix = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ top.prefix, entry.name });
                errdefer gpa.free(sub_prefix);
                try stack.append(gpa, .{ .dir = sub_dir, .prefix = sub_prefix });
            } else if (entry.kind == .file or entry.kind == .sym_link) {
                if (!std.mem.endsWith(u8, entry.name, ".zig")) continue;
                const display = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ top.prefix, entry.name });
                defer gpa.free(display);
                try checkFile(io, gpa, current_dir, entry.name, display, log_errors);
            }
        }
    }
}

pub fn main(init: std.process.Init) !void {
    var args_arena = std.heap.ArenaAllocator.init(init.gpa);
    defer args_arena.deinit();

    var args = try init.minimal.args.iterateAllocator(args_arena.allocator());
    _ = args.next();

    var count: usize = 0;
    while (args.next()) |arg| {
        count += 1;
        try checkPath(init.io, init.gpa, arg, true);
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

test "checkPath prunes ignored directories and catches symlinked zig files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const io = std.testing.io;
    try tmp.dir.createDirPath(io, ".zig-cache/private");
    try tmp.dir.writeFile(io, .{ .sub_path = ".zig-cache/private/bad.zig", .data = "// ignored\nconst x: u32 = 1;\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.zig", .data = "const x: u32 = 1;\n" });

    const root_path = try tmp.dir.realPathFileAlloc(io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root_path);

    try checkPath(io, std.testing.allocator, root_path, false);

    if (builtin.os.tag != .windows) {
        try tmp.dir.writeFile(io, .{ .sub_path = "target_bad.txt", .data = "// symlinked\nconst y: u32 = 2;\n" });
        tmp.dir.symLink(io, "target_bad.txt", "linked.zig", .{}) catch |err| switch (err) {
            error.AccessDenied => return,
            else => return err,
        };
        try std.testing.expectError(error.CommentViolation, checkPath(io, std.testing.allocator, root_path, false));
    }
}
