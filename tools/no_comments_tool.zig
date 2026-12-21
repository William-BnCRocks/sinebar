const builtin = @import("builtin");
const std = @import("std");

pub const CommentKind = enum {
    comment,
    doc_comment,
    container_doc_comment,
};

pub const Allow = struct {
    safety: bool = false,
    doc_comments: bool = false,
    zig_fmt: bool = false,
};

pub const Violation = struct {
    line: usize,
    kind: CommentKind,
};

pub fn collectCommentViolations(
    alloc: std.mem.Allocator,
    source: [:0]const u8,
    allow: Allow,
) ![]Violation {
    var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
    defer tree.deinit(alloc);
    if (tree.errors.len > 0) return error.ZigParseFailed;

    var found: std.ArrayList(Violation) = .empty;
    errdefer found.deinit(alloc);
    const tags = tree.tokens.items(.tag);
    const starts = tree.tokens.items(.start);

    var line: usize = 1;
    var prev_end: usize = 0;
    for (0..tags.len) |tok| {
        const tok_start: usize = starts[tok];
        try collectGap(alloc, &found, source[prev_end..tok_start], line, allow);
        line += std.mem.countScalar(u8, source[prev_end..tok_start], '\n');
        const kind: ?CommentKind = switch (tags[tok]) {
            .doc_comment => .doc_comment,
            .container_doc_comment => .container_doc_comment,
            else => null,
        };
        if (kind) |k| {
            if (!allow.doc_comments) try found.append(alloc, .{ .line = line, .kind = k });
        }
        const tok_end = tok_start + tree.tokenSlice(@intCast(tok)).len;
        line += std.mem.countScalar(u8, source[tok_start..tok_end], '\n');
        prev_end = tok_end;
    }
    try collectGap(alloc, &found, source[prev_end..], line, allow);
    return found.toOwnedSlice(alloc);
}

fn collectGap(
    alloc: std.mem.Allocator,
    found: *std.ArrayList(Violation),
    gap: []const u8,
    first_line: usize,
    allow: Allow,
) !void {
    var in_safety_block = false;
    var line = first_line;
    var it = std.mem.splitScalar(u8, gap, '\n');
    while (it.next()) |text| : (line += 1) {
        const start = std.mem.find(u8, text, "//") orelse {
            in_safety_block = false;
            continue;
        };
        const body = std.mem.trim(u8, text[start + 2 ..], " \t\r");
        if (allow.safety and std.mem.startsWith(u8, body, "SAFETY:")) {
            in_safety_block = std.mem.trim(u8, body["SAFETY:".len..], " \t").len > 0;
            if (in_safety_block) continue;
        }
        if (in_safety_block) continue;
        if (allow.zig_fmt and (std.mem.eql(u8, body, "zig fmt: off") or std.mem.eql(u8, body, "zig fmt: on"))) continue;
        try found.append(alloc, .{ .line = line, .kind = .comment });
    }
}

const Audit = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    allow: Allow = .{},
    log_errors: bool = true,
    violations: usize = 0,
    bad_files: usize = 0,
};

fn isIgnoredDirName(name: []const u8) bool {
    return std.mem.eql(u8, name, ".git") or
        std.mem.eql(u8, name, ".zig-cache") or
        std.mem.eql(u8, name, "zig-out") or
        std.mem.eql(u8, name, "zig-pkg");
}

fn checkFile(audit: *Audit, dir: std.Io.Dir, sub_path: []const u8, display_path: []const u8) !void {
    var file_arena = std.heap.ArenaAllocator.init(audit.gpa);
    defer file_arena.deinit();
    const file_alloc = file_arena.allocator();

    const source = try dir.readFileAllocOptions(
        audit.io,
        sub_path,
        file_alloc,
        .limited(16 * 1024 * 1024),
        .of(u8),
        0,
    );

    const found = collectCommentViolations(file_alloc, source, audit.allow) catch |err| {
        if (err != error.ZigParseFailed) return err;
        audit.violations += 1;
        audit.bad_files += 1;
        if (audit.log_errors) {
            std.log.err("no-comments: {s} failed Zig AST parse ({s})", .{ display_path, @errorName(err) });
        }
        return;
    };
    if (found.len == 0) return;
    audit.violations += found.len;
    audit.bad_files += 1;
    if (!audit.log_errors) return;
    for (found) |v| {
        std.log.err("no-comments: {s}:{d} contains a forbidden {s}", .{
            display_path,
            v.line,
            switch (v.kind) {
                .comment => "comment",
                .doc_comment => "doc comment",
                .container_doc_comment => "container doc comment",
            },
        });
    }
}

const DirStackEntry = struct {
    dir: std.Io.Dir,
    prefix: []u8,
};

fn checkPath(audit: *Audit, raw_path: []const u8) !void {
    const io = audit.io;
    const gpa = audit.gpa;
    const root_dir = std.Io.Dir.cwd().openDir(io, raw_path, .{ .iterate = true }) catch |err| switch (err) {
        error.NotDir => {
            if (std.mem.endsWith(u8, raw_path, ".zig")) {
                try checkFile(audit, std.Io.Dir.cwd(), raw_path, raw_path);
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
                try checkFile(audit, current_dir, entry.name, display);
            }
        }
    }
}

pub fn main(init: std.process.Init) !void {
    var args_arena = std.heap.ArenaAllocator.init(init.gpa);
    defer args_arena.deinit();

    var args = try init.minimal.args.iterateAllocator(args_arena.allocator());
    _ = args.next();

    var audit: Audit = .{ .io = init.io, .gpa = init.gpa };
    var count: usize = 0;
    while (args.next()) |arg| {
        if (std.mem.startsWith(u8, arg, "--allow=")) {
            const name = arg["--allow=".len..];
            inline for (@typeInfo(Allow).@"struct".field_names) |field| {
                if (std.mem.eql(u8, name, field)) {
                    @field(audit.allow, field) = true;
                    break;
                }
            } else {
                std.log.err("no-comments: unknown allowance '{s}'", .{name});
                return error.InvalidArguments;
            }
            continue;
        }
        count += 1;
        try checkPath(&audit, arg);
    }
    if (count == 0) {
        std.log.err("usage: no_comments_tool [--allow=safety|doc_comments|zig_fmt]... <file-or-dir>...", .{});
        return error.InvalidArguments;
    }
    if (audit.violations > 0) {
        std.log.err("no-comments: {d} violation(s) in {d} file(s)", .{ audit.violations, audit.bad_files });
        std.process.exit(1);
    }
}

fn expectViolations(source: [:0]const u8, allow: Allow, expected: []const Violation) !void {
    const found = try collectCommentViolations(std.testing.allocator, source, allow);
    defer std.testing.allocator.free(found);
    try std.testing.expectEqualSlices(Violation, expected, found);
}

test "allows clean zig code including slashes inside strings" {
    try expectViolations(
        \\const url = "https://example.com/a//b";
        \\const multi =
        \\    \\// not a comment
        \\;
        \\pub fn add(a: u32, b: u32) u32 {
        \\    _ = url;
        \\    _ = multi;
        \\    return a + b;
        \\}
    , .{}, &.{});
}

test "reports every line, trailing, doc, and container doc comment in one pass" {
    try expectViolations(
        \\//! module doc
        \\const multi =
        \\    \\text
        \\;
        \\// first
        \\// second
        \\const x: u32 = 1; // trailing
        \\/// doc
        \\pub const y: u32 = 2;
        \\// last
    , .{}, &.{
        .{ .line = 1, .kind = .container_doc_comment },
        .{ .line = 5, .kind = .comment },
        .{ .line = 6, .kind = .comment },
        .{ .line = 7, .kind = .comment },
        .{ .line = 8, .kind = .doc_comment },
        .{ .line = 10, .kind = .comment },
    });
}

test "allowances accept only their own comment forms" {
    const source: [:0]const u8 =
        \\//! module doc
        \\// SAFETY: the pointer outlives the call
        \\// because the caller owns it.
        \\const x: u32 = 1;
        \\// zig fmt: off
        \\const y: u32 = 2;
        \\// zig fmt: on
        \\/// doc
        \\const z: u32 = 3; // SAFETY: trailing
        \\// SAFETY:
        \\const w: u32 = 4;
        \\// SAFETY: block ends at the blank line
        \\
        \\// unrelated
        \\const v: u32 = 5;
    ;
    try expectViolations(source, .{ .safety = true, .doc_comments = true, .zig_fmt = true }, &.{
        .{ .line = 10, .kind = .comment },
        .{ .line = 14, .kind = .comment },
    });
    try expectViolations(source, .{ .safety = true }, &.{
        .{ .line = 1, .kind = .container_doc_comment },
        .{ .line = 5, .kind = .comment },
        .{ .line = 7, .kind = .comment },
        .{ .line = 8, .kind = .doc_comment },
        .{ .line = 10, .kind = .comment },
        .{ .line = 14, .kind = .comment },
    });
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

    var audit: Audit = .{ .io = io, .gpa = std.testing.allocator, .log_errors = false };
    try checkPath(&audit, root_path);
    try std.testing.expectEqual(@as(usize, 0), audit.violations);

    try tmp.dir.writeFile(io, .{ .sub_path = "a.zig", .data = "// one\nconst x: u32 = 1; // two\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "b.zig", .data = "/// three\nconst x: u32 = 1;\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "broken.zig", .data = "const = ;\n" });
    try checkPath(&audit, root_path);
    try std.testing.expectEqual(@as(usize, 4), audit.violations);
    try std.testing.expectEqual(@as(usize, 3), audit.bad_files);

    if (builtin.os.tag != .windows) {
        try tmp.dir.writeFile(io, .{ .sub_path = "target_bad.txt", .data = "// symlinked\nconst y: u32 = 2;\n" });
        tmp.dir.symLink(io, "target_bad.txt", "linked.zig", .{}) catch |err| switch (err) {
            error.AccessDenied => return,
            else => return err,
        };
        try checkPath(&audit, root_path);
        try std.testing.expectEqual(@as(usize, 9), audit.violations);
    }
}
