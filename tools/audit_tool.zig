const std = @import("std");

const ModuleTargetSpec = struct {
    step_name: []const u8,
    source_path: []const u8,
};

const module_test_specs = [_]ModuleTargetSpec{
    .{ .step_name = "test-env", .source_path = "src/env.zig" },
    .{ .step_name = "test-poisons", .source_path = "src/poisons.zig" },
    .{ .step_name = "test-hash", .source_path = "src/hash.zig" },
    .{ .step_name = "test-trace", .source_path = "src/trace.zig" },
    .{ .step_name = "test-bfs", .source_path = "src/bfs.zig" },
    .{ .step_name = "test-shrink", .source_path = "src/shrink.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow.zig" },
    .{ .step_name = "test-diff", .source_path = "src/diff.zig" },
};

const sealed_os_modules = [_][]const u8{
    "src/env.zig",
    "src/diff.zig",
    "src/root.zig",
};

fn isSealedOsModule(rel_path: []const u8) bool {
    for (sealed_os_modules) |allowed| {
        if (std.mem.eql(u8, rel_path, allowed)) return true;
    }
    return false;
}

fn countLines(source: []const u8) usize {
    if (source.len == 0) return 0;
    var lines: usize = 0;
    for (source) |byte| {
        if (byte == '\n') lines += 1;
    }
    if (source[source.len - 1] != '\n') lines += 1;
    return lines;
}

fn targetForFile(rel_path: []const u8) []const u8 {
    for (module_test_specs) |spec| {
        if (std.mem.eql(u8, rel_path, spec.source_path)) return spec.step_name;
    }
    if (std.mem.startsWith(u8, rel_path, "examples/consumer_smoke/")) return "audit";
    return "test";
}

fn identName(alloc: std.mem.Allocator, raw: []const u8) ![]const u8 {
    if (raw.len >= 3 and raw[0] == '@' and raw[1] == '"') {
        return std.zig.string_literal.parseAlloc(alloc, raw[1..]);
    }
    return raw;
}

fn collectZigFiles(
    io: std.Io,
    root_dir: std.Io.Dir,
    alloc: std.mem.Allocator,
    dir_name: []const u8,
    out: *std.ArrayList([]const u8),
) !void {
    var dir = try root_dir.openDir(io, dir_name, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(alloc);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        if (std.mem.indexOf(u8, entry.path, ".zig-cache") != null or
            std.mem.indexOf(u8, entry.path, "zig-out") != null or
            std.mem.indexOf(u8, entry.path, "zig-pkg") != null)
        {
            continue;
        }
        const joined = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir_name, entry.path });
        for (joined) |*ch| {
            if (ch.* == '\\') ch.* = '/';
        }
        try out.append(alloc, joined);
    }
}

fn stringLessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn runMap(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    var files: std.ArrayList([]const u8) = .empty;
    try collectZigFiles(io, root_dir, alloc, "src", &files);
    try collectZigFiles(io, root_dir, alloc, "examples", &files);
    std.mem.sort([]const u8, files.items, {}, stringLessThan);

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buf);
    const w = &stdout.interface;

    try w.print("{s:<44} {s:<14} {s:>8} {s:>8} {s:>8}\n", .{
        "FILE",
        "TARGET",
        "NON-TEST",
        "TEST",
        "TOTAL",
    });

    var sum_non_test: usize = 0;
    var sum_test: usize = 0;
    var sum_total: usize = 0;

    for (files.items) |rel_path| {
        const source = try root_dir.readFileAllocOptions(
            io,
            rel_path,
            alloc,
            .limited(16 * 1024 * 1024),
            .of(u8),
            0,
        );
        var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
        defer tree.deinit(alloc);
        if (tree.errors.len > 0) {
            std.log.err("audit-map: {s} failed Zig AST parse ({d} errors)", .{ rel_path, tree.errors.len });
            return error.ParseFailed;
        }

        const total = countLines(source);
        const line_is_test = try alloc.alloc(bool, total);
        @memset(line_is_test, false);

        for (0..tree.nodes.len) |node_idx_usize| {
            const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(node_idx_usize));
            if (tree.nodeTag(node) != .test_decl) continue;
            const first_tok = tree.firstToken(node);
            const last_tok = tree.lastToken(node);
            const start_line = tree.tokenLocation(0, first_tok).line;
            const end_line = @min(tree.tokenLocation(0, last_tok).line, total -| 1);
            if (start_line < total) {
                @memset(line_is_test[start_line .. end_line + 1], true);
            }
        }

        var test_lines: usize = 0;
        for (line_is_test) |flag| {
            if (flag) test_lines += 1;
        }
        const non_test = total -| test_lines;
        sum_non_test += non_test;
        sum_test += test_lines;
        sum_total += total;

        try w.print("{s:<44} {s:<14} {d:>8} {d:>8} {d:>8}\n", .{
            rel_path,
            targetForFile(rel_path),
            non_test,
            test_lines,
            total,
        });
    }

    try w.print("{s:<44} {s:<14} {d:>8} {d:>8} {d:>8}\n", .{
        "TOTAL",
        "-",
        sum_non_test,
        sum_test,
        sum_total,
    });
    try w.flush();
}

fn checkZeroExternalDeps(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    const source = try root_dir.readFileAllocOptions(
        io,
        "build.zig.zon",
        alloc,
        .limited(1024 * 1024),
        .of(u8),
        0,
    );
    var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zon });
    defer tree.deinit(alloc);
    if (tree.errors.len > 0) {
        std.log.err("audit-boundaries: build.zig.zon failed ZON parse", .{});
        return error.BoundaryViolation;
    }

    const token_tags = tree.tokens.items(.tag);
    const root_expr = tree.nodeData(.root).node;
    var root_buf: [2]std.zig.Ast.Node.Index = undefined;
    const root_struct = tree.fullStructInit(&root_buf, root_expr) orelse {
        std.log.err("audit-boundaries: build.zig.zon root expression is not a struct literal", .{});
        return error.BoundaryViolation;
    };

    for (root_struct.ast.fields) |field_val| {
        const first_tok = tree.firstToken(field_val);
        if (first_tok < 2 or token_tags[first_tok - 1] != .equal) {
            std.log.err("audit-boundaries: build.zig.zon contains unexpected non-named field", .{});
            return error.BoundaryViolation;
        }
        const name_tok = first_tok - 2;
        const field_name = try identName(alloc, tree.tokenSlice(name_tok));
        if (std.mem.eql(u8, field_name, "dependencies")) {
            var dep_buf: [2]std.zig.Ast.Node.Index = undefined;
            if (tree.fullStructInit(&dep_buf, field_val)) |dep_struct| {
                if (dep_struct.ast.fields.len > 0) {
                    std.log.err(
                        "audit-boundaries: build.zig.zon must have zero external dependencies (found {d})",
                        .{dep_struct.ast.fields.len},
                    );
                    return error.BoundaryViolation;
                }
            } else {
                std.log.err("audit-boundaries: build.zig.zon .dependencies is not a struct literal", .{});
                return error.BoundaryViolation;
            }
        }
    }
}

fn containsString(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

fn checkPureModule(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator, rel_path: []const u8) !void {
    const source = try root_dir.readFileAllocOptions(
        io,
        rel_path,
        alloc,
        .limited(16 * 1024 * 1024),
        .of(u8),
        0,
    );
    var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
    defer tree.deinit(alloc);
    if (tree.errors.len > 0) {
        std.log.err("audit-boundaries: {s} failed Zig AST parse", .{rel_path});
        return error.BoundaryViolation;
    }

    const token_tags = tree.tokens.items(.tag);
    const in_test = try alloc.alloc(bool, token_tags.len);
    @memset(in_test, false);
    for (0..tree.nodes.len) |node_idx_usize| {
        const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(node_idx_usize));
        if (tree.nodeTag(node) != .test_decl) continue;
        const first_tok = tree.firstToken(node);
        const last_tok = tree.lastToken(node);
        @memset(in_test[first_tok .. last_tok + 1], true);
    }

    // Collect aliases for `@import("std")` and `<std_alias>.Io` in non-test code.
    var std_aliases: std.ArrayList([]const u8) = .empty;
    var io_aliases: std.ArrayList([]const u8) = .empty;
    try std_aliases.append(alloc, "std");

    var tok: usize = 0;
    while (tok + 6 < token_tags.len) : (tok += 1) {
        if (in_test[tok]) continue;
        // Pattern: const <alias> = @import("std")
        if ((token_tags[tok] == .keyword_const or token_tags[tok] == .keyword_var) and
            token_tags[tok + 1] == .identifier and
            token_tags[tok + 2] == .equal and
            token_tags[tok + 3] == .builtin and
            token_tags[tok + 4] == .l_paren and
            token_tags[tok + 5] == .string_literal and
            token_tags[tok + 6] == .r_paren and
            std.mem.eql(u8, tree.tokenSlice(@intCast(tok + 3)), "@import") and
            std.mem.eql(u8, tree.tokenSlice(@intCast(tok + 5)), "\"std\""))
        {
            const alias = try identName(alloc, tree.tokenSlice(@intCast(tok + 1)));
            if (!containsString(std_aliases.items, alias)) {
                try std_aliases.append(alloc, alias);
            }
        }
    }

    tok = 0;
    while (tok + 5 < token_tags.len) : (tok += 1) {
        if (in_test[tok]) continue;
        // Pattern: const <alias> = <std_alias>.Io
        if ((token_tags[tok] == .keyword_const or token_tags[tok] == .keyword_var) and
            token_tags[tok + 1] == .identifier and
            token_tags[tok + 2] == .equal and
            token_tags[tok + 3] == .identifier and
            token_tags[tok + 4] == .period and
            token_tags[tok + 5] == .identifier)
        {
            const lhs = try identName(alloc, tree.tokenSlice(@intCast(tok + 3)));
            const rhs = try identName(alloc, tree.tokenSlice(@intCast(tok + 5)));
            if (containsString(std_aliases.items, lhs) and std.mem.eql(u8, rhs, "Io")) {
                const alias = try identName(alloc, tree.tokenSlice(@intCast(tok + 1)));
                if (!containsString(io_aliases.items, alias)) {
                    try io_aliases.append(alloc, alias);
                }
            }
        }
    }

    const forbidden_std_members = [_][]const u8{
        "process",
        "posix",
        "os",
        "time",
        "Thread",
        "fs",
    };

    tok = 0;
    while (tok + 2 < token_tags.len) : (tok += 1) {
        if (in_test[tok]) continue;

        // Direct `@import("std").<member>` check.
        if (tok + 5 < token_tags.len and
            token_tags[tok] == .builtin and
            token_tags[tok + 1] == .l_paren and
            token_tags[tok + 2] == .string_literal and
            token_tags[tok + 3] == .r_paren and
            token_tags[tok + 4] == .period and
            token_tags[tok + 5] == .identifier and
            std.mem.eql(u8, tree.tokenSlice(@intCast(tok)), "@import") and
            std.mem.eql(u8, tree.tokenSlice(@intCast(tok + 2)), "\"std\""))
        {
            const member = try identName(alloc, tree.tokenSlice(@intCast(tok + 5)));
            if (containsString(&forbidden_std_members, member)) {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err(
                    "audit-boundaries: pure module {s}:{d} references forbidden OS/clock primitive '@import(\"std\").{s}' (keep sealed in src/env.zig or src/diff.zig)",
                    .{ rel_path, loc.line + 1, member },
                );
                return error.BoundaryViolation;
            }
            if (std.mem.eql(u8, member, "Io") and
                tok + 7 < token_tags.len and
                token_tags[tok + 6] == .period and
                token_tags[tok + 7] == .identifier and
                std.mem.eql(u8, try identName(alloc, tree.tokenSlice(@intCast(tok + 7))), "Threaded"))
            {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err(
                    "audit-boundaries: pure module {s}:{d} references forbidden OS I/O primitive '@import(\"std\").Io.Threaded'",
                    .{ rel_path, loc.line + 1 },
                );
                return error.BoundaryViolation;
            }
        }

        if (token_tags[tok] != .identifier or token_tags[tok + 1] != .period or token_tags[tok + 2] != .identifier) {
            continue;
        }
        if (tok > 0 and token_tags[tok - 1] == .period) continue;

        const base = try identName(alloc, tree.tokenSlice(@intCast(tok)));
        const member = try identName(alloc, tree.tokenSlice(@intCast(tok + 2)));

        if (containsString(std_aliases.items, base)) {
            if (containsString(&forbidden_std_members, member)) {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err(
                    "audit-boundaries: pure module {s}:{d} references forbidden OS/clock primitive '{s}.{s}' (keep sealed in src/env.zig or src/diff.zig)",
                    .{ rel_path, loc.line + 1, base, member },
                );
                return error.BoundaryViolation;
            }
            if (std.mem.eql(u8, member, "Io") and
                tok + 4 < token_tags.len and
                token_tags[tok + 3] == .period and
                token_tags[tok + 4] == .identifier and
                std.mem.eql(u8, try identName(alloc, tree.tokenSlice(@intCast(tok + 4))), "Threaded"))
            {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err(
                    "audit-boundaries: pure module {s}:{d} references forbidden OS I/O primitive '{s}.Io.Threaded' (keep sealed in src/env.zig or src/diff.zig)",
                    .{ rel_path, loc.line + 1, base },
                );
                return error.BoundaryViolation;
            }
        }

        if (containsString(io_aliases.items, base) and std.mem.eql(u8, member, "Threaded")) {
            const loc = tree.tokenLocation(0, @intCast(tok));
            std.log.err(
                "audit-boundaries: pure module {s}:{d} references forbidden OS I/O primitive '{s}.Threaded' (keep sealed in src/env.zig or src/diff.zig)",
                .{ rel_path, loc.line + 1, base },
            );
            return error.BoundaryViolation;
        }
    }
}

fn runBoundaries(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    try checkZeroExternalDeps(io, root_dir, alloc);

    var src_files: std.ArrayList([]const u8) = .empty;
    try collectZigFiles(io, root_dir, alloc, "src", &src_files);
    std.mem.sort([]const u8, src_files.items, {}, stringLessThan);

    for (src_files.items) |rel_path| {
        if (isSealedOsModule(rel_path)) continue;
        try checkPureModule(io, root_dir, alloc, rel_path);
    }
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const alloc = arena.allocator();

    var args = try init.minimal.args.iterateAllocator(alloc);
    _ = args.next();
    const mode = args.next() orelse {
        std.log.err("usage: audit_tool <map|boundaries> <repo-root>", .{});
        return error.InvalidArguments;
    };
    const root_path = args.next() orelse ".";

    var root_dir = try std.Io.Dir.cwd().openDir(init.io, root_path, .{});
    defer root_dir.close(init.io);

    if (std.mem.eql(u8, mode, "map")) {
        try runMap(init.io, root_dir, alloc);
    } else if (std.mem.eql(u8, mode, "boundaries")) {
        try runBoundaries(init.io, root_dir, alloc);
    } else {
        std.log.err("unknown audit_tool mode: '{s}'", .{mode});
        return error.InvalidArguments;
    }
}
