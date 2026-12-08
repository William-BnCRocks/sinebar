const builtin = @import("builtin");
const std = @import("std");

const ModuleTargetSpec = struct {
    step_name: []const u8,
    source_path: []const u8,
};

const module_test_specs = [_]ModuleTargetSpec{
    .{ .step_name = "test-env", .source_path = "src/env.zig" },
    .{ .step_name = "test-fault-stream", .source_path = "src/fault_stream.zig" },
    .{ .step_name = "test-sim-io", .source_path = "src/sim_io.zig" },
    .{ .step_name = "test-poisons", .source_path = "src/poisons.zig" },
    .{ .step_name = "test-hash", .source_path = "src/hash.zig" },
    .{ .step_name = "test-trace", .source_path = "src/trace.zig" },
    .{ .step_name = "test-bfs", .source_path = "src/bfs.zig" },
    .{ .step_name = "test-shrink", .source_path = "src/shrink.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow.zig" },
    .{ .step_name = "test-diff", .source_path = "src/diff.zig" },
    .{ .step_name = "test-sbpp", .source_path = "src/sbpp.zig" },
    .{ .step_name = "test-conformance", .source_path = "src/conformance.zig" },
    .{ .step_name = "test-contract", .source_path = "src/contract.zig" },
};

const sealed_os_modules = [_][]const u8{
    "src/sim_io.zig",
    "src/sbpp.zig",
};

// Pure modules that only check `builtin.is_test` for default test allocator selection.
const builtin_allowed_modules = [_][]const u8{
    "src/env.zig",
    "src/shadow.zig",
};

const forbidden_os_io_members = [_][]const u8{
    "Threaded",
    "Evented",
    "Clock",
    "Dir",
    "File",
    "Timestamp",
    "net",
};

const CollectedFile = struct {
    fs_path: []const u8,
    display_path: []const u8,
};

fn containsString(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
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

fn targetForFile(display_path: []const u8) []const u8 {
    for (module_test_specs) |spec| {
        if (std.mem.eql(u8, display_path, spec.source_path)) return spec.step_name;
    }
    if (std.mem.startsWith(u8, display_path, "examples/consumer_smoke/")) return "audit";
    return "test";
}

fn identName(alloc: std.mem.Allocator, raw: []const u8) ![]const u8 {
    if (raw.len >= 3 and raw[0] == '@' and raw[1] == '"') {
        return std.zig.string_literal.parseAlloc(alloc, raw[1..]);
    }
    return raw;
}

fn hasIgnoredPathComponent(rel_path: []const u8) bool {
    var it = std.mem.splitAny(u8, rel_path, if (builtin.os.tag == .windows) "/\\" else "/");
    while (it.next()) |comp| {
        if (std.mem.eql(u8, comp, ".zig-cache") or
            std.mem.eql(u8, comp, "zig-out") or
            std.mem.eql(u8, comp, "zig-pkg"))
        {
            return true;
        }
    }
    return false;
}

fn collectZigFiles(
    io: std.Io,
    root_dir: std.Io.Dir,
    alloc: std.mem.Allocator,
    dir_name: []const u8,
    out: *std.ArrayList(CollectedFile),
) !void {
    var dir = try root_dir.openDir(io, dir_name, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(alloc);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (hasIgnoredPathComponent(entry.path)) continue;
        if (entry.kind != .file and entry.kind != .sym_link) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

        const fs_path = try std.fmt.allocPrint(alloc, "{s}{c}{s}", .{ dir_name, std.fs.path.sep, entry.path });
        const display_path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir_name, entry.path });
        if (builtin.os.tag == .windows) {
            for (display_path) |*ch| {
                if (ch.* == '\\') ch.* = '/';
            }
        }
        try out.append(alloc, .{
            .fs_path = fs_path,
            .display_path = display_path,
        });
    }
}

fn fileLessThan(_: void, a: CollectedFile, b: CollectedFile) bool {
    const ord = std.mem.order(u8, a.display_path, b.display_path);
    if (ord != .eq) return ord == .lt;
    return std.mem.order(u8, a.fs_path, b.fs_path) == .lt;
}

fn runMap(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    var files: std.ArrayList(CollectedFile) = .empty;
    try collectZigFiles(io, root_dir, alloc, "src", &files);
    try collectZigFiles(io, root_dir, alloc, "examples", &files);
    std.mem.sort(CollectedFile, files.items, {}, fileLessThan);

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

    for (files.items) |file| {
        const source = try root_dir.readFileAllocOptions(
            io,
            file.fs_path,
            alloc,
            .limited(16 * 1024 * 1024),
            .of(u8),
            0,
        );
        var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
        defer tree.deinit(alloc);
        if (tree.errors.len > 0) {
            std.log.err("audit-map: {s} failed Zig AST parse ({d} errors)", .{ file.display_path, tree.errors.len });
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
            file.display_path,
            targetForFile(file.display_path),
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

fn containsWordIgnoreCase(haystack: []const u8, word: []const u8) bool {
    if (haystack.len < word.len) return false;
    var i: usize = 0;
    while (i + word.len <= haystack.len) : (i += 1) {
        if (!std.ascii.eqlIgnoreCase(haystack[i .. i + word.len], word)) continue;
        const left_ok = i == 0 or (!std.ascii.isAlphanumeric(haystack[i - 1]) and haystack[i - 1] != '_');
        const right_ok = i + word.len == haystack.len or (!std.ascii.isAlphanumeric(haystack[i + word.len]) and haystack[i + word.len] != '_');
        if (left_ok and right_ok) return true;
    }
    return false;
}

/// Layer 3 zero-inference token ratchet (non-semantic hygiene only; semantic OS/I/O
/// sealing is enforced by the compiler via `zig build check-pure-freestanding`).
fn checkHygieneRatchet(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator, file: CollectedFile) !void {
    const source = try root_dir.readFileAllocOptions(
        io,
        file.fs_path,
        alloc,
        .limited(16 * 1024 * 1024),
        .of(u8),
        0,
    );
    var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
    defer tree.deinit(alloc);
    if (tree.errors.len > 0) {
        std.log.err("audit-boundaries: {s} failed Zig AST parse", .{file.display_path});
        return error.BoundaryViolation;
    }

    // 1. Workaround comment ratchet across all src/ modules.
    var line_no: usize = 1;
    var line_it = std.mem.splitScalar(u8, source, '\n');
    while (line_it.next()) |line| : (line_no += 1) {
        const trimmed = std.mem.trimStart(u8, line, " \t");
        if (!std.mem.startsWith(u8, trimmed, "//") or std.mem.startsWith(u8, trimmed, "///") or std.mem.startsWith(u8, trimmed, "//!")) continue;
        if (containsWordIgnoreCase(trimmed[2..], "hack") or containsWordIgnoreCase(trimmed[2..], "temporary")) {
            std.log.err("audit-boundaries: {s}:{d} contains workaround comment marker", .{ file.display_path, line_no });
            return error.BoundaryViolation;
        }
    }

    if (containsString(&sealed_os_modules, file.display_path)) return;

    const tags = tree.tokens.items(.tag);
    const in_test = try alloc.alloc(bool, tags.len);
    @memset(in_test, false);
    for (0..tree.nodes.len) |idx| {
        const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(idx));
        if (tree.nodeTag(node) != .test_decl) continue;
        @memset(in_test[tree.firstToken(node) .. tree.lastToken(node) + 1], true);
    }

    const allow_builtin = containsString(&builtin_allowed_modules, file.display_path);
    for (0..tags.len) |tok| {
        if (in_test[tok]) continue;
        const slice = tree.tokenSlice(@intCast(tok));
        if (tags[tok] == .builtin and (std.mem.eql(u8, slice, "@cImport") or std.mem.eql(u8, slice, "@extern"))) {
            const loc = tree.tokenLocation(0, @intCast(tok));
            std.log.err("audit-boundaries: pure module {s}:{d} uses forbidden '{s}'", .{ file.display_path, loc.line + 1, slice });
            return error.BoundaryViolation;
        }
        if (tags[tok] == .keyword_extern and tok + 1 < tags.len and switch (tags[tok + 1]) {
            .keyword_fn, .keyword_var, .keyword_const, .keyword_threadlocal, .string_literal => true,
            else => false,
        }) {
            const loc = tree.tokenLocation(0, @intCast(tok));
            std.log.err("audit-boundaries: pure module {s}:{d} declares forbidden extern linkage", .{ file.display_path, loc.line + 1 });
            return error.BoundaryViolation;
        }
        if (!allow_builtin and tok + 2 < tags.len and tags[tok] == .builtin and
            tags[tok + 1] == .l_paren and tags[tok + 2] == .string_literal and
            std.mem.eql(u8, slice, "@import"))
        {
            const import_target = std.zig.string_literal.parseAlloc(alloc, tree.tokenSlice(@intCast(tok + 2))) catch "";
            if (std.mem.eql(u8, import_target, "builtin")) {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err("audit-boundaries: pure module {s}:{d} imports 'builtin' outside sealed modules", .{ file.display_path, loc.line + 1 });
                return error.BoundaryViolation;
            }
        }
        if ((tok == 0 or tags[tok - 1] != .period) and tok + 4 < tags.len and
            tags[tok] == .identifier and tags[tok + 1] == .period and
            tags[tok + 2] == .identifier and tags[tok + 3] == .period and tags[tok + 4] == .identifier and
            std.mem.eql(u8, try identName(alloc, slice), "std") and
            std.mem.eql(u8, try identName(alloc, tree.tokenSlice(@intCast(tok + 2))), "Io"))
        {
            const io_member = try identName(alloc, tree.tokenSlice(@intCast(tok + 4)));
            if (containsString(&forbidden_os_io_members, io_member)) {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err("audit-boundaries: pure module {s}:{d} references forbidden 'std.Io.{s}'", .{ file.display_path, loc.line + 1, io_member });
                return error.BoundaryViolation;
            }
        }
    }
}

fn runBoundaries(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    try checkZeroExternalDeps(io, root_dir, alloc);

    var src_files: std.ArrayList(CollectedFile) = .empty;
    try collectZigFiles(io, root_dir, alloc, "src", &src_files);
    std.mem.sort(CollectedFile, src_files.items, {}, fileLessThan);

    for (src_files.items) |file| {
        try checkHygieneRatchet(io, root_dir, alloc, file);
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
