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
    .{ .step_name = "test-crash-oracle", .source_path = "src/crash_oracle.zig" },
    .{ .step_name = "test-sim-net", .source_path = "src/sim_net.zig" },
    .{ .step_name = "test-poisons", .source_path = "src/poisons.zig" },
    .{ .step_name = "test-hash", .source_path = "src/hash.zig" },
    .{ .step_name = "test-trace", .source_path = "src/trace.zig" },
    .{ .step_name = "test-bfs", .source_path = "src/bfs.zig" },
    .{ .step_name = "test-bfs", .source_path = "src/bfs_tests.zig" },
    .{ .step_name = "test-shrink", .source_path = "src/shrink.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow_detail.zig" },
    .{ .step_name = "test-shadow-harness", .source_path = "src/shadow_harness.zig" },
    .{ .step_name = "test-shadow-harness", .source_path = "src/shadow_harness_tests.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow_sensitivity.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow_tests.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow_diag_tests.zig" },
    .{ .step_name = "test-diff", .source_path = "src/diff.zig" },
    .{ .step_name = "test-sbpp", .source_path = "src/sbpp.zig" },
    .{ .step_name = "test-sbpp", .source_path = "src/sbpp_wire.zig" },
    .{ .step_name = "test-conformance", .source_path = "src/conformance.zig" },
    .{ .step_name = "test-contract", .source_path = "src/contract.zig" },
    .{ .step_name = "test-scenario", .source_path = "src/replay.zig" },
    .{ .step_name = "test-scenario", .source_path = "src/scenario.zig" },
    .{ .step_name = "test-scenario", .source_path = "src/scenario_tests.zig" },
};

const sealed_os_modules = [_][]const u8{
    "src/sim_io.zig",
    "src/sbpp.zig",
};

const pure_freestanding_exempt_modules = [_][]const u8{
    "src/env.zig",
    "src/diff.zig",
    "src/root.zig",
};

const registered_test_only_modules = [_][]const u8{
    "src/bfs_tests.zig",
    "src/shadow_tests.zig",
    "src/shadow_diag_tests.zig",
    "src/shadow_harness_tests.zig",
    "src/scenario_tests.zig",
};

const builtin_allowed_modules = [_][]const u8{
    "src/env.zig",
    "src/shadow.zig",
    "src/shadow_harness.zig",
};

const forbidden_std_members = [_][]const u8{
    "process",
    "posix",
    "os",
    "Thread",
    "fs",
    "c",
};

const allowed_pure_io_members = [_][]const u8{
    "Writer",
    "Reader",
    "Limit",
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

fn isPureFreestandingExempt(display_path: []const u8) bool {
    if (containsString(&sealed_os_modules, display_path)) return true;
    if (containsString(&pure_freestanding_exempt_modules, display_path)) return true;
    if (containsString(&registered_test_only_modules, display_path)) return true;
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
    try collectZigFiles(io, root_dir, alloc, "tools", &files);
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

fn extractPureFreestandingPaths(
    alloc: std.mem.Allocator,
    source: [:0]const u8,
    log_errors: bool,
) ![][]const u8 {
    var tree = try std.zig.Ast.parse(alloc, source, .{ .mode = .zig });
    defer tree.deinit(alloc);
    if (tree.errors.len > 0) {
        if (log_errors) {
            std.log.err("audit-boundaries: build.zig failed Zig AST parse", .{});
        }
        return error.BoundaryViolation;
    }

    var scratch = std.heap.ArenaAllocator.init(alloc);
    defer scratch.deinit();
    const scratch_alloc = scratch.allocator();

    const token_tags = tree.tokens.items(.tag);
    var found_decl = false;
    var paths: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (paths.items) |p| alloc.free(p);
        paths.deinit(alloc);
    }

    for (0..tree.nodes.len) |idx| {
        const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(idx));
        const var_decl = tree.fullVarDecl(node) orelse continue;
        const name_tok = var_decl.ast.mut_token + 1;
        if (name_tok >= token_tags.len or token_tags[name_tok] != .identifier) continue;
        const decl_name = try identName(scratch_alloc, tree.tokenSlice(name_tok));
        if (!std.mem.eql(u8, decl_name, "pure_freestanding_paths")) continue;

        if (found_decl) {
            if (log_errors) {
                std.log.err("audit-boundaries: duplicate pure_freestanding_paths declaration in build.zig", .{});
            }
            return error.BoundaryViolation;
        }
        found_decl = true;

        const init_node = var_decl.ast.init_node.unwrap() orelse {
            if (log_errors) {
                std.log.err("audit-boundaries: pure_freestanding_paths in build.zig has no initializer", .{});
            }
            return error.BoundaryViolation;
        };
        var arr_buf: [2]std.zig.Ast.Node.Index = undefined;
        const arr_init = tree.fullArrayInit(&arr_buf, init_node) orelse {
            if (log_errors) {
                std.log.err("audit-boundaries: pure_freestanding_paths in build.zig is not an array initializer", .{});
            }
            return error.BoundaryViolation;
        };

        for (arr_init.ast.elements) |elem_node| {
            var struct_buf: [2]std.zig.Ast.Node.Index = undefined;
            const struct_init = tree.fullStructInit(&struct_buf, elem_node) orelse {
                if (log_errors) {
                    std.log.err("audit-boundaries: pure_freestanding_paths entry in build.zig is not a struct initializer", .{});
                }
                return error.BoundaryViolation;
            };

            var found_path = false;
            for (struct_init.ast.fields) |field_val| {
                const first_tok = tree.firstToken(field_val);
                if (first_tok < 2 or token_tags[first_tok - 1] != .equal) {
                    if (log_errors) {
                        std.log.err("audit-boundaries: pure_freestanding_paths entry contains non-named field", .{});
                    }
                    return error.BoundaryViolation;
                }
                const field_name = try identName(scratch_alloc, tree.tokenSlice(first_tok - 2));
                if (!std.mem.eql(u8, field_name, "path")) continue;

                if (tree.nodeTag(field_val) != .string_literal) {
                    if (log_errors) {
                        std.log.err("audit-boundaries: pure_freestanding_paths .path field is not a string literal", .{});
                    }
                    return error.BoundaryViolation;
                }
                const parsed_path = try std.zig.string_literal.parseAlloc(
                    alloc,
                    tree.tokenSlice(tree.nodeMainToken(field_val)),
                );
                errdefer alloc.free(parsed_path);
                try paths.append(alloc, parsed_path);
                found_path = true;
                break;
            }
            if (!found_path) {
                if (log_errors) {
                    std.log.err("audit-boundaries: pure_freestanding_paths entry is missing .path field", .{});
                }
                return error.BoundaryViolation;
            }
        }
    }

    if (!found_decl) {
        if (log_errors) {
            std.log.err("audit-boundaries: build.zig is missing pure_freestanding_paths", .{});
        }
        return error.BoundaryViolation;
    }
    return paths.toOwnedSlice(alloc);
}

fn checkPureFreestandingRatchet(
    freestanding_paths: []const []const u8,
    src_display_paths: []const []const u8,
    log_errors: bool,
) !void {
    for (src_display_paths) |display_path| {
        if (isPureFreestandingExempt(display_path)) continue;
        if (!containsString(freestanding_paths, display_path)) {
            if (log_errors) {
                std.log.err(
                    "audit-boundaries: pure module {s} is missing from pure_freestanding_paths in build.zig",
                    .{display_path},
                );
            }
            return error.BoundaryViolation;
        }
    }
}

fn checkStdMemberChain(
    tree: *const std.zig.Ast,
    alloc: std.mem.Allocator,
    tags: []const std.zig.Token.Tag,
    dot_tok: usize,
    display_path: []const u8,
) !void {
    if (dot_tok + 1 >= tags.len or tags[dot_tok] != .period or tags[dot_tok + 1] != .identifier) return;
    const member = try identName(alloc, tree.tokenSlice(@intCast(dot_tok + 1)));
    if (containsString(&forbidden_std_members, member)) {
        const loc = tree.tokenLocation(0, @intCast(dot_tok + 1));
        std.log.err("audit-boundaries: pure module {s}:{d} references forbidden 'std.{s}'", .{ display_path, loc.line + 1, member });
        return error.BoundaryViolation;
    }
    if (std.mem.eql(u8, member, "Io")) {
        if (dot_tok + 3 < tags.len and tags[dot_tok + 2] == .period and tags[dot_tok + 3] == .identifier) {
            const io_member = try identName(alloc, tree.tokenSlice(@intCast(dot_tok + 3)));
            if (containsString(&allowed_pure_io_members, io_member)) return;
            const loc = tree.tokenLocation(0, @intCast(dot_tok + 3));
            std.log.err("audit-boundaries: pure module {s}:{d} references forbidden 'std.Io.{s}'", .{ display_path, loc.line + 1, io_member });
            return error.BoundaryViolation;
        }
        const loc = tree.tokenLocation(0, @intCast(dot_tok + 1));
        std.log.err("audit-boundaries: pure module {s}:{d} references bare 'std.Io' outside Writer/Reader/Limit", .{ display_path, loc.line + 1 });
        return error.BoundaryViolation;
    }
}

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

    const tags = tree.tokens.items(.tag);

    if (containsString(&sealed_os_modules, file.display_path)) return;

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
        if (tok + 2 < tags.len and tags[tok] == .builtin and
            tags[tok + 1] == .l_paren and tags[tok + 2] == .string_literal and
            std.mem.eql(u8, slice, "@import"))
        {
            const import_target = try std.zig.string_literal.parseAlloc(alloc, tree.tokenSlice(@intCast(tok + 2)));
            if (!allow_builtin and std.mem.eql(u8, import_target, "builtin")) {
                const loc = tree.tokenLocation(0, @intCast(tok));
                std.log.err("audit-boundaries: pure module {s}:{d} imports 'builtin' outside sealed modules", .{ file.display_path, loc.line + 1 });
                return error.BoundaryViolation;
            }
            if (std.mem.eql(u8, import_target, "std")) {
                var rp = tok + 3;
                if (rp < tags.len and tags[rp] == .comma) rp += 1;
                if (rp < tags.len and tags[rp] == .r_paren) {
                    try checkStdMemberChain(&tree, alloc, tags, rp + 1, file.display_path);
                }
            }
        }
        if ((tok == 0 or tags[tok - 1] != .period) and tags[tok] == .identifier and
            std.mem.eql(u8, try identName(alloc, slice), "std"))
        {
            try checkStdMemberChain(&tree, alloc, tags, tok + 1, file.display_path);
        }
    }
}

fn runBoundaries(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    try checkZeroExternalDeps(io, root_dir, alloc);

    const build_source = try root_dir.readFileAllocOptions(
        io,
        "build.zig",
        alloc,
        .limited(4 * 1024 * 1024),
        .of(u8),
        0,
    );
    const freestanding_paths = try extractPureFreestandingPaths(alloc, build_source, true);

    var src_files: std.ArrayList(CollectedFile) = .empty;
    try collectZigFiles(io, root_dir, alloc, "src", &src_files);
    std.mem.sort(CollectedFile, src_files.items, {}, fileLessThan);

    var src_display_paths: std.ArrayList([]const u8) = .empty;
    for (src_files.items) |file| {
        try src_display_paths.append(alloc, file.display_path);
        try checkHygieneRatchet(io, root_dir, alloc, file);
    }

    try checkPureFreestandingRatchet(freestanding_paths, src_display_paths.items, true);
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

test "extractPureFreestandingPaths parses path strings from build.zig source" {
    const build_snippet: [:0]const u8 =
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    _ = b;
        \\    const pure_freestanding_paths = [_]struct { name: []const u8, path: []const u8, needs_opts: bool }{
        \\        .{ .name = "hash", .path = "src/hash.zig", .needs_opts = false },
        \\        .{ .name = "trace", .path = "src/trace.zig", .needs_opts = false },
        \\        .{ .name = "shadow", .path = "src/shadow.zig", .needs_opts = true },
        \\    };
        \\    _ = pure_freestanding_paths;
        \\}
    ;

    const alloc = std.testing.allocator;
    const paths = try extractPureFreestandingPaths(alloc, build_snippet, false);
    defer {
        for (paths) |p| alloc.free(p);
        alloc.free(paths);
    }

    try std.testing.expectEqual(@as(usize, 3), paths.len);
    try std.testing.expectEqualStrings("src/hash.zig", paths[0]);
    try std.testing.expectEqualStrings("src/trace.zig", paths[1]);
    try std.testing.expectEqualStrings("src/shadow.zig", paths[2]);
}

test "extractPureFreestandingPaths rejects missing or malformed declarations" {
    const alloc = std.testing.allocator;

    const missing_decl: [:0]const u8 =
        \\pub fn build() void {}
    ;
    try std.testing.expectError(
        error.BoundaryViolation,
        extractPureFreestandingPaths(alloc, missing_decl, false),
    );

    const non_literal_path: [:0]const u8 =
        \\pub fn build() void {
        \\    const p = "src/hash.zig";
        \\    const pure_freestanding_paths = [_]struct { name: []const u8, path: []const u8 }{
        \\        .{ .name = "hash", .path = p },
        \\    };
        \\    _ = pure_freestanding_paths;
        \\}
    ;
    try std.testing.expectError(
        error.BoundaryViolation,
        extractPureFreestandingPaths(alloc, non_literal_path, false),
    );

    const duplicate_decl: [:0]const u8 =
        \\pub fn build() void {
        \\    {
        \\        const pure_freestanding_paths = [_]struct { name: []const u8, path: []const u8 }{
        \\            .{ .name = "hash", .path = "src/hash.zig" },
        \\        };
        \\        _ = pure_freestanding_paths;
        \\    }
        \\    {
        \\        const pure_freestanding_paths = [_]struct { name: []const u8, path: []const u8 }{
        \\            .{ .name = "trace", .path = "src/trace.zig" },
        \\        };
        \\        _ = pure_freestanding_paths;
        \\    }
        \\}
    ;
    try std.testing.expectError(
        error.BoundaryViolation,
        extractPureFreestandingPaths(alloc, duplicate_decl, false),
    );

    const missing_path_field: [:0]const u8 =
        \\pub fn build() void {
        \\    const pure_freestanding_paths = [_]struct { name: []const u8 }{
        \\        .{ .name = "hash" },
        \\    };
        \\    _ = pure_freestanding_paths;
        \\}
    ;
    try std.testing.expectError(
        error.BoundaryViolation,
        extractPureFreestandingPaths(alloc, missing_path_field, false),
    );

    const non_struct_elem: [:0]const u8 =
        \\pub fn build() void {
        \\    const pure_freestanding_paths = [_][]const u8{
        \\        "src/hash.zig",
        \\    };
        \\    _ = pure_freestanding_paths;
        \\}
    ;
    try std.testing.expectError(
        error.BoundaryViolation,
        extractPureFreestandingPaths(alloc, non_struct_elem, false),
    );

    const non_array_init: [:0]const u8 =
        \\pub fn build() void {
        \\    const pure_freestanding_paths = 42;
        \\    _ = pure_freestanding_paths;
        \\}
    ;
    try std.testing.expectError(
        error.BoundaryViolation,
        extractPureFreestandingPaths(alloc, non_array_init, false),
    );
}

test "checkPureFreestandingRatchet allows exempt files and rejects missing pure modules" {
    const freestanding_paths = [_][]const u8{
        "src/hash.zig",
        "src/trace.zig",
    };

    const valid_src_files = [_][]const u8{
        "src/bfs_tests.zig",
        "src/diff.zig",
        "src/env.zig",
        "src/hash.zig",
        "src/root.zig",
        "src/sbpp.zig",
        "src/shadow_diag_tests.zig",
        "src/shadow_tests.zig",
        "src/sim_io.zig",
        "src/trace.zig",
    };
    try checkPureFreestandingRatchet(&freestanding_paths, &valid_src_files, false);

    const missing_pure_src_files = [_][]const u8{
        "src/hash.zig",
        "src/new_pure.zig",
        "src/root.zig",
        "src/trace.zig",
    };
    try std.testing.expectError(
        error.BoundaryViolation,
        checkPureFreestandingRatchet(&freestanding_paths, &missing_pure_src_files, false),
    );

    const unregistered_test_src_files = [_][]const u8{
        "src/hash.zig",
        "src/root.zig",
        "src/trace.zig",
        "src/unregistered_tests.zig",
    };
    try std.testing.expectError(
        error.BoundaryViolation,
        checkPureFreestandingRatchet(&freestanding_paths, &unregistered_test_src_files, false),
    );
}

test "targetForFile maps split submodules, tools, and consumer smoke" {
    try std.testing.expectEqualStrings("test-sbpp", targetForFile("src/sbpp_wire.zig"));
    try std.testing.expectEqualStrings("test-shadow", targetForFile("src/shadow_detail.zig"));
    try std.testing.expectEqualStrings("test-shadow", targetForFile("src/shadow_sensitivity.zig"));
    try std.testing.expectEqualStrings("test", targetForFile("tools/audit_tool.zig"));
    try std.testing.expectEqualStrings("test", targetForFile("tools/no_comments_tool.zig"));
    try std.testing.expectEqualStrings("audit", targetForFile("examples/consumer_smoke/src/root.zig"));
}
