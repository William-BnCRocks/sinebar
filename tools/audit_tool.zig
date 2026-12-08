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

const CollectedFile = struct {
    fs_path: []const u8,
    display_path: []const u8,
};

fn isSealedOsModule(display_path: []const u8) bool {
    for (sealed_os_modules) |allowed| {
        if (std.mem.eql(u8, display_path, allowed)) return true;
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

fn containsString(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

const AliasKind = enum {
    std_root,
    std_io,
    other,
};

const ScopedAlias = struct {
    depth: usize,
    name: []const u8,
    kind: AliasKind,
};

fn lookupAlias(aliases: []const ScopedAlias, name: []const u8) ?AliasKind {
    var i: usize = aliases.len;
    while (i > 0) {
        i -= 1;
        if (std.mem.eql(u8, aliases[i].name, name)) return aliases[i].kind;
    }
    return null;
}

const forbidden_std_members = [_][]const u8{
    "process",
    "posix",
    "os",
    "Thread",
    "fs",
    "c",
};

const forbidden_io_members = [_][]const u8{
    "Threaded",
    "Evented",
    "Clock",
    "Dir",
    "File",
    "Timestamp",
    "net",
};

fn classifyInitExpr(
    tree: *const std.zig.Ast,
    alloc: std.mem.Allocator,
    aliases: []const ScopedAlias,
    node: std.zig.Ast.Node.Index,
) !AliasKind {
    const tag = tree.nodeTag(node);
    switch (tag) {
        .grouped_expression => {
            const inner = tree.nodeData(node).node_and_token[0];
            return classifyInitExpr(tree, alloc, aliases, inner);
        },
        .builtin_call_two, .builtin_call_two_comma, .builtin_call, .builtin_call_comma => {
            var buf: [2]std.zig.Ast.Node.Index = undefined;
            const params = tree.builtinCallParams(&buf, node) orelse return .other;
            const builtin_tok = tree.nodeMainToken(node);
            if (params.len == 1 and
                std.mem.eql(u8, tree.tokenSlice(builtin_tok), "@import") and
                tree.nodeTag(params[0]) == .string_literal and
                std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(params[0])), "\"std\""))
            {
                return .std_root;
            }
            return .other;
        },
        .identifier => {
            const name = try identName(alloc, tree.tokenSlice(tree.nodeMainToken(node)));
            return lookupAlias(aliases, name) orelse .other;
        },
        .field_access => {
            const lhs, const field_tok = tree.nodeData(node).node_and_token;
            const lhs_kind = try classifyInitExpr(tree, alloc, aliases, lhs);
            if (lhs_kind == .std_root) {
                const field_name = try identName(alloc, tree.tokenSlice(field_tok));
                if (std.mem.eql(u8, field_name, "Io")) return .std_io;
            }
            return .other;
        },
        .if_simple, .@"if" => {
            const full_if = tree.fullIf(node) orelse return .other;
            var cond_node = full_if.ast.cond_expr;
            while (tree.nodeTag(cond_node) == .grouped_expression) {
                cond_node = tree.nodeData(cond_node).node_and_token[0];
            }
            if (tree.nodeTag(cond_node) == .identifier) {
                const cond_name = tree.tokenSlice(tree.nodeMainToken(cond_node));
                if (std.mem.eql(u8, cond_name, "true")) {
                    return classifyInitExpr(tree, alloc, aliases, full_if.ast.then_expr);
                }
                if (std.mem.eql(u8, cond_name, "false")) {
                    if (full_if.ast.else_expr.unwrap()) |else_node| {
                        return classifyInitExpr(tree, alloc, aliases, else_node);
                    }
                    return .other;
                }
            }
            const then_kind = try classifyInitExpr(tree, alloc, aliases, full_if.ast.then_expr);
            if (then_kind != .other) return then_kind;
            if (full_if.ast.else_expr.unwrap()) |else_node| {
                return classifyInitExpr(tree, alloc, aliases, else_node);
            }
            return .other;
        },
        else => return .other,
    }
}

fn resolveContainerDecls(
    tree: *const std.zig.Ast,
    alloc: std.mem.Allocator,
    token_tags: []const std.zig.Token.Tag,
    aliases: *std.ArrayList(ScopedAlias),
    decls: []const std.zig.Ast.Node.Index,
    depth: usize,
) !void {
    const max_passes = decls.len + 1;
    var pass: usize = 0;
    var changed = true;
    while (changed and pass < max_passes) : (pass += 1) {
        changed = false;
        for (decls) |decl| {
            const vd = tree.fullVarDecl(decl) orelse continue;
            const name_tok = vd.ast.mut_token + 1;
            if (name_tok >= token_tags.len or token_tags[name_tok] != .identifier) continue;
            const bound_name = try identName(alloc, tree.tokenSlice(name_tok));
            const kind: AliasKind = if (vd.ast.init_node.unwrap()) |init_node|
                try classifyInitExpr(tree, alloc, aliases.items, init_node)
            else
                .other;
            if (depth == 0 and kind == .other) continue;
            var updated_existing = false;
            for (aliases.items) |*entry| {
                if (entry.depth == depth and std.mem.eql(u8, entry.name, bound_name)) {
                    if (entry.kind != kind) {
                        entry.kind = kind;
                        changed = true;
                    }
                    updated_existing = true;
                    break;
                }
            }
            if (!updated_existing) {
                try aliases.append(alloc, .{
                    .depth = depth,
                    .name = bound_name,
                    .kind = kind,
                });
                changed = true;
            }
        }
    }
}

fn checkPureModule(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator, file: CollectedFile) !void {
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

    const token_tags = tree.tokens.items(.tag);
    const in_test = try alloc.alloc(bool, token_tags.len);
    @memset(in_test, false);

    // Map `mut_token` (`const`/`var`) to its AST var_decl node and map every
    // nested container's opening `{` token to its container AST node so both
    // file-level and nested-container declarations resolve order-independently.
    var var_decl_by_tok: std.AutoHashMapUnmanaged(std.zig.Ast.TokenIndex, std.zig.Ast.Node.Index) = .empty;
    var container_by_lbrace: std.AutoHashMapUnmanaged(std.zig.Ast.TokenIndex, std.zig.Ast.Node.Index) = .empty;
    var container_var_decls: std.AutoHashMapUnmanaged(std.zig.Ast.TokenIndex, void) = .empty;
    for (0..tree.nodes.len) |node_idx_usize| {
        const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(node_idx_usize));
        const ntag = tree.nodeTag(node);
        if (ntag == .test_decl) {
            const first_tok = tree.firstToken(node);
            const last_tok = tree.lastToken(node);
            @memset(in_test[first_tok .. last_tok + 1], true);
            continue;
        }
        if (tree.fullVarDecl(node)) |vd| {
            try var_decl_by_tok.put(alloc, vd.ast.mut_token, node);
            continue;
        }
        var cbuf: [2]std.zig.Ast.Node.Index = undefined;
        if (tree.fullContainerDecl(&cbuf, node)) |cdecl| {
            var scan: usize = cdecl.ast.main_token + 1;
            var paren_depth: usize = 0;
            while (scan < token_tags.len) : (scan += 1) {
                if (token_tags[scan] == .l_paren) {
                    paren_depth += 1;
                } else if (token_tags[scan] == .r_paren) {
                    paren_depth -|= 1;
                } else if (token_tags[scan] == .l_brace and paren_depth == 0) {
                    try container_by_lbrace.put(alloc, @intCast(scan), node);
                    break;
                }
            }
            for (cdecl.ast.members) |member| {
                if (tree.fullVarDecl(member)) |mvd| {
                    try container_var_decls.put(alloc, mvd.ast.mut_token, {});
                }
            }
        }
    }

    var aliases: std.ArrayList(ScopedAlias) = .empty;

    // Pass 1: Resolve all order-independent file-level (`depth == 0`) var decls
    // to a bounded fixpoint so bottom-of-file `const std = @import("std");` and
    // alias chains are visible to functions declared earlier in the file.
    try resolveContainerDecls(&tree, alloc, token_tags, &aliases, tree.rootDecls(), 0);

    // Pass 2: Lexical scan enforcing scope-aware aliases and forbidden primitives.
    var depth: usize = 0;
    var tok: usize = 0;
    while (tok < token_tags.len) : (tok += 1) {
        if (in_test[tok]) continue;

        if (token_tags[tok] == .l_brace) {
            depth += 1;
            if (container_by_lbrace.get(@intCast(tok))) |cnode| {
                var cbuf: [2]std.zig.Ast.Node.Index = undefined;
                if (tree.fullContainerDecl(&cbuf, cnode)) |cdecl| {
                    try resolveContainerDecls(&tree, alloc, token_tags, &aliases, cdecl.ast.members, depth);
                }
            }
            continue;
        }
        if (token_tags[tok] == .r_brace) {
            while (aliases.items.len > 0 and aliases.items[aliases.items.len - 1].depth == depth) {
                _ = aliases.pop();
            }
            depth -|= 1;
            continue;
        }

        // Forbid @cImport in pure modules.
        if (token_tags[tok] == .builtin and std.mem.eql(u8, tree.tokenSlice(@intCast(tok)), "@cImport")) {
            const loc = tree.tokenLocation(0, @intCast(tok));
            std.log.err(
                "audit-boundaries: pure module {s}:{d} uses forbidden '@cImport' (keep OS/C primitives sealed in src/sim_io.zig or src/sbpp.zig)",
                .{ file.display_path, loc.line + 1 },
            );
            return error.BoundaryViolation;
        }

        // Track function-local `const`/`var` aliases (typed, untyped, chained, conditional, or shadowing).
        if (depth > 0 and !container_var_decls.contains(@intCast(tok))) {
            if (var_decl_by_tok.get(@intCast(tok))) |vd_node| {
                if (tree.fullVarDecl(vd_node)) |vd| {
                    const name_tok = vd.ast.mut_token + 1;
                    if (name_tok < token_tags.len and token_tags[name_tok] == .identifier) {
                        const bound_name = try identName(alloc, tree.tokenSlice(name_tok));
                        const bound_kind: AliasKind = if (vd.ast.init_node.unwrap()) |init_node|
                            try classifyInitExpr(&tree, alloc, aliases.items, init_node)
                        else
                            .other;
                        try aliases.append(alloc, .{
                            .depth = depth,
                            .name = bound_name,
                            .kind = bound_kind,
                        });
                    }
                }
            }
        }

        // Direct `@import("std").<member>` and `@import("std").Io.<io_member>` checks.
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
                    "audit-boundaries: pure module {s}:{d} references forbidden OS/C primitive '@import(\"std\").{s}' (keep sealed in src/sim_io.zig or src/sbpp.zig)",
                    .{ file.display_path, loc.line + 1, member },
                );
                return error.BoundaryViolation;
            }
            if (std.mem.eql(u8, member, "Io") and
                tok + 7 < token_tags.len and
                token_tags[tok + 6] == .period and
                token_tags[tok + 7] == .identifier)
            {
                const io_member = try identName(alloc, tree.tokenSlice(@intCast(tok + 7)));
                if (containsString(&forbidden_io_members, io_member)) {
                    const loc = tree.tokenLocation(0, @intCast(tok));
                    std.log.err(
                        "audit-boundaries: pure module {s}:{d} references forbidden OS/clock I/O primitive '@import(\"std\").Io.{s}' (keep sealed in src/sim_io.zig or src/sbpp.zig)",
                        .{ file.display_path, loc.line + 1, io_member },
                    );
                    return error.BoundaryViolation;
                }
            }
            continue;
        }

        if (tok + 2 >= token_tags.len or
            token_tags[tok] != .identifier or
            token_tags[tok + 1] != .period or
            token_tags[tok + 2] != .identifier)
        {
            continue;
        }
        if (tok > 0 and token_tags[tok - 1] == .period) continue;

        const base = try identName(alloc, tree.tokenSlice(@intCast(tok)));
        const member = try identName(alloc, tree.tokenSlice(@intCast(tok + 2)));
        const kind = lookupAlias(aliases.items, base) orelse continue;

        switch (kind) {
            .std_root => {
                if (containsString(&forbidden_std_members, member)) {
                    const loc = tree.tokenLocation(0, @intCast(tok));
                    std.log.err(
                        "audit-boundaries: pure module {s}:{d} references forbidden OS/C primitive '{s}.{s}' (keep sealed in src/sim_io.zig or src/sbpp.zig)",
                        .{ file.display_path, loc.line + 1, base, member },
                    );
                    return error.BoundaryViolation;
                }
                if (std.mem.eql(u8, member, "Io") and
                    tok + 4 < token_tags.len and
                    token_tags[tok + 3] == .period and
                    token_tags[tok + 4] == .identifier)
                {
                    const io_member = try identName(alloc, tree.tokenSlice(@intCast(tok + 4)));
                    if (containsString(&forbidden_io_members, io_member)) {
                        const loc = tree.tokenLocation(0, @intCast(tok));
                        std.log.err(
                            "audit-boundaries: pure module {s}:{d} references forbidden OS/clock I/O primitive '{s}.Io.{s}' (keep sealed in src/sim_io.zig or src/sbpp.zig)",
                            .{ file.display_path, loc.line + 1, base, io_member },
                        );
                        return error.BoundaryViolation;
                    }
                }
            },
            .std_io => {
                if (containsString(&forbidden_io_members, member)) {
                    const loc = tree.tokenLocation(0, @intCast(tok));
                    std.log.err(
                        "audit-boundaries: pure module {s}:{d} references forbidden OS/clock I/O primitive '{s}.{s}' (keep sealed in src/sim_io.zig or src/sbpp.zig)",
                        .{ file.display_path, loc.line + 1, base, member },
                    );
                    return error.BoundaryViolation;
                }
            },
            .other => {},
        }
    }
}

fn runBoundaries(io: std.Io, root_dir: std.Io.Dir, alloc: std.mem.Allocator) !void {
    try checkZeroExternalDeps(io, root_dir, alloc);

    var src_files: std.ArrayList(CollectedFile) = .empty;
    try collectZigFiles(io, root_dir, alloc, "src", &src_files);
    std.mem.sort(CollectedFile, src_files.items, {}, fileLessThan);

    for (src_files.items) |file| {
        if (isSealedOsModule(file.display_path)) continue;
        try checkPureModule(io, root_dir, alloc, file);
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
