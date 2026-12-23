const std = @import("std");
const Ast = std.zig.Ast;

pub const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FILES: usize = 8192;
pub const MAX_DIR_DEPTH: usize = 64;
pub const MAX_ARGS: usize = 256;
pub const MAX_FINDINGS_PER_FILE: usize = 256;
pub const MAX_ALIASES: usize = 512;
pub const MAX_ALIAS_PASSES: usize = 16;
pub const MAX_PATH_SEGMENTS: usize = 8;
pub const MAX_PATH_STEPS: usize = 64;

const Rule = struct {
    path: []const []const u8,
    hint: []const u8,
};

const clock_hint = "take 'comptime Svc: type' and use svc.clock";
const net_hint = "take 'comptime Svc: type' and use svc.net";
const fs_hint = "take 'comptime Svc: type' and use svc.fs";
const rng_hint = "take 'comptime Svc: type' and use svc.rng";
const os_hint = "take 'comptime Svc: type' and use its services, or move this code under cmd/";

const rules = [_]Rule{
    .{ .path = &.{ "std", "fs" }, .hint = fs_hint },
    .{ .path = &.{ "std", "net" }, .hint = net_hint },
    .{ .path = &.{ "std", "http", "Client" }, .hint = net_hint },
    .{ .path = &.{ "std", "Io" }, .hint = os_hint },
    .{ .path = &.{ "std", "os" }, .hint = os_hint },
    .{ .path = &.{ "std", "posix" }, .hint = os_hint },
    .{ .path = &.{ "std", "c" }, .hint = os_hint },
    .{ .path = &.{ "std", "process" }, .hint = os_hint },
    .{ .path = &.{ "std", "Thread" }, .hint = os_hint },
    .{ .path = &.{ "std", "testing", "io" }, .hint = os_hint },
    .{ .path = &.{ "std", "time", "sleep" }, .hint = clock_hint },
    .{ .path = &.{ "std", "time", "timestamp" }, .hint = clock_hint },
    .{ .path = &.{ "std", "time", "milliTimestamp" }, .hint = clock_hint },
    .{ .path = &.{ "std", "time", "microTimestamp" }, .hint = clock_hint },
    .{ .path = &.{ "std", "time", "nanoTimestamp" }, .hint = clock_hint },
    .{ .path = &.{ "std", "time", "Instant" }, .hint = clock_hint },
    .{ .path = &.{ "std", "time", "Timer" }, .hint = clock_hint },
    .{ .path = &.{ "std", "crypto", "random" }, .hint = rng_hint },
};

const pure_io_members = [_][]const u8{ "Writer", "Reader", "Limit" };
const exempt_dirs = [_][]const u8{ "cmd", "tools", "examples", "test", "tests" };
const exempt_suffixes = [_][]const u8{ "_test.zig", "_tests.zig" };
const ignored_dirs = [_][]const u8{ ".git", ".zig-cache", "zig-out", "zig-pkg" };

pub const Finding = struct {
    line: usize,
    column: usize,
    rule: *const Rule,

    fn lessThan(_: void, a: Finding, b: Finding) bool {
        return if (a.line != b.line) a.line < b.line else a.column < b.column;
    }
};

pub const Findings = struct {
    items: [MAX_FINDINGS_PER_FILE]Finding = undefined,
    len: usize = 0,
    total: usize = 0,

    fn add(self: *Findings, finding: Finding) void {
        self.total += 1;
        if (self.len == MAX_FINDINGS_PER_FILE) return;
        self.items[self.len] = finding;
        self.len += 1;
    }

    pub fn slice(self: *const Findings) []const Finding {
        return self.items[0..self.len];
    }
};

const Path = struct {
    segments: [MAX_PATH_SEGMENTS][]const u8 = undefined,
    len: usize = 0,

    fn eql(self: *const Path, expected: []const []const u8) bool {
        if (self.len != expected.len) return false;
        for (self.segments[0..self.len], expected) |actual, wanted| {
            if (!std.mem.eql(u8, actual, wanted)) return false;
        }
        return true;
    }
};

const TokenRange = struct {
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,

    fn contains(self: TokenRange, token: Ast.TokenIndex) bool {
        return token >= self.first and token <= self.last;
    }

    fn width(self: TokenRange) usize {
        return self.last - self.first;
    }
};

const Alias = struct {
    name: []const u8,
    name_token: Ast.TokenIndex,
    scope: TokenRange,
    path: Path,
};

fn containsString(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

const Scanner = struct {
    arena: std.mem.Allocator,
    tree: *const Ast,
    scopes: std.ArrayList(TokenRange) = .empty,
    aliases: [MAX_ALIASES]Alias = undefined,
    alias_count: usize = 0,

    fn identName(self: *Scanner, token: Ast.TokenIndex) ![]const u8 {
        const raw = self.tree.tokenSlice(token);
        if (raw.len >= 3 and raw[0] == '@' and raw[1] == '"') {
            return std.zig.string_literal.parseAlloc(self.arena, raw[1..]);
        }
        return raw;
    }

    fn stringValue(self: *Scanner, node: Ast.Node.Index) !?[]const u8 {
        if (self.tree.nodeTag(node) != .string_literal) return null;
        return try std.zig.string_literal.parseAlloc(self.arena, self.tree.tokenSlice(self.tree.nodeMainToken(node)));
    }

    fn collectScopes(self: *Scanner) !void {
        for (0..self.tree.nodes.len) |index| {
            const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
            const is_scope = switch (self.tree.nodeTag(node)) {
                .block, .block_semicolon, .block_two, .block_two_semicolon => true,
                else => blk: {
                    var buffer: [2]Ast.Node.Index = undefined;
                    break :blk self.tree.fullContainerDecl(&buffer, node) != null;
                },
            };
            if (!is_scope) continue;
            try self.scopes.append(self.arena, .{
                .first = self.tree.firstToken(node),
                .last = self.tree.lastToken(node),
            });
        }
    }

    fn innermostScope(self: *const Scanner, token: Ast.TokenIndex) TokenRange {
        var best: TokenRange = .{ .first = 0, .last = @intCast(self.tree.tokens.len - 1) };
        for (self.scopes.items) |scope| {
            if (scope.contains(token) and scope.width() < best.width()) best = scope;
        }
        return best;
    }

    fn findAlias(self: *const Scanner, name: []const u8, token: Ast.TokenIndex) ?*const Alias {
        var best: ?*const Alias = null;
        for (self.aliases[0..self.alias_count]) |*alias| {
            if (!alias.scope.contains(token) or !std.mem.eql(u8, alias.name, name)) continue;
            if (best == null or alias.scope.width() < best.?.scope.width()) best = alias;
        }
        return best;
    }

    fn collectAliases(self: *Scanner) !void {
        for (0..MAX_ALIAS_PASSES) |_| {
            const count_before = self.alias_count;
            for (0..self.tree.nodes.len) |index| {
                const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
                const decl = self.tree.fullVarDecl(node) orelse continue;
                const init_node = decl.ast.init_node.unwrap() orelse continue;
                const name_token = decl.ast.mut_token + 1;
                if (self.isRecorded(name_token)) continue;
                const path = try self.resolve(init_node) orelse continue;
                if (self.alias_count == MAX_ALIASES) return error.TooManyAliases;
                self.aliases[self.alias_count] = .{
                    .name = try self.identName(name_token),
                    .name_token = name_token,
                    .scope = self.innermostScope(name_token),
                    .path = path,
                };
                self.alias_count += 1;
            }
            if (self.alias_count == count_before) return;
        }
        return error.AliasChainTooDeep;
    }

    fn isRecorded(self: *const Scanner, name_token: Ast.TokenIndex) bool {
        for (self.aliases[0..self.alias_count]) |*alias| {
            if (alias.name_token == name_token) return true;
        }
        return false;
    }

    fn resolve(self: *Scanner, start: Ast.Node.Index) !?Path {
        var members: [MAX_PATH_SEGMENTS][]const u8 = undefined;
        var member_count: usize = 0;
        var node = start;
        for (0..MAX_PATH_STEPS) |_| {
            switch (self.tree.nodeTag(node)) {
                .field_access => {
                    const lhs, const member_token = self.tree.nodeData(node).node_and_token;
                    if (member_count == MAX_PATH_SEGMENTS) return null;
                    members[member_count] = try self.identName(member_token);
                    member_count += 1;
                    node = lhs;
                },
                .grouped_expression => node = self.tree.nodeData(node).node_and_token[0],
                .identifier => {
                    const token = self.tree.nodeMainToken(node);
                    const name = try self.identName(token);
                    if (self.findAlias(name, token)) |alias| return joinPath(alias.path, members[0..member_count]);
                    if (!std.mem.eql(u8, name, "std")) return null;
                    return joinPath(stdPath(), members[0..member_count]);
                },
                .builtin_call_two, .builtin_call_two_comma => {
                    var buffer: [2]Ast.Node.Index = undefined;
                    const params = self.tree.builtinCallParams(&buffer, node) orelse return null;
                    const builtin_name = self.tree.tokenSlice(self.tree.nodeMainToken(node));
                    if (std.mem.eql(u8, builtin_name, "@import") and params.len == 1) {
                        const target = try self.stringValue(params[0]) orelse return null;
                        if (!std.mem.eql(u8, target, "std")) return null;
                        return joinPath(stdPath(), members[0..member_count]);
                    }
                    if (!std.mem.eql(u8, builtin_name, "@field") or params.len != 2) return null;
                    if (member_count == MAX_PATH_SEGMENTS) return null;
                    members[member_count] = try self.stringValue(params[1]) orelse return null;
                    member_count += 1;
                    node = params[0];
                },
                else => return null,
            }
        }
        return null;
    }

    fn isPureIoMember(self: *Scanner, node: Ast.Node.Index) !bool {
        if (self.tree.nodeTag(node) != .field_access) return false;
        const next = self.tree.nodeData(node).node_and_token[1] + 1;
        const tags = self.tree.tokens.items(.tag);
        if (next + 1 >= tags.len or tags[next] != .period or tags[next + 1] != .identifier) return false;
        return containsString(&pure_io_members, try self.identName(next + 1));
    }
};

fn stdPath() Path {
    var path: Path = .{ .len = 1 };
    path.segments[0] = "std";
    return path;
}

fn joinPath(base: Path, reversed_members: []const []const u8) ?Path {
    if (base.len + reversed_members.len > MAX_PATH_SEGMENTS) return null;
    var path = base;
    var remaining = reversed_members.len;
    while (remaining > 0) : (remaining -= 1) {
        path.segments[path.len] = reversed_members[remaining - 1];
        path.len += 1;
    }
    return path;
}

fn matchRule(path: *const Path) ?*const Rule {
    for (&rules) |*rule| {
        if (path.eql(rule.path)) return rule;
    }
    return null;
}

pub fn scanSource(gpa: std.mem.Allocator, source: [:0]const u8, findings: *Findings) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const tree = try Ast.parse(arena, source, .{ .mode = .zig });
    if (tree.errors.len > 0) return error.ZigParseFailed;

    const in_test = try arena.alloc(bool, tree.tokens.len);
    @memset(in_test, false);
    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        if (tree.nodeTag(node) != .test_decl) continue;
        @memset(in_test[tree.firstToken(node) .. tree.lastToken(node) + 1], true);
    }

    const scanner = try arena.create(Scanner);
    scanner.* = .{ .arena = arena, .tree = &tree };
    try scanner.collectScopes();
    try scanner.collectAliases();

    for (0..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(index));
        switch (tree.nodeTag(node)) {
            .field_access, .builtin_call_two, .builtin_call_two_comma => {},
            else => continue,
        }
        if (in_test[tree.nodeMainToken(node)]) continue;
        const path = try scanner.resolve(node) orelse continue;
        const rule = matchRule(&path) orelse continue;
        if (path.eql(&.{ "std", "Io" }) and try scanner.isPureIoMember(node)) continue;
        const location = tree.tokenLocation(0, tree.firstToken(node));
        findings.add(.{ .line = location.line + 1, .column = location.column + 1, .rule = rule });
    }
    std.mem.sort(Finding, findings.items[0..findings.len], {}, Finding.lessThan);
}

pub fn isExemptPath(path: []const u8) bool {
    var basename: []const u8 = path;
    var it = std.mem.splitAny(u8, path, "/\\");
    while (it.next()) |component| {
        if (it.peek() == null) {
            basename = component;
        } else if (containsString(&exempt_dirs, component)) {
            return true;
        }
    }
    for (exempt_suffixes) |suffix| {
        if (std.mem.endsWith(u8, basename, suffix)) return true;
    }
    return false;
}

const Options = struct {
    paths: [MAX_ARGS][]const u8 = undefined,
    path_count: usize = 0,
    defaults: [MAX_ARGS][]const u8 = undefined,
    default_count: usize = 0,
    sealed: [MAX_ARGS][]const u8 = undefined,
    sealed_count: usize = 0,

    fn add(self: *Options, arg: []const u8) !void {
        if (std.mem.startsWith(u8, arg, "--default=")) {
            try push(&self.defaults, &self.default_count, arg["--default=".len..]);
        } else if (std.mem.startsWith(u8, arg, "--sealed=")) {
            try push(&self.sealed, &self.sealed_count, arg["--sealed=".len..]);
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.InvalidArguments;
        } else {
            try push(&self.paths, &self.path_count, arg);
        }
    }

    fn push(list: *[MAX_ARGS][]const u8, count: *usize, value: []const u8) !void {
        if (count.* == MAX_ARGS) return error.TooManyArguments;
        list[count.*] = value;
        count.* += 1;
    }

    fn scanPaths(self: *const Options) []const []const u8 {
        return if (self.path_count > 0) self.paths[0..self.path_count] else self.defaults[0..self.default_count];
    }
};

const File = struct {
    path: []const u8,
    exempt: bool,

    fn lessThan(_: void, a: File, b: File) bool {
        return std.mem.order(u8, a.path, b.path) == .lt;
    }
};

const Audit = struct {
    io: std.Io,
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    sealed: []const []const u8 = &.{},
    log: bool = true,
    files: std.ArrayList(File) = .empty,
    checked: usize = 0,
    exempt: usize = 0,
    finding_count: usize = 0,
    failed_files: usize = 0,

    fn addFile(self: *Audit, path: []const u8, classified: []const u8) !void {
        if (self.files.items.len == MAX_FILES) return error.TooManyFiles;
        try self.files.append(self.arena, .{
            .path = path,
            .exempt = isExemptPath(classified) or containsString(self.sealed, classified),
        });
    }

    fn collect(self: *Audit, raw_arg: []const u8) !void {
        const trimmed = std.mem.trimEnd(u8, raw_arg, "/");
        const arg = if (trimmed.len == 0) raw_arg else trimmed;
        const is_absolute = std.fs.path.isAbsolute(arg);
        const cwd = std.Io.Dir.cwd();
        var dir = cwd.openDir(self.io, arg, .{ .iterate = true }) catch |err| switch (err) {
            error.NotDir => {
                if (!std.mem.endsWith(u8, arg, ".zig")) return error.NotAZigFile;
                return self.addFile(arg, if (is_absolute) std.fs.path.basename(arg) else arg);
            },
            else => return err,
        };
        defer dir.close(self.io);

        var walker = try dir.walkSelectively(self.arena);
        defer walker.deinit();
        while (try walker.next(self.io)) |entry| {
            if (entry.kind == .directory) {
                if (containsString(&ignored_dirs, entry.basename)) continue;
                if (entry.depth() >= MAX_DIR_DEPTH) return error.DirectoryTooDeep;
                try walker.enter(self.io, entry);
                continue;
            }
            if (entry.kind != .file and entry.kind != .sym_link) continue;
            if (!std.mem.endsWith(u8, entry.basename, ".zig")) continue;
            const sub_path = try self.arena.dupe(u8, entry.path);
            std.mem.replaceScalar(u8, sub_path, '\\', '/');
            const full_path = if (std.mem.eql(u8, arg, "."))
                sub_path
            else
                try std.fmt.allocPrint(self.arena, "{s}/{s}", .{ arg, sub_path });
            try self.addFile(full_path, if (is_absolute) sub_path else full_path);
        }
    }

    fn run(self: *Audit, paths: []const []const u8) !void {
        for (paths) |path| {
            self.collect(path) catch |err| {
                if (self.log) std.debug.print("audit-effects: cannot scan '{s}': {s}\n", .{ path, @errorName(err) });
                return err;
            };
        }
        if (self.files.items.len == 0) return error.NoZigFiles;
        std.mem.sort(File, self.files.items, {}, File.lessThan);
        for (self.files.items) |file| {
            if (file.exempt) {
                self.exempt += 1;
            } else {
                try self.checkFile(file.path);
            }
        }
    }

    fn checkFile(self: *Audit, path: []const u8) !void {
        self.checked += 1;
        const findings = try self.gpa.create(Findings);
        defer self.gpa.destroy(findings);
        findings.* = .{};
        self.scanFile(path, findings) catch |err| {
            if (err == error.OutOfMemory) return err;
            self.failed_files += 1;
            if (self.log) std.debug.print("{s}:1:1: error: file could not be audited: {s}\n", .{ path, @errorName(err) });
            return;
        };
        self.finding_count += findings.total;
        if (!self.log) return;
        for (findings.slice()) |finding| try printFinding(path, finding);
        if (findings.total > findings.len) {
            std.debug.print("{s}: {d} more finding(s) not shown\n", .{ path, findings.total - findings.len });
        }
    }

    fn scanFile(self: *Audit, path: []const u8, findings: *Findings) !void {
        const source = try std.Io.Dir.cwd().readFileAllocOptions(
            self.io,
            path,
            self.gpa,
            .limited(MAX_SOURCE_BYTES),
            .of(u8),
            0,
        );
        defer self.gpa.free(source);
        try scanSource(self.gpa, source, findings);
    }

    fn passed(self: *const Audit) bool {
        return self.finding_count == 0 and self.failed_files == 0;
    }
};

fn formatFinding(buffer: []u8, path: []const u8, finding: Finding) ![]const u8 {
    var writer = std.Io.Writer.fixed(buffer);
    try writer.print("{s}:{d}:{d}: error: direct use of '", .{ path, finding.line, finding.column });
    for (finding.rule.path, 0..) |segment, index| {
        if (index > 0) try writer.writeByte('.');
        try writer.writeAll(segment);
    }
    try writer.print("' in effect-parameterized code: {s}", .{finding.rule.hint});
    return writer.buffered();
}

fn printFinding(path: []const u8, finding: Finding) !void {
    var buffer: [std.Io.Dir.max_path_bytes + 512]u8 = undefined;
    std.debug.print("{s}\n", .{try formatFinding(&buffer, path, finding)});
}

pub fn main(init: std.process.Init) !void {
    var arena_state = std.heap.ArenaAllocator.init(init.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var options: Options = .{};
    var args = try init.minimal.args.iterateAllocator(arena);
    _ = args.next();
    while (args.next()) |arg| {
        options.add(arg) catch |err| {
            std.debug.print("audit-effects: bad argument '{s}': {s}\n", .{ arg, @errorName(err) });
            std.process.exit(2);
        };
    }
    const paths = options.scanPaths();
    if (paths.len == 0) {
        std.debug.print("usage: audit_effects_tool [--default=<path>]... [--sealed=<file>]... <file-or-dir>...\n", .{});
        std.process.exit(2);
    }

    var audit: Audit = .{
        .io = init.io,
        .arena = arena,
        .gpa = init.gpa,
        .sealed = options.sealed[0..options.sealed_count],
    };
    audit.run(paths) catch |err| {
        std.debug.print("audit-effects: {s}\n", .{@errorName(err)});
        std.process.exit(2);
    };
    std.debug.print("audit-effects: {d} finding(s), {d} unreadable or invalid file(s), {d} file(s) checked, {d} exempt\n", .{
        audit.finding_count,
        audit.failed_files,
        audit.checked,
        audit.exempt,
    });
    if (!audit.passed()) std.process.exit(1);
}

const Expected = struct { usize, usize, []const u8 };

fn expectFindings(source: [:0]const u8, expected: []const Expected) !void {
    const findings = try std.testing.allocator.create(Findings);
    defer std.testing.allocator.destroy(findings);
    findings.* = .{};
    try scanSource(std.testing.allocator, source, findings);
    try std.testing.expectEqual(expected.len, findings.total);
    for (expected, findings.slice()) |want, got| {
        const line, const column, const dotted = want;
        try std.testing.expectEqual(line, got.line);
        try std.testing.expectEqual(column, got.column);
        const actual = try std.mem.join(std.testing.allocator, ".", got.rule.path);
        defer std.testing.allocator.free(actual);
        try std.testing.expectEqualStrings(dotted, actual);
    }
}

test "effects module, its tests, and the example service have no findings" {
    try expectFindings(@embedFile("effects_source"), &.{});
    try expectFindings(@embedFile("effects_tests_source"), &.{});
    try expectFindings(@embedFile("effects_service_source"), &.{});
}

test "clean effect-parameterized code has no findings" {
    try expectFindings(
        \\const std = @import("std");
        \\const Writer = std.Io.Writer;
        \\pub fn poll(comptime Svc: type, svc: *Svc, w: *std.Io.Writer, limit: std.Io.Limit) !u64 {
        \\    const time = svc.clock;
        \\    const note = "std.fs.cwd() and std.posix.read";
        \\    try svc.fs.write("path", note);
        \\    try w.print("{s} {any}", .{ note, limit });
        \\    try svc.clock.sleepNs(5 * std.time.ns_per_ms);
        \\    _ = std.crypto.hash.sha2.Sha256;
        \\    return time.monoNs();
        \\}
    , &.{});
}

test "every direct effect is reported once at its position" {
    try expectFindings(
        \\const std = @import("std");
        \\pub fn run(io: std.Io) !void {
        \\    _ = std.fs.cwd();
        \\    _ = std.net.tcpConnectToHost;
        \\    _ = std.os.linux.read;
        \\    _ = std.posix.socket;
        \\    _ = std.http.Client{};
        \\    _ = std.Io.Dir.cwd();
        \\    std.process.exit(1);
        \\    std.time.sleep(1);
        \\    _ = std.time.nanoTimestamp();
        \\    _ = std.crypto.random.int(u64);
        \\    _ = std.Thread.spawn;
        \\    _ = io;
        \\}
    , &.{
        .{ 2, 16, "std.Io" },
        .{ 3, 9, "std.fs" },
        .{ 4, 9, "std.net" },
        .{ 5, 9, "std.os" },
        .{ 6, 9, "std.posix" },
        .{ 7, 9, "std.http.Client" },
        .{ 8, 9, "std.Io" },
        .{ 9, 5, "std.process" },
        .{ 10, 5, "std.time.sleep" },
        .{ 11, 9, "std.time.nanoTimestamp" },
        .{ 12, 9, "std.crypto.random" },
        .{ 13, 9, "std.Thread" },
    });
}

test "aliases, inline imports, grouping, quoted names, and @field do not hide effects" {
    try expectFindings(
        \\const files = lib.fs;
        \\const lib = @import("std");
        \\const time = lib.time;
        \\const crypto = @import("std").crypto;
        \\pub fn run() void {
        \\    time.sleep(1);
        \\    _ = crypto.random;
        \\    _ = @import("std").posix.read;
        \\    _ = (lib).@"os".linux;
        \\    _ = @field(lib, "process").exit;
        \\    _ = files.cwd();
        \\}
    , &.{
        .{ 1, 15, "std.fs" },
        .{ 6, 5, "std.time.sleep" },
        .{ 7, 9, "std.crypto.random" },
        .{ 8, 9, "std.posix" },
        .{ 9, 9, "std.os" },
        .{ 10, 9, "std.process" },
    });
}

test "an alias applies only inside its own scope" {
    try expectFindings(
        \\const std = @import("std");
        \\fn impure() void {
        \\    const t = std.time;
        \\    t.sleep(1);
        \\}
        \\fn pure(t: anytype) void {
        \\    t.sleep(1);
        \\}
    , &.{.{ 4, 5, "std.time.sleep" }});
}

test "test blocks are exempt and code around them is not" {
    try expectFindings(
        \\const std = @import("std");
        \\test "integration" {
        \\    _ = std.fs.cwd();
        \\}
        \\pub const read = std.posix.read;
    , &.{.{ 5, 18, "std.posix" }});
}

test "limits and invalid source fail closed" {
    var findings: Findings = .{};
    try std.testing.expectError(error.ZigParseFailed, scanSource(std.testing.allocator, "const = ;", &findings));

    var chain: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer chain.deinit();
    var link: usize = MAX_ALIAS_PASSES + 1;
    while (link > 0) : (link -= 1) try chain.writer.print("const a{d} = a{d};\n", .{ link, link - 1 });
    try chain.writer.writeAll("const a0 = @import(\"std\");\n");
    const deep = try chain.toOwnedSliceSentinel(0);
    defer std.testing.allocator.free(deep);
    try std.testing.expectError(error.AliasChainTooDeep, scanSource(std.testing.allocator, deep, &findings));

    var many: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer many.deinit();
    try many.writer.writeAll("const std = @import(\"std\");\n");
    for (0..MAX_FINDINGS_PER_FILE + 3) |_| try many.writer.writeAll("comptime { _ = std.fs; }\n");
    const crowded = try many.toOwnedSliceSentinel(0);
    defer std.testing.allocator.free(crowded);
    findings = .{};
    try scanSource(std.testing.allocator, crowded, &findings);
    try std.testing.expectEqual(MAX_FINDINGS_PER_FILE, findings.len);
    try std.testing.expectEqual(MAX_FINDINGS_PER_FILE + 3, findings.total);
}

test "path exemptions cover only boundary directories and test files" {
    for ([_][]const u8{
        "cmd/server/main.zig", "tools/audit.zig",    "examples/a/src/root.zig",
        "pkg/cmd/main.zig",    "src/pump_tests.zig", "src/pump_test.zig",
        "tests/replay.zig",    "src\\cmd\\main.zig",
    }) |path| try std.testing.expect(isExemptPath(path));
    for ([_][]const u8{ "src/effects.zig", "src/cmd.zig", "src/tools_common.zig", "src/contest.zig", "cmd.zig" }) |path| {
        try std.testing.expect(!isExemptPath(path));
    }
}

test "diagnostics carry file, line, column, and a remedy" {
    var findings: Findings = .{};
    try scanSource(std.testing.allocator, "const now = @import(\"std\").time.nanoTimestamp;", &findings);
    var buffer: [512]u8 = undefined;
    try std.testing.expectEqualStrings(
        "src/pump.zig:1:13: error: direct use of 'std.time.nanoTimestamp' in effect-parameterized code: " ++
            "take 'comptime Svc: type' and use svc.clock",
        try formatFinding(&buffer, "src/pump.zig", findings.slice()[0]),
    );
}

test "directory audit checks sources, skips boundaries and caches, and honors sealed files" {
    const io = std.testing.io;
    const impure = "const std = @import(\"std\");\npub const read = std.posix.read;\n";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "src", "cmd", ".zig-cache" }) |dir| try tmp.dir.createDirPath(io, dir);
    for ([_][]const u8{ "src/bad.zig", "src/sealed.zig", "src/bad_tests.zig", "cmd/main.zig", ".zig-cache/c.zig" }) |path| {
        try tmp.dir.writeFile(io, .{ .sub_path = path, .data = impure });
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "src/broken.zig", .data = "const = ;\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src/clean.zig", .data = "pub const x = 1;\n" });

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const root = try tmp.dir.realPathFileAlloc(io, ".", arena_state.allocator());
    var audit: Audit = .{
        .io = io,
        .arena = arena_state.allocator(),
        .gpa = std.testing.allocator,
        .sealed = &.{"src/sealed.zig"},
        .log = false,
    };
    try audit.run(&.{root});
    try std.testing.expectEqual(@as(usize, 3), audit.checked);
    try std.testing.expectEqual(@as(usize, 3), audit.exempt);
    try std.testing.expectEqual(@as(usize, 1), audit.finding_count);
    try std.testing.expectEqual(@as(usize, 1), audit.failed_files);
    try std.testing.expect(!audit.passed());
}
