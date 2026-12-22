const std = @import("std");

pub const ArchiveSymbols = struct {
    defined: std.StringHashMapUnmanaged(void) = .empty,
    member_reps: std.AutoArrayHashMapUnmanaged(u64, []const u8) = .empty,
    defined_in: std.StringArrayHashMapUnmanaged(u64) = .empty,

    pub fn deinit(self: *ArchiveSymbols, alloc: std.mem.Allocator) void {
        self.defined.deinit(alloc);
        self.member_reps.deinit(alloc);
        self.defined_in.deinit(alloc);
    }
};

fn trimAsciiSpace(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn readIntAt(comptime T: type, bytes: []const u8, offset: usize, endian: std.builtin.Endian) !T {
    if (offset > bytes.len or bytes.len - offset < @sizeOf(T)) return error.TruncatedArchive;
    return std.mem.readInt(T, bytes[offset..][0..@sizeOf(T)], endian);
}

fn recordSymbol(
    alloc: std.mem.Allocator,
    out: *ArchiveSymbols,
    raw_name: []const u8,
    member_off: u64,
    leading_underscore: bool,
) !void {
    if (raw_name.len == 0) return;
    const stripped = if (leading_underscore and raw_name[0] == '_') raw_name[1..] else raw_name;
    if (stripped.len == 0) return;
    if (!leading_underscore or raw_name[0] == '_') {
        try out.defined.put(alloc, stripped, {});
        const owner = try out.defined_in.getOrPut(alloc, stripped);
        if (!owner.found_existing) owner.value_ptr.* = member_off;
        const gop = try out.member_reps.getOrPut(alloc, member_off);
        if (!gop.found_existing) {
            gop.value_ptr.* = stripped;
        }
    }
}

fn parseSysvSymtab(
    comptime OffsetT: type,
    alloc: std.mem.Allocator,
    body: []const u8,
    leading_underscore: bool,
    out: *ArchiveSymbols,
) !void {
    const count_raw = try readIntAt(OffsetT, body, 0, .big);
    const count: usize = std.math.cast(usize, count_raw) orelse return error.InvalidArchive;
    const offsets_bytes = std.math.mul(usize, count, @sizeOf(OffsetT)) catch return error.InvalidArchive;
    const str_start = std.math.add(usize, @sizeOf(OffsetT), offsets_bytes) catch return error.InvalidArchive;
    if (str_start > body.len) return error.TruncatedArchive;

    var str_pos: usize = str_start;
    for (0..count) |i| {
        const off_pos = @sizeOf(OffsetT) + i * @sizeOf(OffsetT);
        const member_off: u64 = try readIntAt(OffsetT, body, off_pos, .big);
        if (str_pos >= body.len) return error.TruncatedArchive;
        const nul_rel = std.mem.indexOfScalar(u8, body[str_pos..], 0) orelse return error.TruncatedArchive;
        const sym = body[str_pos .. str_pos + nul_rel];
        str_pos += nul_rel + 1;
        try recordSymbol(alloc, out, sym, member_off, leading_underscore);
    }
}

fn parseBsdSymtab(
    comptime WordT: type,
    alloc: std.mem.Allocator,
    body: []const u8,
    leading_underscore: bool,
    out: *ArchiveSymbols,
) !void {
    const ranlib_bytes_raw = try readIntAt(WordT, body, 0, .little);
    const ranlib_bytes: usize = std.math.cast(usize, ranlib_bytes_raw) orelse return error.InvalidArchive;
    const entry_size = @sizeOf(WordT) * 2;
    if (ranlib_bytes % entry_size != 0) return error.InvalidArchive;
    const str_len_off = std.math.add(usize, @sizeOf(WordT), ranlib_bytes) catch return error.InvalidArchive;
    const str_len_raw = try readIntAt(WordT, body, str_len_off, .little);
    const str_len: usize = std.math.cast(usize, str_len_raw) orelse return error.InvalidArchive;
    const str_start = std.math.add(usize, str_len_off, @sizeOf(WordT)) catch return error.InvalidArchive;
    const str_end = std.math.add(usize, str_start, str_len) catch return error.InvalidArchive;
    if (str_end > body.len) return error.TruncatedArchive;
    const strtab = body[str_start..str_end];

    const count = ranlib_bytes / entry_size;
    for (0..count) |i| {
        const base = @sizeOf(WordT) + i * entry_size;
        const strx_raw = try readIntAt(WordT, body, base, .little);
        const member_off: u64 = try readIntAt(WordT, body, base + @sizeOf(WordT), .little);
        const strx: usize = std.math.cast(usize, strx_raw) orelse return error.InvalidArchive;
        if (strx >= strtab.len) return error.InvalidArchive;
        const nul_rel = std.mem.indexOfScalar(u8, strtab[strx..], 0) orelse return error.InvalidArchive;
        const sym = strtab[strx .. strx + nul_rel];
        try recordSymbol(alloc, out, sym, member_off, leading_underscore);
    }
}

pub fn parseArchiveSymbols(
    alloc: std.mem.Allocator,
    bytes: []const u8,
    leading_underscore: bool,
) !ArchiveSymbols {
    const magic = "!<arch>\n";
    if (bytes.len < magic.len or !std.mem.eql(u8, bytes[0..magic.len], magic)) {
        return error.NotAnArchive;
    }

    var out: ArchiveSymbols = .{};
    errdefer out.deinit(alloc);

    var pos: usize = magic.len;
    while (pos + 60 <= bytes.len) {
        const hdr = bytes[pos .. pos + 60];
        if (hdr[58] != '`' or hdr[59] != '\n') return error.InvalidArchiveHeader;

        const name_field = trimAsciiSpace(hdr[0..16]);
        const size_str = trimAsciiSpace(hdr[48..58]);
        const member_size = std.fmt.parseInt(usize, size_str, 10) catch return error.InvalidArchiveHeader;

        const body_start = pos + 60;
        const body_end = std.math.add(usize, body_start, member_size) catch return error.TruncatedArchive;
        if (body_end > bytes.len) return error.TruncatedArchive;
        const body = bytes[body_start..body_end];

        if (std.mem.eql(u8, name_field, "/")) {
            try parseSysvSymtab(u32, alloc, body, leading_underscore, &out);
            return out;
        }
        if (std.mem.eql(u8, name_field, "/SYM64/")) {
            try parseSysvSymtab(u64, alloc, body, leading_underscore, &out);
            return out;
        }
        if (std.mem.eql(u8, name_field, "__.SYMDEF") or std.mem.eql(u8, name_field, "__.SYMDEF SORTED")) {
            try parseBsdSymtab(u32, alloc, body, leading_underscore, &out);
            return out;
        }
        if (std.mem.eql(u8, name_field, "__.SYMDEF_64")) {
            try parseBsdSymtab(u64, alloc, body, leading_underscore, &out);
            return out;
        }
        if (std.mem.startsWith(u8, name_field, "#1/")) {
            const ext_len = std.fmt.parseInt(usize, name_field[3..], 10) catch return error.InvalidArchiveHeader;
            if (ext_len > body.len) return error.TruncatedArchive;
            const real_name = std.mem.trimEnd(u8, body[0..ext_len], "\x00 ");
            const payload = body[ext_len..];
            if (std.mem.eql(u8, real_name, "__.SYMDEF") or std.mem.eql(u8, real_name, "__.SYMDEF SORTED")) {
                try parseBsdSymtab(u32, alloc, payload, leading_underscore, &out);
                return out;
            }
            if (std.mem.eql(u8, real_name, "__.SYMDEF_64") or std.mem.eql(u8, real_name, "__.SYMDEF_64 SORTED")) {
                try parseBsdSymtab(u64, alloc, payload, leading_underscore, &out);
                return out;
            }
        }

        pos = body_end + (body_end & 1);
    }

    return out;
}

fn archiveMemberName(bytes: []const u8, member_off: u64) []const u8 {
    const off = std.math.cast(usize, member_off) orelse return "";
    if (off > bytes.len or bytes.len - off < 60) return "";
    const field = trimAsciiSpace(bytes[off..][0..16]);
    if (std.mem.startsWith(u8, field, "#1/")) {
        const len = std.fmt.parseInt(usize, field[3..], 10) catch return "";
        if (len > bytes.len - off - 60) return "";
        return std.mem.trimEnd(u8, bytes[off + 60 ..][0..len], "\x00 ");
    }
    if (field.len > 1 and field[0] == '/') {
        const name_off = std.fmt.parseInt(usize, field[1..], 10) catch return "";
        return longMemberName(bytes, name_off);
    }
    return std.mem.trimEnd(u8, field, "/");
}

fn longMemberName(bytes: []const u8, name_off: usize) []const u8 {
    var pos: usize = 8;
    while (pos + 60 <= bytes.len) {
        const hdr = bytes[pos..][0..60];
        const size = std.fmt.parseInt(usize, trimAsciiSpace(hdr[48..58]), 10) catch return "";
        const body_start = pos + 60;
        if (size > bytes.len - body_start) return "";
        if (std.mem.eql(u8, trimAsciiSpace(hdr[0..16]), "//")) {
            const table = bytes[body_start..][0..size];
            if (name_off >= table.len) return "";
            const rest = table[name_off..];
            const end = std.mem.findAny(u8, rest, "\x00\n") orelse rest.len;
            return std.mem.trimEnd(u8, rest[0..end], "/");
        }
        pos = body_start + size + (size & 1);
    }
    return "";
}

fn isToolchainMember(name: []const u8) bool {
    const base = if (std.mem.findLastAny(u8, name, "/\\")) |sep| name[sep + 1 ..] else name;
    for ([_][]const u8{ "compiler_rt.o", "compiler_rt.obj", "ubsan_rt.o", "ubsan_rt.obj" }) |runtime| {
        if (std.mem.eql(u8, base, runtime)) return true;
    }
    return false;
}

fn isCAbiName(name: []const u8) bool {
    if (name.len == 0 or std.ascii.isDigit(name[0])) return false;
    if (std.mem.startsWith(u8, name, "_Z") or std.mem.startsWith(u8, name, "__imp_")) return false;
    for (name) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
    }
    return true;
}

fn matchesPattern(pattern: []const u8, name: []const u8) bool {
    if (std.mem.endsWith(u8, pattern, "*")) return std.mem.startsWith(u8, name, pattern[0 .. pattern.len - 1]);
    return std.mem.eql(u8, pattern, name);
}

fn matchesAny(patterns: []const []const u8, name: []const u8) bool {
    for (patterns) |pattern| {
        if (matchesPattern(pattern, name)) return true;
    }
    return false;
}

fn findUnlistedExports(
    alloc: std.mem.Allocator,
    archive_bytes: []const u8,
    parsed: ArchiveSymbols,
    required: []const []const u8,
    allowed: []const []const u8,
) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    var it = parsed.defined_in.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (!isCAbiName(name)) continue;
        if (matchesAny(required, name) or matchesAny(allowed, name)) continue;
        if (isToolchainMember(archiveMemberName(archive_bytes, entry.value_ptr.*))) continue;
        try out.append(alloc, name);
    }
    return out.toOwnedSlice(alloc);
}

fn appendZigEscapedLiteral(alloc: std.mem.Allocator, buf: *std.ArrayList(u8), text: []const u8) !void {
    for (text) |c| {
        switch (c) {
            '\\' => try buf.appendSlice(alloc, "\\\\"),
            '"' => try buf.appendSlice(alloc, "\\\""),
            '\n' => try buf.appendSlice(alloc, "\\n"),
            '\r' => try buf.appendSlice(alloc, "\\r"),
            '\t' => try buf.appendSlice(alloc, "\\t"),
            else => if (c < 0x20 or c >= 0x7f) {
                var hex: [4]u8 = undefined;
                const slice = std.fmt.bufPrint(&hex, "\\x{x:0>2}", .{c}) catch unreachable;
                try buf.appendSlice(alloc, slice);
            } else {
                try buf.append(alloc, c);
            },
        }
    }
}

fn appendCIncludeEscaped(alloc: std.mem.Allocator, buf: *std.ArrayList(u8), text: []const u8) !void {
    for (text) |c| {
        switch (c) {
            '\\' => try buf.appendSlice(alloc, "\\\\"),
            '"' => try buf.appendSlice(alloc, "\\\""),
            else => try buf.append(alloc, c),
        }
    }
}

fn generateMembersZig(
    alloc: std.mem.Allocator,
    required_symbols: []const []const u8,
    member_reps: []const []const u8,
) ![]u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(alloc);

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);

    try buf.appendSlice(alloc, "pub export fn _sinebar_c_abi_probe_members(idx: usize) usize {\n    return switch (idx) {\n");
    var case_idx: usize = 0;

    for (required_symbols) |sym| {
        const gop = try seen.getOrPut(alloc, sym);
        if (gop.found_existing) continue;
        try buf.appendSlice(alloc, try std.fmt.allocPrint(alloc, "        {d} => @intFromPtr(@extern(*const anyopaque, .{{ .name = \"", .{case_idx}));
        try appendZigEscapedLiteral(alloc, &buf, sym);
        try buf.appendSlice(alloc, "\" })),\n");
        case_idx += 1;
    }

    for (member_reps) |sym| {
        const gop = try seen.getOrPut(alloc, sym);
        if (gop.found_existing) continue;
        try buf.appendSlice(alloc, try std.fmt.allocPrint(alloc, "        {d} => @intFromPtr(@extern(*const anyopaque, .{{ .name = \"", .{case_idx}));
        try appendZigEscapedLiteral(alloc, &buf, sym);
        try buf.appendSlice(alloc, "\" })),\n");
        case_idx += 1;
    }

    try buf.appendSlice(alloc, "        else => 0,\n    };\n}\n");
    return try buf.toOwnedSlice(alloc);
}

fn generateHeaderProbeC(
    alloc: std.mem.Allocator,
    header_path: []const u8,
    required_symbols: []const []const u8,
) ![]u8 {
    const header_basename = std.fs.path.basename(header_path);
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);

    try buf.appendSlice(alloc, "#include \"");
    try appendCIncludeEscaped(alloc, &buf, header_basename);
    try buf.appendSlice(
        alloc,
        "\"\n#include <stddef.h>\n#include <stdint.h>\n\n#if defined(_WIN32)\n__declspec(dllexport)\n#else\n__attribute__((visibility(\"default\")))\n#endif\nuintptr_t _sinebar_c_abi_probe_sym(size_t _sinebar_idx) {\n    switch (_sinebar_idx) {\n",
    );
    for (required_symbols, 0..) |sym, idx| {
        const line = try std.fmt.allocPrint(alloc, "    case {d}: return (uintptr_t)&{s};\n", .{ idx, sym });
        try buf.appendSlice(alloc, line);
    }
    try buf.appendSlice(alloc, "    default: return 0;\n    }\n}\n");
    return try buf.toOwnedSlice(alloc);
}

fn appendMacroFileDirectives(alloc: std.mem.Allocator, buf: *std.ArrayList(u8), dump: []const u8) !void {
    var in_file = false;
    var lines = std.mem.splitScalar(u8, dump, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, "# ")) {
            in_file = std.mem.find(u8, line, "\"<built-in>\"") == null and
                std.mem.find(u8, line, "\"<command line>\"") == null;
        } else if (in_file and (std.mem.startsWith(u8, line, "#define ") or std.mem.startsWith(u8, line, "#undef "))) {
            try buf.appendSlice(alloc, line);
            try buf.append(alloc, '\n');
        }
    }
}

fn resolveForcedInclude(alloc: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, dir_path: []const u8, operand: []const u8) ![]const u8 {
    const stat = dir.statFile(io, operand, .{}) catch return operand;
    if (stat.kind == .directory) return operand;
    const resolved = try std.fs.path.resolve(alloc, &.{ dir_path, operand });
    if (std.fs.path.sep == '\\') std.mem.replaceScalar(u8, resolved, '\\', '/');
    return resolved;
}

fn generateSignatureWrapper(
    alloc: std.mem.Allocator,
    prelude: []const u8,
    macro_dump: []const u8,
    forced_includes: []const []const u8,
    header_path: []const u8,
) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);
    try buf.appendSlice(alloc, prelude);
    try appendMacroFileDirectives(alloc, &buf, macro_dump);
    for (forced_includes) |path| {
        try buf.appendSlice(alloc, "#include \"");
        try buf.appendSlice(alloc, path);
        try buf.appendSlice(alloc, "\"\n");
    }
    try buf.appendSlice(alloc, "#include \"");
    try appendCIncludeEscaped(alloc, &buf, std.fs.path.basename(header_path));
    try buf.appendSlice(alloc, "\"\n");
    return buf.toOwnedSlice(alloc);
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const alloc = arena.allocator();

    var args_list: std.ArrayList([]const u8) = .empty;
    var it = try init.minimal.args.iterateAllocator(alloc);
    _ = it.next();
    while (it.next()) |arg| {
        try args_list.append(alloc, arg);
    }

    if (args_list.items.len < 6) {
        std.log.err("usage: c_abi_audit_tool <archive> <leading_underscore:0|1> <out_members_zig> <header_or_dash> <out_probe_c_or_dash> <sym1> [sym2...] [--allow-unlisted=<name or prefix*>...] [--signature-prelude=<file> --signature-wrapper=<out_h> [--signature-macros=<file>] [--signature-include=<path>...]]", .{});
        return error.InvalidArguments;
    }

    const archive_path = args_list.items[0];
    const leading_underscore = std.mem.eql(u8, args_list.items[1], "1");
    const out_members_zig = args_list.items[2];
    const header_arg = args_list.items[3];
    const out_probe_c = args_list.items[4];
    const allow_prefix = "--allow-unlisted=";
    const prelude_prefix = "--signature-prelude=";
    const wrapper_prefix = "--signature-wrapper=";
    const macros_prefix = "--signature-macros=";
    const include_prefix = "--signature-include=";
    var signature_prelude: ?[]const u8 = null;
    var signature_wrapper: ?[]const u8 = null;
    var signature_macros: ?[]const u8 = null;
    var forced_includes: std.ArrayList([]const u8) = .empty;
    var required_list: std.ArrayList([]const u8) = .empty;
    var allowed_list: std.ArrayList([]const u8) = .empty;
    for (args_list.items[5..]) |arg| {
        if (std.mem.startsWith(u8, arg, allow_prefix)) {
            try allowed_list.append(alloc, arg[allow_prefix.len..]);
        } else if (std.mem.startsWith(u8, arg, prelude_prefix)) {
            signature_prelude = arg[prelude_prefix.len..];
        } else if (std.mem.startsWith(u8, arg, wrapper_prefix)) {
            signature_wrapper = arg[wrapper_prefix.len..];
        } else if (std.mem.startsWith(u8, arg, macros_prefix)) {
            signature_macros = arg[macros_prefix.len..];
        } else if (std.mem.startsWith(u8, arg, include_prefix)) {
            try forced_includes.append(alloc, arg[include_prefix.len..]);
        } else {
            try required_list.append(alloc, arg);
        }
    }
    const required_symbols = required_list.items;

    const cwd = std.Io.Dir.cwd();
    if (signature_wrapper) |wrapper_path| {
        const prelude = try cwd.readFileAlloc(init.io, signature_prelude orelse return error.InvalidArguments, alloc, .limited(1024 * 1024));
        const macro_dump = if (signature_macros) |path|
            try cwd.readFileAlloc(init.io, path, alloc, .limited(256 * 1024 * 1024))
        else
            "";
        const cwd_path = try std.process.currentPathAlloc(init.io, alloc);
        for (forced_includes.items) |*operand| {
            operand.* = try resolveForcedInclude(alloc, init.io, cwd, cwd_path, operand.*);
        }
        const wrapper = try generateSignatureWrapper(alloc, prelude, macro_dump, forced_includes.items, header_arg);
        try cwd.writeFile(init.io, .{ .sub_path = wrapper_path, .data = wrapper });
    }
    const archive_bytes = try cwd.readFileAlloc(init.io, archive_path, alloc, .limited(256 * 1024 * 1024));

    var parsed = try parseArchiveSymbols(alloc, archive_bytes, leading_underscore);
    defer parsed.deinit(alloc);

    var missing_count: usize = 0;
    for (required_symbols) |sym| {
        if (!parsed.defined.contains(sym)) {
            std.log.err("addCAbiAudit: symbol '{s}' is not exported by static archive '{s}'", .{ sym, archive_path });
            missing_count += 1;
        }
    }
    const unlisted = try findUnlistedExports(alloc, archive_bytes, parsed, required_symbols, allowed_list.items);
    for (unlisted) |sym| {
        std.log.err("addCAbiAudit: '{s}' exports '{s}', which is missing from .symbols; list it or add it to .allowed_unlisted_exports", .{ archive_path, sym });
    }
    if (missing_count > 0) {
        return error.MissingArchiveSymbol;
    }
    if (unlisted.len > 0) {
        return error.UnlistedArchiveExport;
    }

    const members_zig = try generateMembersZig(alloc, required_symbols, parsed.member_reps.values());
    try cwd.writeFile(init.io, .{ .sub_path = out_members_zig, .data = members_zig });

    if (!std.mem.eql(u8, header_arg, "-")) {
        const probe_c = try generateHeaderProbeC(alloc, header_arg, required_symbols);
        try cwd.writeFile(init.io, .{ .sub_path = out_probe_c, .data = probe_c });
    }
}

fn appendArMember(alloc: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, body: []const u8) !void {
    var hdr: [60]u8 = @splat(' ');
    @memcpy(hdr[0..name.len], name);
    const size_str = try std.fmt.allocPrint(alloc, "{d}", .{body.len});
    defer alloc.free(size_str);
    @memcpy(hdr[48 .. 48 + size_str.len], size_str);
    hdr[58] = '`';
    hdr[59] = '\n';
    try out.appendSlice(alloc, &hdr);
    try out.appendSlice(alloc, body);
    if ((body.len & 1) == 1) {
        try out.append(alloc, '\n');
    }
}

test "parseArchiveSymbols reads SysV 32-bit and ignores second COFF linker member" {
    const alloc = std.testing.allocator;
    var ar: std.ArrayList(u8) = .empty;
    defer ar.deinit(alloc);
    try ar.appendSlice(alloc, "!<arch>\n");

    var symtab: std.ArrayList(u8) = .empty;
    defer symtab.deinit(alloc);
    var tmp4: [4]u8 = undefined;
    std.mem.writeInt(u32, &tmp4, 2, .big);
    try symtab.appendSlice(alloc, &tmp4);
    std.mem.writeInt(u32, &tmp4, 200, .big);
    try symtab.appendSlice(alloc, &tmp4);
    std.mem.writeInt(u32, &tmp4, 400, .big);
    try symtab.appendSlice(alloc, &tmp4);
    try symtab.appendSlice(alloc, "alpha\x00beta\x00");
    try appendArMember(alloc, &ar, "/", symtab.items);
    try appendArMember(alloc, &ar, "/", "garbage-second-coff-member");

    var parsed = try parseArchiveSymbols(alloc, ar.items, false);
    defer parsed.deinit(alloc);

    try std.testing.expect(parsed.defined.contains("alpha"));
    try std.testing.expect(parsed.defined.contains("beta"));
    try std.testing.expect(!parsed.defined.contains("getpid"));
    try std.testing.expectEqual(@as(usize, 2), parsed.member_reps.count());
}

test "parseArchiveSymbols reads GNU SYM64 big-endian table" {
    const alloc = std.testing.allocator;
    var ar: std.ArrayList(u8) = .empty;
    defer ar.deinit(alloc);
    try ar.appendSlice(alloc, "!<arch>\n");

    var symtab: std.ArrayList(u8) = .empty;
    defer symtab.deinit(alloc);
    var tmp8: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp8, 1, .big);
    try symtab.appendSlice(alloc, &tmp8);
    std.mem.writeInt(u64, &tmp8, 512, .big);
    try symtab.appendSlice(alloc, &tmp8);
    try symtab.appendSlice(alloc, "gamma\x00");
    try appendArMember(alloc, &ar, "/SYM64/", symtab.items);

    var parsed = try parseArchiveSymbols(alloc, ar.items, false);
    defer parsed.deinit(alloc);

    try std.testing.expect(parsed.defined.contains("gamma"));
    try std.testing.expectEqual(@as(usize, 1), parsed.member_reps.count());
}

test "parseArchiveSymbols reads BSD __.SYMDEF and strips leading underscore" {
    const alloc = std.testing.allocator;
    var ar: std.ArrayList(u8) = .empty;
    defer ar.deinit(alloc);
    try ar.appendSlice(alloc, "!<arch>\n");

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    try body.appendSlice(alloc, "__.SYMDEF\x00\x00\x00");
    var tmp4: [4]u8 = undefined;
    std.mem.writeInt(u32, &tmp4, 8, .little);
    try body.appendSlice(alloc, &tmp4);
    std.mem.writeInt(u32, &tmp4, 0, .little);
    try body.appendSlice(alloc, &tmp4);
    std.mem.writeInt(u32, &tmp4, 300, .little);
    try body.appendSlice(alloc, &tmp4);
    const strtab = "_mac_fn\x00";
    std.mem.writeInt(u32, &tmp4, @intCast(strtab.len), .little);
    try body.appendSlice(alloc, &tmp4);
    try body.appendSlice(alloc, strtab);

    try appendArMember(alloc, &ar, "#1/12", body.items);

    var parsed = try parseArchiveSymbols(alloc, ar.items, true);
    defer parsed.deinit(alloc);

    try std.testing.expect(parsed.defined.contains("mac_fn"));
    try std.testing.expect(!parsed.defined.contains("_mac_fn"));
    try std.testing.expectEqual(@as(usize, 1), parsed.member_reps.count());
}

test "parseArchiveSymbols reads direct __.SYMDEF_64 header and rejects overflow" {
    const alloc = std.testing.allocator;
    var ar: std.ArrayList(u8) = .empty;
    defer ar.deinit(alloc);
    try ar.appendSlice(alloc, "!<arch>\n");

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    var tmp8: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp8, 16, .little);
    try body.appendSlice(alloc, &tmp8);
    std.mem.writeInt(u64, &tmp8, 0, .little);
    try body.appendSlice(alloc, &tmp8);
    std.mem.writeInt(u64, &tmp8, 400, .little);
    try body.appendSlice(alloc, &tmp8);
    const strtab = "_direct64\x00";
    std.mem.writeInt(u64, &tmp8, @intCast(strtab.len), .little);
    try body.appendSlice(alloc, &tmp8);
    try body.appendSlice(alloc, strtab);

    try appendArMember(alloc, &ar, "__.SYMDEF_64", body.items);

    var parsed = try parseArchiveSymbols(alloc, ar.items, true);
    defer parsed.deinit(alloc);
    try std.testing.expect(parsed.defined.contains("direct64"));

    var bad_ar: std.ArrayList(u8) = .empty;
    defer bad_ar.deinit(alloc);
    try bad_ar.appendSlice(alloc, "!<arch>\n");
    var bad_body: [8]u8 = undefined;
    std.mem.writeInt(u64, &bad_body, 0xFFFF_FFFF_FFFF_FFF0, .little);
    try appendArMember(alloc, &bad_ar, "__.SYMDEF_64", &bad_body);
    try std.testing.expectError(error.TruncatedArchive, parseArchiveSymbols(alloc, bad_ar.items, true));
}

test "findUnlistedExports reports library symbols and skips toolchain members, mangled names and allowed patterns" {
    const alloc = std.testing.allocator;
    var ar: std.ArrayList(u8) = .empty;
    defer ar.deinit(alloc);
    try ar.appendSlice(alloc, "!<arch>\n");

    const names = [_][]const u8{ "listed", "forgotten", "_Zmangled", "dbg_dump", "__udivti3" };
    var strings: std.ArrayList(u8) = .empty;
    defer strings.deinit(alloc);
    for (names) |name| {
        try strings.appendSlice(alloc, name);
        try strings.append(alloc, 0);
    }
    const long_names = "zig-cache/tmp/library_zcu.o/\nzig-cache/o/compiler_rt.o/\n";
    const symtab_len = 4 + 4 * names.len + strings.items.len;
    const first_member = 8 + 60 + symtab_len + (symtab_len & 1) + 60 + long_names.len + (long_names.len & 1);
    const second_member = first_member + 60 + 2;

    var symtab: std.ArrayList(u8) = .empty;
    defer symtab.deinit(alloc);
    var word: [4]u8 = undefined;
    std.mem.writeInt(u32, &word, names.len, .big);
    try symtab.appendSlice(alloc, &word);
    for (0..names.len) |i| {
        std.mem.writeInt(u32, &word, @intCast(if (i + 1 == names.len) second_member else first_member), .big);
        try symtab.appendSlice(alloc, &word);
    }
    try symtab.appendSlice(alloc, strings.items);
    try appendArMember(alloc, &ar, "/", symtab.items);
    try appendArMember(alloc, &ar, "//", long_names);
    try std.testing.expectEqual(first_member, ar.items.len);
    try appendArMember(alloc, &ar, "/0", "aa");
    const second_name = std.fmt.comptimePrint("/{d}", .{comptime std.mem.findScalar(u8, long_names, '\n').? + 1});
    try appendArMember(alloc, &ar, second_name, "bb");

    var parsed = try parseArchiveSymbols(alloc, ar.items, false);
    defer parsed.deinit(alloc);
    const unlisted = try findUnlistedExports(alloc, ar.items, parsed, &.{"listed"}, &.{"dbg_*"});
    defer alloc.free(unlisted);
    try std.testing.expectEqual(@as(usize, 1), unlisted.len);
    try std.testing.expectEqualStrings("forgotten", unlisted[0]);

    const strict = try findUnlistedExports(alloc, ar.items, parsed, &.{"listed"}, &.{});
    defer alloc.free(strict);
    try std.testing.expectEqual(@as(usize, 2), strict.len);
}

test "only the exact Zig runtime members are exempt from the export audit" {
    for ([_][]const u8{ "compiler_rt.o", "/cache/o/4c40/compiler_rt.o", "C:\\cache\\o\\f937\\compiler_rt.obj", "ubsan_rt.o" }) |name| {
        try std.testing.expect(isToolchainMember(name));
    }
    for ([_][]const u8{ "compiler_rt_helpers.o", "ubsan_rt_shim.obj", "libcompiler_rt.o", "my_compiler_rt.o", "compiler_rt/user.o", "compiler_rt", "" }) |name| {
        try std.testing.expect(!isToolchainMember(name));
    }

    const alloc = std.testing.allocator;
    var ar: std.ArrayList(u8) = .empty;
    defer ar.deinit(alloc);
    try ar.appendSlice(alloc, "!<arch>\n");
    const strings = "listed\x00forgotten\x00";
    var symtab: [4 + 2 * 4 + strings.len]u8 = undefined;
    const member_off = 8 + 60 + symtab.len + (symtab.len & 1) + 60 + 24;
    std.mem.writeInt(u32, symtab[0..4], 2, .big);
    std.mem.writeInt(u32, symtab[4..8], member_off, .big);
    std.mem.writeInt(u32, symtab[8..12], member_off, .big);
    @memcpy(symtab[12..], strings);
    try appendArMember(alloc, &ar, "/", &symtab);
    try appendArMember(alloc, &ar, "//", "compiler_rt_helpers.o/\n\n");
    try std.testing.expectEqual(member_off, ar.items.len);
    try appendArMember(alloc, &ar, "/0", "aa");
    var parsed = try parseArchiveSymbols(alloc, ar.items, false);
    defer parsed.deinit(alloc);
    const unlisted = try findUnlistedExports(alloc, ar.items, parsed, &.{"listed"}, &.{});
    defer alloc.free(unlisted);
    try std.testing.expectEqual(@as(usize, 1), unlisted.len);
    try std.testing.expectEqualStrings("forgotten", unlisted[0]);
}

test "generateSignatureWrapper puts the prelude before the header" {
    const wrapper = try generateSignatureWrapper(std.testing.allocator, "#define A 1\n", "", &.{"cfg.h"}, "some/dir/api.h");
    defer std.testing.allocator.free(wrapper);
    try std.testing.expectEqualStrings("#define A 1\n#include \"cfg.h\"\n#include \"api.h\"\n", wrapper);
}

test "generateSignatureWrapper keeps only the macros of -imacros files" {
    const dump =
        \\# 1 "<built-in>" 3
        \\#define __clang__ 1
        \\# 1 "<command line>" 1
        \\#define GIVEN 1
        \\# 1 "<built-in>" 2
        \\# 1 "./m.h" 1
        \\typedef int item;
        \\#define FROM_FILE 7
        \\#undef GONE
        \\#pragma pack(1)
        \\# 2 "<built-in>" 2
        \\#define __late__ 1
        \\# 1 "empty.c" 2
    ;
    const wrapper = try generateSignatureWrapper(std.testing.allocator, "", dump, &.{}, "api.h");
    defer std.testing.allocator.free(wrapper);
    try std.testing.expectEqualStrings("#define FROM_FILE 7\n#undef GONE\n#include \"api.h\"\n", wrapper);
}

test "resolveForcedInclude prefers a file in the working directory" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "config", .data = "" });
    const root = if (std.fs.path.sep == '\\') "C:\\work" else "/work";
    const found = try resolveForcedInclude(alloc, io, tmp.dir, root, "config");
    defer alloc.free(found);
    try std.testing.expectEqualStrings(if (std.fs.path.sep == '\\') "C:/work/config" else "/work/config", found);
    try std.testing.expectEqualStrings("elsewhere", try resolveForcedInclude(alloc, io, tmp.dir, root, "elsewhere"));
}
