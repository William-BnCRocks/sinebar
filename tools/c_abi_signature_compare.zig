const std = @import("std");

pub const Options = struct {
    symbols: []const []const u8,
    unverified: []const []const u8 = &.{},
};

const Flow = enum {
    into_zig,
    out_of_zig,

    fn reversed(flow: Flow) Flow {
        return switch (flow) {
            .into_zig => .out_of_zig,
            .out_of_zig => .into_zig,
        };
    }
};

const TypePair = struct { type, type, Flow };

fn contains(comptime list: []const []const u8, comptime needle: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

fn line(comptime path: []const u8, comptime what: []const u8, comptime header: []const u8, comptime zig: []const u8) []const u8 {
    return "\n  " ++ path ++ ": " ++ what ++ " differs: header has " ++ header ++ ", Zig has " ++ zig;
}

fn number(comptime value: comptime_int) []const u8 {
    return std.fmt.comptimePrint("{d}", .{value});
}

fn isPointerLike(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |ptr| ptr.size != .slice,
        .optional => |opt| @typeInfo(opt.child) == .pointer and isPointerLike(opt.child),
        else => false,
    };
}

fn unwrapPointer(comptime T: type) std.builtin.Type.Pointer {
    return switch (@typeInfo(T)) {
        .pointer => |ptr| ptr,
        .optional => |opt| @typeInfo(opt.child).pointer,
        else => unreachable,
    };
}

fn isIntegerLike(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .int, .@"enum" => true,
        .@"struct" => |st| st.layout == .@"packed",
        .@"union" => |un| un.layout == .@"packed",
        else => false,
    };
}

fn compareFn(
    comptime path: []const u8,
    comptime H: std.builtin.Type.Fn,
    comptime Z: std.builtin.Type.Fn,
    comptime flow: Flow,
    comptime active: []const TypePair,
) []const u8 {
    var out: []const u8 = "";
    if (std.meta.activeTag(H.attrs.@"callconv") != std.meta.activeTag(Z.attrs.@"callconv")) {
        out = out ++ line(path, "calling convention", @tagName(H.attrs.@"callconv"), @tagName(Z.attrs.@"callconv"));
    }
    if (H.attrs.varargs != Z.attrs.varargs) {
        out = out ++ line(path, "variadic", if (H.attrs.varargs) "..." else "none", if (Z.attrs.varargs) "..." else "none");
    }
    if (H.param_types.len != Z.param_types.len) {
        return out ++ line(path, "parameter count", number(H.param_types.len), number(Z.param_types.len));
    }
    out = out ++ compare(path ++ " return type", H.return_type.?, Z.return_type.?, flow, active);
    for (H.param_types, Z.param_types, 0..) |h, z, i| {
        out = out ++ compare(path ++ " parameter " ++ number(i + 1), h.?, z.?, flow.reversed(), active);
    }
    return out;
}

fn compareStruct(
    comptime path: []const u8,
    comptime H: type,
    comptime Z: type,
    comptime flow: Flow,
    comptime active: []const TypePair,
) []const u8 {
    const h = @typeInfo(H).@"struct";
    const z = @typeInfo(Z).@"struct";
    if (z.layout != .@"extern") {
        return line(path, "layout", "a C struct", "a non-extern struct " ++ @typeName(Z));
    }
    var out: []const u8 = compareSizeAlign(path, H, Z);
    if (h.field_names.len != z.field_names.len) {
        return out ++ line(path, "field count", number(h.field_names.len), number(z.field_names.len));
    }
    for (h.field_names, z.field_names, h.field_types, z.field_types) |hname, zname, HF, ZF| {
        const field_path = path ++ "." ++ hname;
        if (@offsetOf(H, hname) != @offsetOf(Z, zname)) {
            out = out ++ line(field_path, "offset", number(@offsetOf(H, hname)), number(@offsetOf(Z, zname)));
        }
        if (@hasField(Z, hname) and !std.mem.eql(u8, hname, zname)) {
            out = out ++ line(field_path, "field order", hname, zname);
        }
        out = out ++ compare(field_path, HF, ZF, flow, active);
    }
    return out;
}

fn compareSizeAlign(comptime path: []const u8, comptime H: type, comptime Z: type) []const u8 {
    var out: []const u8 = "";
    if (@sizeOf(H) != @sizeOf(Z)) out = out ++ line(path, "size", number(@sizeOf(H)), number(@sizeOf(Z)));
    if (@alignOf(H) != @alignOf(Z)) out = out ++ line(path, "alignment", number(@alignOf(H)), number(@alignOf(Z)));
    return out;
}

fn compare(
    comptime path: []const u8,
    comptime H: type,
    comptime Z: type,
    comptime flow: Flow,
    comptime active: []const TypePair,
) []const u8 {
    if (H == Z) return "";
    for (active) |pair| {
        if (pair[0] == H and pair[1] == Z and pair[2] == flow) return "";
    }
    const next = active ++ &[_]TypePair{.{ H, Z, flow }};
    const mismatch = line(path, "type", @typeName(H), @typeName(Z));

    if (isPointerLike(H) or isPointerLike(Z)) {
        if (!isPointerLike(H) or !isPointerLike(Z)) return mismatch;
        const h = unwrapPointer(H);
        const z = unwrapPointer(Z);
        const h_opaque = @typeInfo(h.child) == .@"opaque";
        const z_opaque = @typeInfo(z.child) == .@"opaque";
        var out: []const u8 = "";
        if (@typeInfo(z.child) != .@"fn") {
            if (h.attrs.@"const" and !z.attrs.@"const") {
                out = out ++ line(path, "pointer constness", "a pointer to const", "a mutable pointer");
            }
            if (!h.attrs.@"const" and z.attrs.@"const" and flow == .out_of_zig) {
                out = out ++ line(path, "pointer constness", "a mutable pointer", "a pointer to const");
            }
        }
        if (h_opaque or z_opaque) return out;
        const ZChild = if (@typeInfo(z.child) == .array and @typeInfo(h.child) != .array)
            @typeInfo(z.child).array.child
        else
            z.child;
        return out ++ compare(path ++ " pointee", h.child, ZChild, flow, next);
    }

    if (isIntegerLike(H) or isIntegerLike(Z)) {
        if (!isIntegerLike(H) or !isIntegerLike(Z)) return mismatch;
        if (@sizeOf(H) != @sizeOf(Z)) return mismatch;
        if (@typeInfo(H) == .int and @typeInfo(Z) == .int and Z != c_char) {
            if (@typeInfo(H).int.signedness != @typeInfo(Z).int.signedness) return mismatch;
        }
        return "";
    }

    if (std.meta.activeTag(@typeInfo(H)) != std.meta.activeTag(@typeInfo(Z))) return mismatch;
    return switch (@typeInfo(H)) {
        .float => |h| if (h.bits == @typeInfo(Z).float.bits) "" else mismatch,
        .array => |h| if (h.len != @typeInfo(Z).array.len)
            line(path, "array length", number(h.len), number(@typeInfo(Z).array.len))
        else
            compare(path ++ " element", h.child, @typeInfo(Z).array.child, flow, next),
        .@"struct" => compareStruct(path, H, Z, flow, next),
        .@"union" => |h| blk: {
            const z = @typeInfo(Z).@"union";
            if (z.layout != .@"extern") break :blk line(path, "layout", "a C union", "a non-extern union " ++ @typeName(Z));
            var out = compareSizeAlign(path, H, Z);
            if (h.field_names.len != z.field_names.len) {
                break :blk out ++ line(path, "field count", number(h.field_names.len), number(z.field_names.len));
            }
            for (h.field_names, h.field_types, z.field_types) |hname, HF, ZF| {
                out = out ++ compare(path ++ "." ++ hname, HF, ZF, flow, next);
            }
            break :blk out;
        },
        .@"fn" => |h| compareFn(path, h, @typeInfo(Z).@"fn", flow, next),
        .void, .bool, .noreturn => "",
        else => mismatch,
    };
}

fn declNames(comptime T: type) []const [:0]const u8 {
    return switch (@typeInfo(T)) {
        .@"struct" => |st| st.decl_names,
        .@"union" => |un| un.decl_names,
        .@"enum" => |en| en.decl_names,
        .@"opaque" => |op| op.decl_names,
        else => &.{},
    };
}

fn collectNamespaces(comptime Root: type) []const type {
    var found: []const type = &.{Root};
    var next: usize = 0;
    while (next < found.len) : (next += 1) {
        const Space = found[next];
        search: for (declNames(Space)) |name| {
            if (std.mem.eql(u8, name, "std") or std.mem.eql(u8, name, "builtin")) continue;
            if (@TypeOf(@field(Space, name)) != type) continue;
            const Child = @field(Space, name);
            if (declNames(Child).len == 0) continue;
            for (found) |known| {
                if (known == Child) continue :search;
            }
            found = found ++ &[_]type{Child};
        }
    }
    return found;
}

fn isLayoutType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct" => |st| st.layout == .@"extern" and st.field_names.len > 0,
        .@"union" => |un| un.layout == .@"extern" and un.field_names.len > 0,
        else => false,
    };
}

const Candidate = struct { space: type, Decl: type };

fn canBeExport(comptime Decl: type) bool {
    return switch (@typeInfo(Decl)) {
        .@"fn" => |f| std.meta.activeTag(f.attrs.@"callconv") != .auto,
        .type => false,
        else => true,
    };
}

fn declarationsOf(comptime namespaces: []const type, comptime sym: []const u8) []const Candidate {
    var exportable: []const Candidate = &.{};
    var others: []const Candidate = &.{};
    for (namespaces) |Space| {
        if (!@hasDecl(Space, sym)) continue;
        const found: Candidate = .{ .space = Space, .Decl = @TypeOf(@field(Space, sym)) };
        if (canBeExport(found.Decl)) {
            exportable = exportable ++ &[_]Candidate{found};
        } else {
            others = others ++ &[_]Candidate{found};
        }
    }
    return if (exportable.len > 0) exportable else others;
}

fn disagreeing(comptime candidates: []const Candidate) ?Candidate {
    for (candidates[1..]) |candidate| {
        if (candidate.Decl != candidates[0].Decl) return candidate;
    }
    return null;
}

pub fn report(comptime Header: type, comptime ZigApi: type, comptime options: Options) []const u8 {
    @setEvalBranchQuota(10_000_000);
    const namespaces = collectNamespaces(ZigApi);
    var out: []const u8 = "";
    for (options.symbols) |sym| {
        if (contains(options.unverified, sym)) continue;
        if (!@hasDecl(Header, sym)) {
            out = out ++ "\n  " ++ sym ++ ": not declared by the header";
            continue;
        }
        const candidates = declarationsOf(namespaces, sym);
        if (candidates.len == 0) {
            out = out ++ "\n  " ++ sym ++ ": no pub declaration reachable from the library root module; make it reachable or list it in unverified_signatures";
            continue;
        }
        if (disagreeing(candidates)) |second| {
            out = out ++ "\n  " ++ sym ++ ": ambiguous, declared with different types in " ++ @typeName(candidates[0].space) ++
                " and " ++ @typeName(second.space) ++ "; rename the one that is not exported or list it in unverified_signatures";
            continue;
        }
        out = out ++ compare(sym, @TypeOf(@field(Header, sym)), candidates[0].Decl, .out_of_zig, &.{});
    }
    for (namespaces) |Space| {
        for (declNames(Space)) |name| {
            if (!@hasDecl(Header, name)) continue;
            if (@TypeOf(@field(Space, name)) != type or @TypeOf(@field(Header, name)) != type) continue;
            const H = @field(Header, name);
            const Z = @field(Space, name);
            if (isLayoutType(H)) out = out ++ compare(name, H, Z, .into_zig, &.{});
        }
    }
    return out;
}

pub fn check(comptime Header: type, comptime ZigApi: type, comptime options: Options) void {
    const problems = report(Header, ZigApi, options);
    if (problems.len > 0) @compileError("addCAbiAudit: header and Zig export signatures differ:" ++ problems);
}

const FakeHeader = struct {
    pub const point = extern struct { x: c_int, y: c_int };
    pub const node = extern struct { next: [*c]node, value: u32 };
    pub const handle = opaque {};
    pub fn add(_: u32, _: u32) callconv(.c) u32 {
        return 0;
    }
    pub fn sum(_: [*c]const point) callconv(.c) i64 {
        return 0;
    }
    pub fn walk(_: [*c]node) callconv(.c) void {}
    pub fn open(_: [*c]const u8, _: usize) callconv(.c) ?*handle {
        return null;
    }
    pub fn each(_: ?*const fn (?*anyopaque, u32) callconv(.c) void) callconv(.c) void {}
    pub fn mode(_: c_uint) callconv(.c) void {}
};

const GoodApi = struct {
    pub const inner = struct {
        pub const point = extern struct { x: i32, y: i32 };
        pub const Node = extern struct { next: ?*Node, value: u32 };
        pub const Handle = struct { fd: i32 };
        pub const Mode = enum(c_int) { a, b };
        pub fn add(_: u32, _: u32) callconv(.c) u32 {
            return 0;
        }
        pub fn sum(_: *const point) callconv(.c) i64 {
            return 0;
        }
        pub fn walk(_: ?*Node) callconv(.c) void {}
        pub fn open(_: [*]const u8, _: usize) callconv(.c) ?*Handle {
            return null;
        }
        pub fn each(_: *const fn (?*anyopaque, u32) callconv(.c) void) callconv(.c) void {}
        pub fn mode(_: Mode) callconv(.c) void {}
    };
};

test "equivalent C and Zig signatures compare equal through nested namespaces" {
    const problems = comptime report(FakeHeader, GoodApi, .{
        .symbols = &.{ "add", "sum", "walk", "open", "each", "mode" },
    });
    try std.testing.expectEqualStrings("", problems);
}

test "width, sign, count, const, convention and layout changes are each reported" {
    const BadApi = struct {
        pub const point = extern struct { y: i32, x: i32 };
        pub const node = extern struct { value: u32, next: ?*anyopaque };
        pub fn add(_: u64, _: i32) callconv(.c) u64 {
            return 0;
        }
        pub fn sum(_: *point) callconv(.c) i64 {
            return 0;
        }
        pub fn walk() callconv(.c) void {}
        pub fn mode(_: c_uint) void {}
    };
    const problems = comptime report(FakeHeader, BadApi, .{
        .symbols = &.{ "add", "sum", "walk", "mode", "open", "missing", "each" },
        .unverified = &.{"each"},
    });
    for ([_][]const u8{
        "add return type: type differs: header has u32, Zig has u64",
        "add parameter 1: type differs: header has u32, Zig has u64",
        "add parameter 2: type differs: header has u32, Zig has i32",
        "sum parameter 1: pointer constness differs",
        "sum parameter 1 pointee.x: field order differs: header has x, Zig has y",
        "walk: parameter count differs: header has 1, Zig has 0",
        "mode: calling convention differs",
        "open: no pub declaration reachable",
        "missing: not declared by the header",
        "node.value: type differs: header has u32, Zig has ?*anyopaque",
    }) |needle| {
        if (std.mem.find(u8, problems, needle) == null) {
            std.debug.print("missing '{s}' in:{s}\n", .{ needle, problems });
            return error.MissingMismatchReport;
        }
    }
    try std.testing.expect(std.mem.find(u8, problems, "\n  each") == null);
}

fn expectReport(problems: []const u8, needles: []const []const u8) !void {
    var rest = problems;
    var lines: usize = 0;
    while (std.mem.findScalar(u8, rest, '\n')) |at| : (lines += 1) rest = rest[at + 1 ..];
    errdefer std.debug.print("report was:{s}\n", .{problems});
    for (needles) |needle| try std.testing.expect(std.mem.find(u8, problems, needle) != null);
    try std.testing.expectEqual(needles.len, lines);
}

test "constness is checked in the direction the pointer travels" {
    const slot = i32;
    const Header = struct {
        pub const pair = extern struct { p: [*c]slot };
        pub fn writable_result() callconv(.c) [*c]slot {
            return null;
        }
        pub fn const_result() callconv(.c) [*c]const slot {
            return null;
        }
        pub fn writable_argument(_: [*c]slot) callconv(.c) void {}
        pub fn nested_result() callconv(.c) [*c][*c]slot {
            return null;
        }
        pub fn struct_result() callconv(.c) pair {
            return .{ .p = null };
        }
        pub fn callback(_: ?*const fn ([*c]slot) callconv(.c) [*c]slot) callconv(.c) void {}
    };
    const Api = struct {
        const Pair = extern struct { p: ?*const slot };
        pub fn writable_result() callconv(.c) ?*const slot {
            return null;
        }
        pub fn const_result() callconv(.c) ?*const slot {
            return null;
        }
        pub fn writable_argument(_: ?*const slot) callconv(.c) void {}
        pub fn nested_result() callconv(.c) ?*?*const slot {
            return null;
        }
        pub fn struct_result() callconv(.c) Pair {
            return .{ .p = null };
        }
        pub fn callback(_: *const fn (*const slot) callconv(.c) ?*const slot) callconv(.c) void {}
    };
    const differs = "pointer constness differs: header has a mutable pointer, Zig has a pointer to const";
    try expectReport(comptime report(Header, Api, .{
        .symbols = &.{ "writable_result", "const_result", "writable_argument", "nested_result", "struct_result", "callback" },
    }), &.{
        "writable_result return type: " ++ differs,
        "nested_result return type pointee: " ++ differs,
        "struct_result return type.p: " ++ differs,
        "callback parameter 1 pointee parameter 1: " ++ differs,
    });
}

test "a same-named declaration is never mistaken for the export" {
    const Header = struct {
        pub fn add(_: u32) callconv(.c) u32 {
            return 0;
        }
    };
    const Exported = struct {
        pub fn add(_: u64) callconv(.c) u64 {
            return 0;
        }
    };
    const Matching = struct {
        pub fn add(_: u32) callconv(.c) u32 {
            return 0;
        }
    };
    const Ambiguous = struct {
        pub const api = Exported;
        pub fn add(_: u32) callconv(.c) u32 {
            return 0;
        }
    };
    const ZigWrapper = struct {
        pub const api = Exported;
        pub fn add(_: u32) u32 {
            return 0;
        }
    };
    const Reexport = struct {
        pub const api = Matching;
        pub const add = Matching.add;
    };
    const Shadowed = struct {
        pub const api = Matching;
        pub const add = struct {};
    };
    const options: Options = .{ .symbols = &.{"add"} };
    try expectReport(comptime report(Header, Ambiguous, options), &.{"add: ambiguous, declared with different types in "});
    try expectReport(comptime report(Header, ZigWrapper, options), &.{
        "add return type: type differs: header has u32, Zig has u64",
        "add parameter 1: type differs: header has u32, Zig has u64",
    });
    try expectReport(comptime report(Header, Reexport, options), &.{});
    try expectReport(comptime report(Header, Shadowed, options), &.{});
    try expectReport(comptime report(Header, Ambiguous, .{ .symbols = &.{"add"}, .unverified = &.{"add"} }), &.{});
}
