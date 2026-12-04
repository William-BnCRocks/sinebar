const std = @import("std");

pub const default_seed: u64 = 0x517e_ba70_c401_c0de;

/// Returns `true` at comptime if `T` can be hashed and compared by `canonicalHash`
/// and `canonicalEql` without triggering a compile error.
///
/// Raw pointers (`*T`, `[*]T`, `[*c]T`) and unnormalized slices (`[]T`, `[]const T`)
/// return `false` unless the enclosing struct, union, or enum provides an explicit
/// `pub fn canonicalView(self: ...) ...` hook. Inside the type returned by
/// `canonicalView`, read-only or mutable slices `[]const Elem` / `[]Elem` of canonical
/// value elements are permitted (hashed with an explicit 64-bit length prefix plus
/// each element in index order), while single-item and many-item pointers remain forbidden.
pub fn isCanonicalType(comptime T: type) bool {
    return isCanonicalTypeImpl(T, false);
}

fn isCanonicalTypeImpl(comptime T: type, comptime in_canonical_view: bool) bool {
    return switch (@typeInfo(T)) {
        .void, .bool, .float, .error_set => true,
        .int => |info| info.bits <= 128,
        .optional => |opt| isCanonicalTypeImpl(opt.child, in_canonical_view),
        .error_union => |eu| isCanonicalTypeImpl(eu.payload, in_canonical_view),
        .array => |arr| isCanonicalTypeImpl(arr.child, in_canonical_view),
        .vector => |vec| isCanonicalTypeImpl(vec.child, in_canonical_view),
        .@"enum" => |en| blk: {
            if (@hasDecl(T, "canonicalView")) {
                if (!hasValidCanonicalViewSig(T)) break :blk false;
                const ViewT = CanonicalViewReturnType(T);
                if (ViewT == T) break :blk false;
                break :blk isCanonicalTypeImpl(ViewT, true);
            }
            break :blk isCanonicalTypeImpl(en.tag_type, in_canonical_view);
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => in_canonical_view and !ptr.attrs.@"allowzero" and isCanonicalTypeImpl(ptr.child, in_canonical_view),
            .one, .many, .c => false,
        },
        .@"struct" => |st| blk: {
            if (@hasDecl(T, "canonicalView")) {
                if (!hasValidCanonicalViewSig(T)) break :blk false;
                const ViewT = CanonicalViewReturnType(T);
                if (ViewT == T) break :blk false;
                break :blk isCanonicalTypeImpl(ViewT, true);
            }
            inline for (st.field_types) |FieldT| {
                if (!isCanonicalTypeImpl(FieldT, in_canonical_view)) break :blk false;
            }
            break :blk true;
        },
        .@"union" => |un| blk: {
            if (@hasDecl(T, "canonicalView")) {
                if (!hasValidCanonicalViewSig(T)) break :blk false;
                const ViewT = CanonicalViewReturnType(T);
                if (ViewT == T) break :blk false;
                break :blk isCanonicalTypeImpl(ViewT, true);
            }
            const Tag = un.tag_type orelse break :blk false;
            if (!isCanonicalTypeImpl(Tag, in_canonical_view)) break :blk false;
            inline for (un.field_types) |FieldT| {
                if (!isCanonicalTypeImpl(FieldT, in_canonical_view)) break :blk false;
            }
            break :blk true;
        },
        else => false,
    };
}

fn hasValidCanonicalViewSig(comptime T: type) bool {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView));
    if (fn_info != .@"fn") return false;
    if (fn_info.@"fn".param_types.len != 1) return false;
    if (fn_info.@"fn".return_type == null) return false;
    const ParamT = fn_info.@"fn".param_types[0] orelse return true;
    return ParamT == T or ParamT == *const T;
}

fn CanonicalViewReturnType(comptime T: type) type {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView));
    if (fn_info != .@"fn") {
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must be a function");
    }
    if (fn_info.@"fn".param_types.len != 1) {
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must accept 1 receiver parameter");
    }
    return fn_info.@"fn".return_type orelse
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must have a concrete return type");
}

fn invokeCanonicalView(value: anytype) CanonicalViewReturnType(@TypeOf(value)) {
    const T = @TypeOf(value);
    const fn_info = @typeInfo(@TypeOf(T.canonicalView)).@"fn";
    const ParamT = fn_info.param_types[0] orelse return T.canonicalView(value);
    if (ParamT == T) {
        return T.canonicalView(value);
    }
    if (ParamT == *const T) {
        return T.canonicalView(&value);
    }
    @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView parameter must be " ++ @typeName(T) ++ " or *const " ++ @typeName(T));
}

fn validateCanonicalType(comptime T: type, comptime in_canonical_view: bool) void {
    switch (@typeInfo(T)) {
        .void, .bool, .float, .error_set => {},
        .int => |info| {
            if (info.bits > 128) {
                @compileError("canonicalHash: integer width > 128 bits is not supported: " ++ @typeName(T));
            }
        },
        .optional => |opt| validateCanonicalType(opt.child, in_canonical_view),
        .error_union => |eu| validateCanonicalType(eu.payload, in_canonical_view),
        .array => |arr| validateCanonicalType(arr.child, in_canonical_view),
        .vector => |vec| validateCanonicalType(vec.child, in_canonical_view),
        .@"enum" => |en| {
            if (@hasDecl(T, "canonicalView")) {
                const ViewT = CanonicalViewReturnType(T);
                if (ViewT == T) {
                    @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must not return Self directly");
                }
                validateCanonicalType(ViewT, true);
                return;
            }
            validateCanonicalType(en.tag_type, in_canonical_view);
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => {
                if (!in_canonical_view) {
                    @compileError(
                        "canonicalHash: unnormalized slice '" ++ @typeName(T) ++
                            "' is forbidden in canonical state; use fixed-capacity value storage or provide pub fn canonicalView",
                    );
                }
                if (ptr.attrs.@"allowzero") {
                    @compileError("canonicalHash: allowzero slices are forbidden in canonicalView: " ++ @typeName(T));
                }
                validateCanonicalType(ptr.child, true);
            },
            .one, .many, .c => @compileError(
                "canonicalHash: raw pointer '" ++ @typeName(T) ++
                    "' is forbidden in canonical state; provide a value projection via pub fn canonicalView",
            ),
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "canonicalView")) {
                const ViewT = CanonicalViewReturnType(T);
                if (ViewT == T) {
                    @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must not return Self directly");
                }
                validateCanonicalType(ViewT, true);
                return;
            }
            inline for (st.field_types) |FieldT| {
                validateCanonicalType(FieldT, in_canonical_view);
            }
        },
        .@"union" => |un| {
            if (@hasDecl(T, "canonicalView")) {
                const ViewT = CanonicalViewReturnType(T);
                if (ViewT == T) {
                    @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must not return Self directly");
                }
                validateCanonicalType(ViewT, true);
                return;
            }
            const Tag = un.tag_type orelse {
                @compileError("canonicalHash: untagged union '" ++ @typeName(T) ++ "' requires a tag or pub fn canonicalView");
            };
            validateCanonicalType(Tag, in_canonical_view);
            inline for (un.field_types) |FieldT| {
                validateCanonicalType(FieldT, in_canonical_view);
            }
        },
        else => @compileError("canonicalHash: unsupported non-canonical type '" ++ @typeName(T) ++ "'"),
    }
}

/// Computes a deterministic 64-bit canonical hash for `value` using the default seed.
/// Fails at compile time if `@TypeOf(value)` contains raw pointers or unnormalized slices
/// without an explicit `canonicalView()` hook.
pub fn canonicalHash(value: anytype) u64 {
    return canonicalHashWithSeed(value, default_seed);
}

/// Computes a deterministic 64-bit canonical hash for `value` using `seed`.
pub fn canonicalHashWithSeed(value: anytype, seed: u64) u64 {
    const T = @TypeOf(value);
    comptime validateCanonicalType(T, false);
    var hasher = std.hash.Wyhash.init(seed);
    hashValueInto(&hasher, T, value, false);
    return hasher.final();
}

/// Feeds the canonical representation of `value` into `hasher`.
pub fn hashValue(hasher: *std.hash.Wyhash, value: anytype) void {
    const T = @TypeOf(value);
    comptime validateCanonicalType(T, false);
    hashValueInto(hasher, T, value, false);
}

fn hashU64Le(hasher: *std.hash.Wyhash, v: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, .little);
    hasher.update(&buf);
}

fn hashIntCanonical(hasher: *std.hash.Wyhash, comptime T: type, value: T) void {
    if (T == usize) {
        hashU64Le(hasher, @intCast(value));
        return;
    }
    if (T == isize) {
        const signed64: i64 = @intCast(value);
        hashU64Le(hasher, @bitCast(signed64));
        return;
    }
    const info = @typeInfo(T).int;
    if (info.bits == 0) {
        hasher.update(&[_]u8{0});
        return;
    }
    comptime std.debug.assert(info.bits <= 128);
    const UnsignedRaw = @Int(.unsigned, info.bits);
    const raw_bits: UnsignedRaw = @bitCast(value);
    const byte_count = comptime (info.bits + 7) / 8;
    const PaddedUnsigned = @Int(.unsigned, byte_count * 8);
    const padded: PaddedUnsigned = @intCast(raw_bits);
    var buf: [byte_count]u8 = undefined;
    std.mem.writeInt(PaddedUnsigned, &buf, padded, .little);
    hasher.update(&buf);
}

fn hashValueInto(
    hasher: *std.hash.Wyhash,
    comptime T: type,
    value: T,
    comptime in_canonical_view: bool,
) void {
    switch (@typeInfo(T)) {
        .void => hasher.update(&[_]u8{0}),
        .bool => hasher.update(&[_]u8{@intFromBool(value)}),
        .int => hashIntCanonical(hasher, T, value),
        .float => |fl| {
            const IntBits = @Int(.unsigned, fl.bits);
            const raw: IntBits = @bitCast(value);
            hashIntCanonical(hasher, IntBits, raw);
        },
        .@"enum" => |en| {
            if (@hasDecl(T, "canonicalView")) {
                const view = invokeCanonicalView(value);
                hashValueInto(hasher, @TypeOf(view), view, true);
                return;
            }
            const tag_int: en.tag_type = @backingInt(value);
            hashIntCanonical(hasher, en.tag_type, tag_int);
        },
        .error_set => {
            const name = @errorName(value);
            hashU64Le(hasher, @intCast(name.len));
            hasher.update(name);
        },
        .optional => |opt| {
            if (value) |payload| {
                hasher.update(&[_]u8{1});
                hashValueInto(hasher, opt.child, payload, in_canonical_view);
            } else {
                hasher.update(&[_]u8{0});
            }
        },
        .error_union => |eu| {
            if (value) |payload| {
                hasher.update(&[_]u8{1});
                hashValueInto(hasher, eu.payload, payload, in_canonical_view);
            } else |err| {
                hasher.update(&[_]u8{0});
                hashValueInto(hasher, anyerror, err, in_canonical_view);
            }
        },
        .array => |arr| {
            if (arr.child == u8) {
                hasher.update(&value);
            } else {
                for (value) |elem| {
                    hashValueInto(hasher, arr.child, elem, in_canonical_view);
                }
            }
        },
        .vector => |vec| {
            var i: usize = 0;
            while (i < vec.len) : (i += 1) {
                hashValueInto(hasher, vec.child, value[i], in_canonical_view);
            }
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => {
                if (!in_canonical_view) unreachable;
                hashU64Le(hasher, @intCast(value.len));
                if (ptr.child == u8) {
                    hasher.update(value);
                } else {
                    for (value) |elem| {
                        hashValueInto(hasher, ptr.child, elem, true);
                    }
                }
            },
            .one, .many, .c => unreachable,
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "canonicalView")) {
                const view = invokeCanonicalView(value);
                hashValueInto(hasher, @TypeOf(view), view, true);
                return;
            }
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                hashValueInto(hasher, FieldT, @field(value, field_name), in_canonical_view);
            }
        },
        .@"union" => |un| {
            if (@hasDecl(T, "canonicalView")) {
                const view = invokeCanonicalView(value);
                hashValueInto(hasher, @TypeOf(view), view, true);
                return;
            }
            const Tag = un.tag_type.?;
            const active_tag: Tag = value;
            hashValueInto(hasher, Tag, active_tag, in_canonical_view);
            switch (value) {
                inline else => |payload| {
                    hashValueInto(hasher, @TypeOf(payload), payload, in_canonical_view);
                },
            }
        },
        else => unreachable,
    }
}

/// Compares two canonical states for exact structural equality, honoring any
/// `canonicalView()` hook and comparing floats by exact IEEE-754 bit pattern so
/// `canonicalEql(a, b) => canonicalHash(a) == canonicalHash(b)` always holds.
pub fn canonicalEql(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    comptime validateCanonicalType(T, false);
    return canonicalEqlImpl(T, a, b, false);
}

fn canonicalEqlImpl(
    comptime T: type,
    a: T,
    b: T,
    comptime in_canonical_view: bool,
) bool {
    return switch (@typeInfo(T)) {
        .void => true,
        .bool, .int, .error_set => a == b,
        .float => |fl| {
            const IntBits = @Int(.unsigned, fl.bits);
            return @as(IntBits, @bitCast(a)) == @as(IntBits, @bitCast(b));
        },
        .@"enum" => {
            if (@hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalView(a);
                const vb = invokeCanonicalView(b);
                return canonicalEqlImpl(@TypeOf(va), va, vb, true);
            }
            return @backingInt(a) == @backingInt(b);
        },
        .optional => |opt| {
            if (a) |pa| {
                const pb = b orelse return false;
                return canonicalEqlImpl(opt.child, pa, pb, in_canonical_view);
            }
            return b == null;
        },
        .error_union => |eu| {
            if (a) |pa| {
                const pb = b catch return false;
                return canonicalEqlImpl(eu.payload, pa, pb, in_canonical_view);
            } else |ea| {
                if (b) |_| return false else |eb| return ea == eb;
            }
        },
        .array => |arr| {
            if (arr.child == u8) {
                return std.mem.eql(u8, &a, &b);
            }
            for (a, b) |ea, eb| {
                if (!canonicalEqlImpl(arr.child, ea, eb, in_canonical_view)) return false;
            }
            return true;
        },
        .vector => |vec| {
            var i: usize = 0;
            while (i < vec.len) : (i += 1) {
                if (!canonicalEqlImpl(vec.child, a[i], b[i], in_canonical_view)) return false;
            }
            return true;
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => {
                if (!in_canonical_view) unreachable;
                if (a.len != b.len) return false;
                if (ptr.child == u8) {
                    return std.mem.eql(u8, a, b);
                }
                for (a, b) |ea, eb| {
                    if (!canonicalEqlImpl(ptr.child, ea, eb, true)) return false;
                }
                return true;
            },
            .one, .many, .c => unreachable,
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalView(a);
                const vb = invokeCanonicalView(b);
                return canonicalEqlImpl(@TypeOf(va), va, vb, true);
            }
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                if (!canonicalEqlImpl(FieldT, @field(a, field_name), @field(b, field_name), in_canonical_view)) {
                    return false;
                }
            }
            return true;
        },
        .@"union" => |un| {
            if (@hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalView(a);
                const vb = invokeCanonicalView(b);
                return canonicalEqlImpl(@TypeOf(va), va, vb, true);
            }
            const Tag = un.tag_type.?;
            const tag_a: Tag = a;
            const tag_b: Tag = b;
            if (@backingInt(tag_a) != @backingInt(tag_b)) return false;
            return switch (a) {
                inline else => |pa, active_tag| {
                    const pb = @field(b, @tagName(active_tag));
                    return canonicalEqlImpl(@TypeOf(pa), pa, pb, in_canonical_view);
                },
            };
        },
        else => unreachable,
    };
}

/// `std.ArrayHashMap` context backed by `canonicalHash` and `canonicalEql`.
pub fn CanonicalHashContext(comptime T: type) type {
    comptime validateCanonicalType(T, false);
    return struct {
        pub fn hash(self: @This(), key: T) u32 {
            _ = self;
            const h64 = canonicalHash(key);
            return @truncate(h64 ^ (h64 >> 32));
        }

        pub fn eql(self: @This(), a: T, b: T, b_index: usize) bool {
            _ = self;
            _ = b_index;
            return canonicalEql(a, b);
        }
    };
}

test "canonicalHash and canonicalEql deterministic value hashing and canonicalView support" {
    const Tag = enum(u8) { idle = 0, active = 1 };
    const Action = union(Tag) {
        idle: void,
        active: struct {
            node_id: u16,
            generation: u64,
            flag: bool,
        },
    };

    const s1 = Action{ .active = .{ .node_id = 3, .generation = 42, .flag = true } };
    const s2 = Action{ .active = .{ .node_id = 3, .generation = 42, .flag = true } };
    const s3 = Action{ .active = .{ .node_id = 3, .generation = 43, .flag = true } };

    try std.testing.expectEqual(canonicalHash(s1), canonicalHash(s2));
    try std.testing.expect(canonicalEql(s1, s2));
    try std.testing.expect(canonicalHash(s1) != canonicalHash(s3));
    try std.testing.expect(!canonicalEql(s1, s3));

    // Bounded buffer state using canonicalView() to normalize unused tail capacity
    const BoundedNameState = struct {
        buf: [16]u8 = @splat(0),
        len: u8 = 0,
        epoch: u32 = 0,

        pub const View = struct {
            active_bytes: []const u8,
            epoch: u32,
        };

        pub fn canonicalView(self: *const @This()) View {
            return .{
                .active_bytes = self.buf[0..self.len],
                .epoch = self.epoch,
            };
        }
    };

    var b1 = BoundedNameState{ .len = 4, .epoch = 7 };
    @memcpy(b1.buf[0..4], "node");
    b1.buf[10] = 0xaa; // garbage past len

    var b2 = BoundedNameState{ .len = 4, .epoch = 7 };
    @memcpy(b2.buf[0..4], "node");
    b2.buf[10] = 0xff; // different garbage past len

    try std.testing.expect(isCanonicalType(BoundedNameState));
    try std.testing.expectEqual(canonicalHash(b1), canonicalHash(b2));
    try std.testing.expect(canonicalEql(b1, b2));
}

test "isCanonicalType rejects raw pointers, unnormalized slices, >128-bit ints, and bad enum canonicalView" {
    const BadPtrState = struct {
        counter: u32,
        ptr: *const u32,
    };
    const BadSliceState = struct {
        name: []const u8,
    };
    const BadViewReturningPtr = struct {
        ptr: *const u32,
        pub fn canonicalView(self: @This()) *const u32 {
            return self.ptr;
        }
    };
    const BadEnumWithPtrView = enum(u8) {
        a = 0,
        pub fn canonicalView(self: @This()) *const u8 {
            _ = self;
            return &@as(u8, 0);
        }
    };
    const BadEnumSelfView = enum(u8) {
        a = 0,
        pub fn canonicalView(self: @This()) @This() {
            return self;
        }
    };

    try std.testing.expect(!isCanonicalType(*u32));
    try std.testing.expect(!isCanonicalType([]const u8));
    try std.testing.expect(!isCanonicalType(u256));
    try std.testing.expect(!isCanonicalType(BadPtrState));
    try std.testing.expect(!isCanonicalType(BadSliceState));
    try std.testing.expect(!isCanonicalType(BadViewReturningPtr));
    try std.testing.expect(!isCanonicalType(BadEnumWithPtrView));
    try std.testing.expect(!isCanonicalType(BadEnumSelfView));
}
