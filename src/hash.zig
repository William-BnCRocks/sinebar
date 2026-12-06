const std = @import("std");

pub const default_seed: u64 = 0x517e_ba70_c401_c0de;

/// Returns `true` at comptime if `T` can be hashed and compared by `canonicalHash`
/// and `canonicalEql` without triggering a compile error.
///
/// Raw pointers (`*T`, `[*]T`, `[*c]T`) and unnormalized slices (`[]T`, `[]const T`)
/// return `false` unless the enclosing struct, union, or enum provides an explicit
/// `pub fn canonicalView(self: ...) ...` hook. Inside the type returned by
/// `canonicalView`, non-volatile, non-allowzero slices `[]const Elem` / `[]Elem` of
/// canonical value elements are permitted (hashed with an explicit 64-bit length prefix
/// plus each element in index order), while single-item and many-item pointers remain forbidden.
pub fn isCanonicalType(comptime T: type) bool {
    return isCanonicalTypeImpl(T, false, &.{});
}

fn typeInSlice(comptime haystack: []const type, comptime needle: type) bool {
    inline for (haystack) |item| {
        if (item == needle) return true;
    }
    return false;
}

fn isCanonicalTypeImpl(
    comptime T: type,
    comptime in_canonical_view: bool,
    comptime active_stack: []const type,
) bool {
    if (comptime typeInSlice(active_stack, T)) return false;
    const next_stack = active_stack ++ &[_]type{T};

    return switch (@typeInfo(T)) {
        .void, .bool, .float, .error_set => true,
        .int => |info| info.bits <= 128,
        .optional => |opt| isCanonicalTypeImpl(opt.child, in_canonical_view, next_stack),
        .error_union => |eu| isCanonicalTypeImpl(eu.payload, in_canonical_view, next_stack),
        .array => |arr| isCanonicalTypeImpl(arr.child, in_canonical_view, next_stack),
        .vector => |vec| isCanonicalTypeImpl(vec.child, in_canonical_view, next_stack),
        .@"enum" => |en| blk: {
            if (@hasDecl(T, "canonicalView")) {
                if (comptime !hasValidCanonicalViewSig(T)) break :blk false;
                const ViewT = CanonicalViewReturnType(T);
                break :blk isCanonicalTypeImpl(ViewT, true, next_stack);
            }
            break :blk isCanonicalTypeImpl(en.tag_type, in_canonical_view, next_stack);
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => in_canonical_view and !ptr.attrs.@"allowzero" and !ptr.attrs.@"volatile" and isCanonicalTypeImpl(ptr.child, in_canonical_view, next_stack),
            .one, .many, .c => false,
        },
        .@"struct" => |st| blk: {
            if (@hasDecl(T, "canonicalView")) {
                if (comptime !hasValidCanonicalViewSig(T)) break :blk false;
                const ViewT = CanonicalViewReturnType(T);
                break :blk isCanonicalTypeImpl(ViewT, true, next_stack);
            }
            inline for (st.field_types) |FieldT| {
                if (!isCanonicalTypeImpl(FieldT, in_canonical_view, next_stack)) break :blk false;
            }
            break :blk true;
        },
        .@"union" => |un| blk: {
            if (@hasDecl(T, "canonicalView")) {
                if (comptime !hasValidCanonicalViewSig(T)) break :blk false;
                const ViewT = CanonicalViewReturnType(T);
                break :blk isCanonicalTypeImpl(ViewT, true, next_stack);
            }
            const Tag = un.tag_type orelse break :blk false;
            if (!isCanonicalTypeImpl(Tag, in_canonical_view, next_stack)) break :blk false;
            inline for (un.field_types) |FieldT| {
                if (!isCanonicalTypeImpl(FieldT, in_canonical_view, next_stack)) break :blk false;
            }
            break :blk true;
        },
        else => false,
    };
}

fn typeContainsSlice(comptime V: type, comptime active_stack: []const type) bool {
    if (comptime typeInSlice(active_stack, V)) return false;
    const next_stack = active_stack ++ &[_]type{V};

    return switch (@typeInfo(V)) {
        .pointer => |ptr| ptr.size == .slice,
        .optional => |opt| typeContainsSlice(opt.child, next_stack),
        .error_union => |eu| typeContainsSlice(eu.payload, next_stack),
        .array => |arr| typeContainsSlice(arr.child, next_stack),
        .vector => |vec| typeContainsSlice(vec.child, next_stack),
        .@"struct" => |st| blk: {
            inline for (st.field_types) |FieldT| {
                if (typeContainsSlice(FieldT, next_stack)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |un| blk: {
            inline for (un.field_types) |FieldT| {
                if (typeContainsSlice(FieldT, next_stack)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn hasValidCanonicalViewSig(comptime T: type) bool {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView));
    if (fn_info != .@"fn") return false;
    if (fn_info.@"fn".is_generic) return false;
    if (fn_info.@"fn".param_types.len != 1) return false;
    const ViewT = fn_info.@"fn".return_type orelse return false;
    const ParamT = fn_info.@"fn".param_types[0] orelse return false;
    if (ParamT == *const T) return true;
    if (ParamT == T) return !typeContainsSlice(ViewT, &[_]type{T});
    return false;
}

fn CanonicalViewReturnType(comptime T: type) type {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView));
    if (fn_info != .@"fn") {
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must be a function");
    }
    if (fn_info.@"fn".is_generic) {
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must accept a concrete runtime receiver (" ++ @typeName(T) ++ " or *const " ++ @typeName(T) ++ ")");
    }
    if (fn_info.@"fn".param_types.len != 1) {
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must accept 1 receiver parameter");
    }
    const ParamT = fn_info.@"fn".param_types[0] orelse
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must accept a concrete runtime receiver");
    if (ParamT != T and ParamT != *const T) {
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView parameter must be " ++ @typeName(T) ++ " or *const " ++ @typeName(T));
    }
    const ViewT = fn_info.@"fn".return_type orelse
        @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView must have a concrete return type");
    if (ParamT == T and typeContainsSlice(ViewT, &[_]type{T})) {
        @compileError(
            "canonicalHash: " ++ @typeName(T) ++
                ".canonicalView returns a slice-bearing view and must accept *const " ++
                @typeName(T) ++ " instead of by-value " ++ @typeName(T),
        );
    }
    return ViewT;
}

fn invokeCanonicalView(comptime T: type, value_ptr: *const T) CanonicalViewReturnType(T) {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView)).@"fn";
    const ParamT = fn_info.param_types[0].?;
    if (ParamT == T) {
        return T.canonicalView(value_ptr.*);
    }
    if (ParamT == *const T) {
        return T.canonicalView(value_ptr);
    }
    @compileError("canonicalHash: " ++ @typeName(T) ++ ".canonicalView parameter must be " ++ @typeName(T) ++ " or *const " ++ @typeName(T));
}

fn validateCanonicalType(
    comptime T: type,
    comptime in_canonical_view: bool,
    comptime active_stack: []const type,
) void {
    if (comptime typeInSlice(active_stack, T)) {
        @compileError("canonicalHash: cyclic canonicalView or recursive type detected involving " ++ @typeName(T));
    }
    const next_stack = active_stack ++ &[_]type{T};

    switch (@typeInfo(T)) {
        .void, .bool, .float, .error_set => {},
        .int => |info| {
            if (info.bits > 128) {
                @compileError("canonicalHash: integer width > 128 bits is not supported: " ++ @typeName(T));
            }
        },
        .optional => |opt| validateCanonicalType(opt.child, in_canonical_view, next_stack),
        .error_union => |eu| validateCanonicalType(eu.payload, in_canonical_view, next_stack),
        .array => |arr| validateCanonicalType(arr.child, in_canonical_view, next_stack),
        .vector => |vec| validateCanonicalType(vec.child, in_canonical_view, next_stack),
        .@"enum" => |en| {
            if (@hasDecl(T, "canonicalView")) {
                const ViewT = CanonicalViewReturnType(T);
                validateCanonicalType(ViewT, true, next_stack);
                return;
            }
            validateCanonicalType(en.tag_type, in_canonical_view, next_stack);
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
                if (ptr.attrs.@"volatile") {
                    @compileError("canonicalHash: volatile slices are forbidden in canonicalView: " ++ @typeName(T));
                }
                validateCanonicalType(ptr.child, true, next_stack);
            },
            .one, .many, .c => @compileError(
                "canonicalHash: raw pointer '" ++ @typeName(T) ++
                    "' is forbidden in canonical state; provide a value projection via pub fn canonicalView",
            ),
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "canonicalView")) {
                const ViewT = CanonicalViewReturnType(T);
                validateCanonicalType(ViewT, true, next_stack);
                return;
            }
            inline for (st.field_types) |FieldT| {
                validateCanonicalType(FieldT, in_canonical_view, next_stack);
            }
        },
        .@"union" => |un| {
            if (@hasDecl(T, "canonicalView")) {
                const ViewT = CanonicalViewReturnType(T);
                validateCanonicalType(ViewT, true, next_stack);
                return;
            }
            const Tag = un.tag_type orelse {
                @compileError("canonicalHash: untagged union '" ++ @typeName(T) ++ "' requires a tag or pub fn canonicalView");
            };
            validateCanonicalType(Tag, in_canonical_view, next_stack);
            inline for (un.field_types) |FieldT| {
                validateCanonicalType(FieldT, in_canonical_view, next_stack);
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
    comptime validateCanonicalType(T, false, &.{});
    var hasher = std.hash.Wyhash.init(seed);
    hashValueInto(&hasher, T, &value, false);
    return hasher.final();
}

/// Feeds the canonical representation of `value` into `hasher`.
pub fn hashValue(hasher: *std.hash.Wyhash, value: anytype) void {
    const T = @TypeOf(value);
    comptime validateCanonicalType(T, false, &.{});
    hashValueInto(hasher, T, &value, false);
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
    value_ptr: *const T,
    comptime in_canonical_view: bool,
) void {
    switch (@typeInfo(T)) {
        .void => hasher.update(&[_]u8{0}),
        .bool => hasher.update(&[_]u8{@intFromBool(value_ptr.*)}),
        .int => hashIntCanonical(hasher, T, value_ptr.*),
        .float => |fl| {
            const IntBits = @Int(.unsigned, fl.bits);
            const raw: IntBits = @bitCast(value_ptr.*);
            hashIntCanonical(hasher, IntBits, raw);
        },
        .@"enum" => |en| {
            if (@hasDecl(T, "canonicalView")) {
                const view = invokeCanonicalView(T, value_ptr);
                hashValueInto(hasher, @TypeOf(view), &view, true);
                return;
            }
            const tag_int: en.tag_type = @backingInt(value_ptr.*);
            hashIntCanonical(hasher, en.tag_type, tag_int);
        },
        .error_set => {
            const name = @errorName(value_ptr.*);
            hashU64Le(hasher, @intCast(name.len));
            hasher.update(name);
        },
        .optional => |opt| {
            if (value_ptr.*) |*payload| {
                hasher.update(&[_]u8{1});
                hashValueInto(hasher, opt.child, payload, in_canonical_view);
            } else {
                hasher.update(&[_]u8{0});
            }
        },
        .error_union => |eu| {
            if (value_ptr.*) |*payload| {
                hasher.update(&[_]u8{1});
                hashValueInto(hasher, eu.payload, payload, in_canonical_view);
            } else |err| {
                hasher.update(&[_]u8{0});
                hashValueInto(hasher, anyerror, &err, in_canonical_view);
            }
        },
        .array => |arr| {
            if (arr.child == u8) {
                hasher.update(value_ptr);
            } else {
                for (value_ptr) |*elem| {
                    hashValueInto(hasher, arr.child, elem, in_canonical_view);
                }
            }
        },
        .vector => |vec| {
            var i: usize = 0;
            while (i < vec.len) : (i += 1) {
                const elem = value_ptr.*[i];
                hashValueInto(hasher, vec.child, &elem, in_canonical_view);
            }
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => {
                if (!in_canonical_view) unreachable;
                const slice = value_ptr.*;
                hashU64Le(hasher, @intCast(slice.len));
                if (ptr.child == u8) {
                    hasher.update(slice);
                } else {
                    for (slice) |*elem| {
                        if (comptime @TypeOf(elem) == *const ptr.child or @TypeOf(elem) == *ptr.child) {
                            hashValueInto(hasher, ptr.child, elem, true);
                        } else {
                            const aligned: ptr.child = elem.*;
                            hashValueInto(hasher, ptr.child, &aligned, true);
                        }
                    }
                }
            },
            .one, .many, .c => unreachable,
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "canonicalView")) {
                const view = invokeCanonicalView(T, value_ptr);
                hashValueInto(hasher, @TypeOf(view), &view, true);
                return;
            }
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                if (comptime st.layout != .@"packed" and @TypeOf(&@field(value_ptr, field_name)) == *const FieldT) {
                    hashValueInto(hasher, FieldT, &@field(value_ptr, field_name), in_canonical_view);
                } else {
                    const field_val: FieldT = @field(value_ptr.*, field_name);
                    hashValueInto(hasher, FieldT, &field_val, in_canonical_view);
                }
            }
        },
        .@"union" => |un| {
            if (@hasDecl(T, "canonicalView")) {
                const view = invokeCanonicalView(T, value_ptr);
                hashValueInto(hasher, @TypeOf(view), &view, true);
                return;
            }
            const Tag = un.tag_type.?;
            const active_tag: Tag = value_ptr.*;
            hashValueInto(hasher, Tag, &active_tag, in_canonical_view);
            switch (value_ptr.*) {
                inline else => |*payload| {
                    const PayloadT = @TypeOf(payload.*);
                    if (comptime @TypeOf(payload) == *const PayloadT or @TypeOf(payload) == *PayloadT) {
                        hashValueInto(hasher, PayloadT, payload, in_canonical_view);
                    } else {
                        const aligned: PayloadT = payload.*;
                        hashValueInto(hasher, PayloadT, &aligned, in_canonical_view);
                    }
                },
            }
        },
        else => unreachable,
    }
}

/// Compares two canonical states for exact structural equality, honoring any
/// `canonicalView()` hook and comparing floats by exact IEEE-754 bit pattern so
/// `canonicalEql(a, b) => canonicalHash(a) == canonicalHash(b)` always holds.
///
/// Any slices returned by `canonicalView()` must remain valid and unchanged until
/// `canonicalEql` finishes, including while the other receiver's `canonicalView()`
/// hook executes (receiver-backed buffers satisfy this requirement; shared mutable
/// scratch buffers do not).
pub fn canonicalEql(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    comptime validateCanonicalType(T, false, &.{});
    return canonicalEqlImpl(T, &a, &b, false);
}

fn canonicalEqlImpl(
    comptime T: type,
    a_ptr: *const T,
    b_ptr: *const T,
    comptime in_canonical_view: bool,
) bool {
    return switch (@typeInfo(T)) {
        .void => true,
        .bool, .int, .error_set => a_ptr.* == b_ptr.*,
        .float => |fl| {
            const IntBits = @Int(.unsigned, fl.bits);
            return @as(IntBits, @bitCast(a_ptr.*)) == @as(IntBits, @bitCast(b_ptr.*));
        },
        .@"enum" => {
            if (@hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalView(T, a_ptr);
                const vb = invokeCanonicalView(T, b_ptr);
                return canonicalEqlImpl(@TypeOf(va), &va, &vb, true);
            }
            return @backingInt(a_ptr.*) == @backingInt(b_ptr.*);
        },
        .optional => |opt| {
            if (a_ptr.*) |*pa| {
                if (b_ptr.*) |*pb| {
                    return canonicalEqlImpl(opt.child, pa, pb, in_canonical_view);
                }
                return false;
            }
            return b_ptr.* == null;
        },
        .error_union => |eu| {
            if (a_ptr.*) |*pa| {
                if (b_ptr.*) |*pb| {
                    return canonicalEqlImpl(eu.payload, pa, pb, in_canonical_view);
                } else |_| return false;
            } else |ea| {
                if (b_ptr.*) |_| return false else |eb| return ea == eb;
            }
        },
        .array => |arr| {
            if (arr.child == u8) {
                return std.mem.eql(u8, a_ptr, b_ptr);
            }
            for (a_ptr, b_ptr) |*ea, *eb| {
                if (!canonicalEqlImpl(arr.child, ea, eb, in_canonical_view)) return false;
            }
            return true;
        },
        .vector => |vec| {
            var i: usize = 0;
            while (i < vec.len) : (i += 1) {
                const ea = a_ptr.*[i];
                const eb = b_ptr.*[i];
                if (!canonicalEqlImpl(vec.child, &ea, &eb, in_canonical_view)) return false;
            }
            return true;
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => {
                if (!in_canonical_view) unreachable;
                const sa = a_ptr.*;
                const sb = b_ptr.*;
                if (sa.len != sb.len) return false;
                if (ptr.child == u8) {
                    return std.mem.eql(u8, sa, sb);
                }
                for (sa, sb) |*ea, *eb| {
                    if (comptime @TypeOf(ea) == *const ptr.child or @TypeOf(ea) == *ptr.child) {
                        if (!canonicalEqlImpl(ptr.child, ea, eb, true)) return false;
                    } else {
                        const va: ptr.child = ea.*;
                        const vb: ptr.child = eb.*;
                        if (!canonicalEqlImpl(ptr.child, &va, &vb, true)) return false;
                    }
                }
                return true;
            },
            .one, .many, .c => unreachable,
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalView(T, a_ptr);
                const vb = invokeCanonicalView(T, b_ptr);
                return canonicalEqlImpl(@TypeOf(va), &va, &vb, true);
            }
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                if (comptime st.layout != .@"packed" and @TypeOf(&@field(a_ptr, field_name)) == *const FieldT) {
                    if (!canonicalEqlImpl(FieldT, &@field(a_ptr, field_name), &@field(b_ptr, field_name), in_canonical_view)) {
                        return false;
                    }
                } else {
                    const fa: FieldT = @field(a_ptr.*, field_name);
                    const fb: FieldT = @field(b_ptr.*, field_name);
                    if (!canonicalEqlImpl(FieldT, &fa, &fb, in_canonical_view)) {
                        return false;
                    }
                }
            }
            return true;
        },
        .@"union" => |un| {
            if (@hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalView(T, a_ptr);
                const vb = invokeCanonicalView(T, b_ptr);
                return canonicalEqlImpl(@TypeOf(va), &va, &vb, true);
            }
            const Tag = un.tag_type.?;
            const tag_a: Tag = a_ptr.*;
            const tag_b: Tag = b_ptr.*;
            if (@backingInt(tag_a) != @backingInt(tag_b)) return false;
            return switch (a_ptr.*) {
                inline else => |*pa, active_tag| {
                    const PayloadT = @TypeOf(pa.*);
                    const pb = &@field(b_ptr, @tagName(active_tag));
                    if (comptime (@TypeOf(pa) == *const PayloadT or @TypeOf(pa) == *PayloadT) and (@TypeOf(pb) == *const PayloadT or @TypeOf(pb) == *PayloadT)) {
                        return canonicalEqlImpl(PayloadT, pa, pb, in_canonical_view);
                    } else {
                        const va: PayloadT = pa.*;
                        const vb: PayloadT = pb.*;
                        return canonicalEqlImpl(PayloadT, &va, &vb, in_canonical_view);
                    }
                },
            };
        },
        else => unreachable,
    };
}

/// Opt-in nominal symmetric identifier type for symmetry reduction in
/// `BfsModelChecker` via `Model.canonicalize`.
///
/// Distinct `tag` values produce distinct Zig types so interchangeable peer,
/// lease, or handle IDs are never confused with monotonic counters, epochs,
/// or tie-breaker IDs. Use `canonicalizeSymIds` inside `Model.canonicalize`
/// to renumber `SymId(tag)` values canonically by first appearance.
pub fn SymId(comptime tag: anytype) type {
    return struct {
        const Self = @This();
        pub const sym_tag = tag;
        pub const is_sym_id = true;

        raw: u16,

        pub fn init(raw: u16) Self {
            return .{ .raw = raw };
        }

        pub fn eql(a: Self, b: Self) bool {
            return a.raw == b.raw;
        }

        pub fn order(a: Self, b: Self) std.math.Order {
            return std.math.order(a.raw, b.raw);
        }
    };
}

/// Computes a deterministic, padding-free total order over any canonical value
/// type `T`, consistent with `canonicalEql` (including bit-level float order).
pub fn canonicalOrder(comptime T: type, a: T, b: T) std.math.Order {
    comptime validateCanonicalType(T, false, &.{});
    return orderValue(T, &a, &b, false);
}

fn orderValue(
    comptime T: type,
    a_ptr: *const T,
    b_ptr: *const T,
    comptime in_canonical_view: bool,
) std.math.Order {
    return switch (@typeInfo(T)) {
        .void => .eq,
        .bool => std.math.order(@intFromBool(a_ptr.*), @intFromBool(b_ptr.*)),
        .int => std.math.order(a_ptr.*, b_ptr.*),
        .float => |fl| blk: {
            const IntBits = @Int(.unsigned, fl.bits);
            const a_bits: IntBits = @bitCast(a_ptr.*);
            const b_bits: IntBits = @bitCast(b_ptr.*);
            break :blk std.math.order(a_bits, b_bits);
        },
        .@"enum" => |en| blk: {
            if (@hasDecl(T, "canonicalView")) {
                const a_view = invokeCanonicalView(T, a_ptr);
                const b_view = invokeCanonicalView(T, b_ptr);
                break :blk orderValue(@TypeOf(a_view), &a_view, &b_view, true);
            }
            const a_tag: en.tag_type = @backingInt(a_ptr.*);
            const b_tag: en.tag_type = @backingInt(b_ptr.*);
            break :blk std.math.order(a_tag, b_tag);
        },
        .error_set => std.mem.order(u8, @errorName(a_ptr.*), @errorName(b_ptr.*)),
        .optional => |opt| blk: {
            if (a_ptr.*) |*av| {
                if (b_ptr.*) |*bv| {
                    break :blk orderValue(opt.child, av, bv, in_canonical_view);
                }
                break :blk .gt;
            }
            break :blk if (b_ptr.* == null) .eq else .lt;
        },
        .error_union => |eu| blk: {
            if (a_ptr.*) |*av| {
                if (b_ptr.*) |*bv| {
                    break :blk orderValue(eu.payload, av, bv, in_canonical_view);
                } else |_| {
                    break :blk .gt;
                }
            } else |ae| {
                if (b_ptr.*) |_| {
                    break :blk .lt;
                } else |be| {
                    break :blk std.mem.order(u8, @errorName(ae), @errorName(be));
                }
            }
        },
        .array => |arr| blk: {
            if (arr.child == u8) {
                break :blk std.mem.order(u8, a_ptr, b_ptr);
            }
            for (a_ptr, b_ptr) |*ae, *be| {
                const ord = orderValue(arr.child, ae, be, in_canonical_view);
                if (ord != .eq) break :blk ord;
            }
            break :blk .eq;
        },
        .vector => |vec| blk: {
            var i: usize = 0;
            while (i < vec.len) : (i += 1) {
                const ae = a_ptr.*[i];
                const be = b_ptr.*[i];
                const ord = orderValue(vec.child, &ae, &be, in_canonical_view);
                if (ord != .eq) break :blk ord;
            }
            break :blk .eq;
        },
        .pointer => |ptr| switch (ptr.size) {
            .slice => blk: {
                if (!in_canonical_view) unreachable;
                const a_slice = a_ptr.*;
                const b_slice = b_ptr.*;
                if (ptr.child == u8) {
                    break :blk std.mem.order(u8, a_slice, b_slice);
                }
                const min_len = @min(a_slice.len, b_slice.len);
                for (a_slice[0..min_len], b_slice[0..min_len]) |ae, be| {
                    const a_elem = ae;
                    const b_elem = be;
                    const ord = orderValue(ptr.child, &a_elem, &b_elem, in_canonical_view);
                    if (ord != .eq) break :blk ord;
                }
                break :blk std.math.order(a_slice.len, b_slice.len);
            },
            else => unreachable,
        },
        .@"struct" => |st| blk: {
            if (@hasDecl(T, "canonicalView")) {
                const a_view = invokeCanonicalView(T, a_ptr);
                const b_view = invokeCanonicalView(T, b_ptr);
                break :blk orderValue(@TypeOf(a_view), &a_view, &b_view, true);
            }
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                const a_field: FieldT = @field(a_ptr.*, field_name);
                const b_field: FieldT = @field(b_ptr.*, field_name);
                const ord = orderValue(FieldT, &a_field, &b_field, in_canonical_view);
                if (ord != .eq) break :blk ord;
            }
            break :blk .eq;
        },
        .@"union" => |un| blk: {
            if (@hasDecl(T, "canonicalView")) {
                const a_view = invokeCanonicalView(T, a_ptr);
                const b_view = invokeCanonicalView(T, b_ptr);
                break :blk orderValue(@TypeOf(a_view), &a_view, &b_view, true);
            }
            const Tag = un.tag_type.?;
            const TagInt = @typeInfo(Tag).@"enum".tag_type;
            const a_tag: TagInt = @backingInt(std.meta.activeTag(a_ptr.*));
            const b_tag: TagInt = @backingInt(std.meta.activeTag(b_ptr.*));
            const tag_ord = std.math.order(a_tag, b_tag);
            if (tag_ord != .eq) break :blk tag_ord;
            switch (a_ptr.*) {
                inline else => |a_payload, active_tag| {
                    const PayloadT = @TypeOf(a_payload);
                    const b_payload: PayloadT = @field(b_ptr.*, @tagName(active_tag));
                    break :blk orderValue(PayloadT, &a_payload, &b_payload, in_canonical_view);
                },
            }
        },
        else => unreachable,
    };
}

/// Deterministically sorts an unordered fixed-slot slice in place using
/// `canonicalOrder`, with zero heap allocation.
///
/// Strictly opt-in: invoke inside `Model.canonicalize` only on unordered pools
/// of interchangeable slots (never on ordered queues or monotonic logs).
pub fn sortCanonicalPool(comptime T: type, items: []T) void {
    comptime validateCanonicalType(T, false, &.{});
    var i: usize = 1;
    while (i < items.len) : (i += 1) {
        const key = items[i];
        var j: usize = i;
        while (j > 0 and canonicalOrder(T, key, items[j - 1]) == .lt) : (j -= 1) {
            items[j] = items[j - 1];
        }
        items[j] = key;
    }
}

fn typeContainsSymId(comptime SymIdT: type, comptime T: type, comptime visited: []const type) bool {
    if (T == SymIdT) return true;
    inline for (visited) |prev| {
        if (prev == T) return false;
    }
    const next_visited = visited ++ .{T};
    return switch (@typeInfo(T)) {
        .@"struct" => |st| blk: {
            inline for (st.field_types) |FieldT| {
                if (typeContainsSymId(SymIdT, FieldT, next_visited)) break :blk true;
            }
            break :blk false;
        },
        .array => |arr| typeContainsSymId(SymIdT, arr.child, next_visited),
        .vector => |vec| typeContainsSymId(SymIdT, vec.child, next_visited),
        .optional => |opt| typeContainsSymId(SymIdT, opt.child, next_visited),
        .error_union => |eu| typeContainsSymId(SymIdT, eu.payload, next_visited),
        .@"union" => |un| blk: {
            inline for (un.field_types) |FieldT| {
                if (typeContainsSymId(SymIdT, FieldT, next_visited)) break :blk true;
            }
            break :blk false;
        },
        .pointer => |ptr| typeContainsSymId(SymIdT, ptr.child, next_visited),
        else => false,
    };
}

fn symIdWalkError(comptime SymIdT: type, comptime T: type, comptime visited: []const type) ?[]const u8 {
    if (T == SymIdT) return null;
    inline for (visited) |prev| {
        if (prev == T) return "canonicalizeSymIds: recursive types are not supported: " ++ @typeName(T);
    }
    const next_visited = visited ++ .{T};
    return switch (@typeInfo(T)) {
        .@"struct" => |st| blk: {
            if (st.layout == .@"packed") {
                if (typeContainsSymId(SymIdT, T, &.{})) {
                    break :blk "canonicalizeSymIds: packed struct cannot contain " ++ @typeName(SymIdT);
                }
                break :blk null;
            }
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                if (@FieldType(T, field_name) != FieldT) unreachable;
                if (symIdWalkError(SymIdT, FieldT, next_visited)) |err| break :blk err;
            }
            break :blk null;
        },
        .array => |arr| symIdWalkError(SymIdT, arr.child, next_visited),
        .vector => |vec| blk: {
            if (typeContainsSymId(SymIdT, vec.child, &.{})) {
                break :blk "canonicalizeSymIds: vectors cannot contain " ++ @typeName(SymIdT);
            }
            break :blk null;
        },
        .optional => |opt| symIdWalkError(SymIdT, opt.child, next_visited),
        .error_union => |eu| symIdWalkError(SymIdT, eu.payload, next_visited),
        .@"union" => |un| blk: {
            if (un.tag_type == null) {
                if (typeContainsSymId(SymIdT, T, &.{})) {
                    break :blk "canonicalizeSymIds: untagged union cannot contain " ++ @typeName(SymIdT);
                }
                break :blk null;
            }
            inline for (un.field_types) |FieldT| {
                if (symIdWalkError(SymIdT, FieldT, next_visited)) |err| break :blk err;
            }
            break :blk null;
        },
        .pointer => |ptr| blk: {
            if (ptr.size == .slice and !ptr.attrs.@"const" and !ptr.attrs.@"volatile" and !ptr.attrs.@"allowzero") {
                if (ptr.attrs.@"align") |al| {
                    if (al < @alignOf(ptr.child) and typeContainsSymId(SymIdT, ptr.child, &.{})) {
                        break :blk "canonicalizeSymIds: under-aligned mutable slice cannot contain " ++ @typeName(SymIdT);
                    }
                }
                break :blk symIdWalkError(SymIdT, ptr.child, next_visited);
            }
            if (typeContainsSymId(SymIdT, ptr.child, &.{})) {
                break :blk "canonicalizeSymIds: const slices and raw pointers cannot contain " ++ @typeName(SymIdT) ++ " (use arrays or mutable slices)";
            }
            break :blk null;
        },
        else => null,
    };
}

/// Returns `true` when `canonicalizeSymIds` can traverse every `SymIdT` inside `T`.
pub fn canCanonicalizeSymIds(comptime SymIdT: type, comptime T: type) bool {
    const sym_info = @typeInfo(SymIdT);
    if (sym_info != .@"struct" or !@hasDecl(SymIdT, "is_sym_id") or !SymIdT.is_sym_id) {
        return false;
    }
    return symIdWalkError(SymIdT, T, &.{}) == null;
}

/// Renumbers every occurrence of the nominal symmetric ID type `SymIdT` inside
/// `value_ptr` in deterministic first-appearance traversal order (`0, 1, 2, ...`),
/// preserving equality/aliasing across fields while leaving all non-`SymIdT`
/// integers (such as monotonic counters or tie-breaker IDs) untouched.
///
/// Traverses structs, arrays, mutable slices (`[]T`), optionals, error unions,
/// and tagged unions. Rejects `SymIdT` values hidden inside const slices, raw
/// pointers, packed structs, or untagged unions at compile time so raw IDs can
/// never silently escape renumbering.
///
/// Uses a fixed stack table of capacity `max_ids` (zero heap allocation).
/// Panics if more than `max_ids` distinct `SymIdT` values are encountered.
pub fn canonicalizeSymIds(comptime SymIdT: type, comptime max_ids: usize, value_ptr: anytype) void {
    comptime {
        if (max_ids > 4096) {
            @compileError("canonicalizeSymIds: max_ids must be <= 4096 to keep the stack table bounded");
        }
        const sym_info = @typeInfo(SymIdT);
        if (sym_info != .@"struct" or !@hasDecl(SymIdT, "is_sym_id") or !SymIdT.is_sym_id) {
            @compileError("canonicalizeSymIds: first argument must be a sinebar.SymId(tag) type");
        }
        const ptr_info = @typeInfo(@TypeOf(value_ptr));
        if (ptr_info != .pointer or ptr_info.pointer.size != .one or ptr_info.pointer.attrs.@"const") {
            @compileError("canonicalizeSymIds: value_ptr must be a mutable single-item pointer (*State)");
        }
        if (symIdWalkError(SymIdT, ptr_info.pointer.child, &.{})) |err| {
            @compileError(err);
        }
    }
    var seen_raw: [max_ids]u16 = undefined;
    var seen_len: usize = 0;
    canonicalizeSymIdsWalk(SymIdT, max_ids, &seen_raw, &seen_len, value_ptr);
}

fn canonicalizeSymIdsWalk(
    comptime SymIdT: type,
    comptime max_ids: usize,
    seen_raw: *[max_ids]u16,
    seen_len: *usize,
    ptr: anytype,
) void {
    const T = @typeInfo(@TypeOf(ptr)).pointer.child;
    if (comptime !typeContainsSymId(SymIdT, T, &.{})) return;
    if (T == SymIdT) {
        for (seen_raw[0..seen_len.*], 0..) |raw, idx| {
            if (raw == ptr.raw) {
                ptr.raw = @intCast(idx);
                return;
            }
        }
        if (seen_len.* >= max_ids) {
            @panic("canonicalizeSymIds: distinct SymId count exceeded max_ids");
        }
        const assigned: u16 = @intCast(seen_len.*);
        seen_raw[seen_len.*] = ptr.raw;
        seen_len.* += 1;
        ptr.raw = assigned;
        return;
    }

    switch (@typeInfo(T)) {
        .@"struct" => |st| {
            if (st.layout == .@"packed") return;
            inline for (st.field_names) |field_name| {
                canonicalizeSymIdsWalk(SymIdT, max_ids, seen_raw, seen_len, &@field(ptr.*, field_name));
            }
        },
        .array => {
            for (ptr) |*elem| {
                canonicalizeSymIdsWalk(SymIdT, max_ids, seen_raw, seen_len, elem);
            }
        },
        .pointer => |ptr_info| {
            if (ptr_info.size == .slice and !ptr_info.attrs.@"const" and !ptr_info.attrs.@"volatile" and !ptr_info.attrs.@"allowzero") {
                for (ptr.*) |*elem| {
                    canonicalizeSymIdsWalk(SymIdT, max_ids, seen_raw, seen_len, elem);
                }
            }
        },
        .optional => {
            if (ptr.*) |*payload| {
                canonicalizeSymIdsWalk(SymIdT, max_ids, seen_raw, seen_len, payload);
            }
        },
        .error_union => {
            if (ptr.*) |*payload| {
                if (@TypeOf(payload.*) != void) {
                    canonicalizeSymIdsWalk(SymIdT, max_ids, seen_raw, seen_len, payload);
                }
            } else |_| {}
        },
        .@"union" => |un| {
            if (un.tag_type == null) return;
            switch (ptr.*) {
                inline else => |*payload| {
                    if (@TypeOf(payload.*) != void) {
                        canonicalizeSymIdsWalk(SymIdT, max_ids, seen_raw, seen_len, payload);
                    }
                },
            }
        },
        else => {},
    }
}

/// `std.ArrayHashMap` context backed by `canonicalHash` and `canonicalEql`.
pub fn CanonicalHashContext(comptime T: type) type {
    comptime validateCanonicalType(T, false, &.{});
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

    var b3 = BoundedNameState{ .len = 4, .epoch = 7 };
    @memcpy(b3.buf[0..4], "peer");

    try std.testing.expect(isCanonicalType(BoundedNameState));
    try std.testing.expectEqual(canonicalHash(b1), canonicalHash(b2));
    try std.testing.expect(canonicalEql(b1, b2));
    // Distinct receiver-backed slices must remain live and distinct through canonicalEql
    try std.testing.expect(!canonicalEql(b1, b3));
    try std.testing.expect(canonicalHash(b1) != canonicalHash(b3));

    // Sibling fields of the same acyclic canonicalView type must remain valid
    const PairOfNames = struct {
        left: BoundedNameState,
        right: BoundedNameState,
    };
    try std.testing.expect(isCanonicalType(PairOfNames));
    const pair_a = PairOfNames{ .left = b1, .right = b3 };
    const pair_b = PairOfNames{ .left = b2, .right = b3 };
    const pair_c = PairOfNames{ .left = b3, .right = b1 };
    try std.testing.expect(canonicalEql(pair_a, pair_b));
    try std.testing.expect(!canonicalEql(pair_a, pair_c));

    // Packed structs and under-aligned struct fields must hash and compare cleanly
    const PackedFlags = packed struct(u8) {
        active: bool,
        level: u7,
    };
    const UnderAligned = struct {
        tag: u8,
        value: u32 align(1),
    };
    try std.testing.expect(isCanonicalType(PackedFlags));
    try std.testing.expect(isCanonicalType(UnderAligned));
    const pf1 = PackedFlags{ .active = true, .level = 19 };
    const pf2 = PackedFlags{ .active = true, .level = 19 };
    const pf3 = PackedFlags{ .active = true, .level = 20 };
    try std.testing.expectEqual(canonicalHash(pf1), canonicalHash(pf2));
    try std.testing.expect(canonicalEql(pf1, pf2));
    try std.testing.expect(!canonicalEql(pf1, pf3));

    const ua1 = UnderAligned{ .tag = 1, .value = 0x1234_5678 };
    const ua2 = UnderAligned{ .tag = 1, .value = 0x1234_5678 };
    const ua3 = UnderAligned{ .tag = 1, .value = 0x1234_5679 };
    try std.testing.expectEqual(canonicalHash(ua1), canonicalHash(ua2));
    try std.testing.expect(canonicalEql(ua1, ua2));
    try std.testing.expect(!canonicalEql(ua1, ua3));

    // Under-aligned union payloads and under-aligned canonicalView slices must compile and compare cleanly
    const UnderAlignedUnion = union(enum) {
        word: u32 align(1),
        none,
    };
    try std.testing.expect(isCanonicalType(UnderAlignedUnion));
    const uu1 = UnderAlignedUnion{ .word = 42 };
    const uu2 = UnderAlignedUnion{ .word = 42 };
    const uu3 = UnderAlignedUnion{ .word = 43 };
    try std.testing.expectEqual(canonicalHash(uu1), canonicalHash(uu2));
    try std.testing.expect(canonicalEql(uu1, uu2));
    try std.testing.expect(!canonicalEql(uu1, uu3));

    const UnderAlignedSliceView = struct {
        raw: [8]u8 = @splat(0),
        pub fn canonicalView(self: *const @This()) []align(1) const u32 {
            return std.mem.bytesAsSlice(u32, self.raw[0..]);
        }
    };
    try std.testing.expect(isCanonicalType(UnderAlignedSliceView));
    const us1 = UnderAlignedSliceView{ .raw = .{ 1, 0, 0, 0, 2, 0, 0, 0 } };
    const us2 = UnderAlignedSliceView{ .raw = .{ 1, 0, 0, 0, 2, 0, 0, 0 } };
    const us3 = UnderAlignedSliceView{ .raw = .{ 1, 0, 0, 0, 3, 0, 0, 0 } };
    try std.testing.expectEqual(canonicalHash(us1), canonicalHash(us2));
    try std.testing.expect(canonicalEql(us1, us2));
    try std.testing.expect(!canonicalEql(us1, us3));
    try std.testing.expectEqual(std.math.Order.eq, canonicalOrder(UnderAlignedSliceView, us1, us2));
    try std.testing.expectEqual(std.math.Order.lt, canonicalOrder(UnderAlignedSliceView, us1, us3));
    try std.testing.expectEqual(std.math.Order.gt, canonicalOrder(UnderAlignedSliceView, us3, us1));
}

test "isCanonicalType rejects raw pointers, unnormalized or volatile slices, cycles, and non-runtime hooks" {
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
    const BadVolatileSliceView = struct {
        buf: [4]u8 = @splat(0),
        pub fn canonicalView(self: *const @This()) []const volatile u8 {
            return &self.buf;
        }
    };
    const BadComptimeHook = struct {
        v: u8 = 0,
        pub fn canonicalView(comptime self: anytype) u8 {
            return self.v;
        }
    };
    const IndirectCycle = struct {
        const A = struct {
            v: u8 = 0,
            pub fn canonicalView(self: @This()) B {
                return .{ .inner = self };
            }
        };
        const B = struct {
            inner: A,
        };
    };

    try std.testing.expect(!isCanonicalType(*u32));
    try std.testing.expect(!isCanonicalType([]const u8));
    try std.testing.expect(!isCanonicalType(u256));
    try std.testing.expect(!isCanonicalType(BadPtrState));
    try std.testing.expect(!isCanonicalType(BadSliceState));
    try std.testing.expect(!isCanonicalType(BadViewReturningPtr));
    try std.testing.expect(!isCanonicalType(BadEnumWithPtrView));
    try std.testing.expect(!isCanonicalType(BadEnumSelfView));
    try std.testing.expect(!isCanonicalType(BadVolatileSliceView));
    const BadByValueSliceView = struct {
        buf: [8]u8 = @splat(0),
        len: u8 = 0,
        pub fn canonicalView(self: @This()) []const u8 {
            return self.buf[0..self.len];
        }
    };
    const BadByValueStructSliceView = struct {
        buf: [8]u8 = @splat(0),
        len: u8 = 0,
        pub const View = struct {
            active: []const u8,
        };
        pub fn canonicalView(self: @This()) View {
            return .{ .active = self.buf[0..self.len] };
        }
    };
    const GoodByValueScalarView = struct {
        raw: u32 = 0,
        ignored: u32 = 0,
        pub fn canonicalView(self: @This()) u32 {
            return self.raw;
        }
    };

    try std.testing.expect(!isCanonicalType(BadComptimeHook));
    try std.testing.expect(!isCanonicalType(IndirectCycle.A));
    try std.testing.expect(!isCanonicalType(BadByValueSliceView));
    try std.testing.expect(!isCanonicalType(BadByValueStructSliceView));
    try std.testing.expect(isCanonicalType(GoodByValueScalarView));
    try std.testing.expect(canonicalEql(
        GoodByValueScalarView{ .raw = 7, .ignored = 1 },
        GoodByValueScalarView{ .raw = 7, .ignored = 2 },
    ));
}

test "SymId nominal distinctness and canonicalizeSymIds preserves aliasing without touching counters" {
    const PeerId = SymId(.peer);
    const LeaseId = SymId(.lease);
    try std.testing.expect(PeerId != LeaseId);
    try std.testing.expect(isCanonicalType(PeerId));

    const State = struct {
        leader: ?PeerId,
        peers: [3]?PeerId,
        lease: LeaseId,
        epoch_counter: u64,
    };

    var s1 = State{
        .leader = PeerId.init(42),
        .peers = .{ PeerId.init(7), PeerId.init(42), null },
        .lease = LeaseId.init(99),
        .epoch_counter = 42,
    };
    var s2 = State{
        .leader = PeerId.init(100),
        .peers = .{ PeerId.init(200), PeerId.init(100), null },
        .lease = LeaseId.init(99),
        .epoch_counter = 42,
    };

    canonicalizeSymIds(PeerId, 4, &s1);
    canonicalizeSymIds(PeerId, 4, &s2);

    try std.testing.expect(canonicalEql(s1, s2));
    try std.testing.expectEqual(canonicalHash(s1), canonicalHash(s2));
    try std.testing.expectEqual(@as(u16, 0), s1.leader.?.raw);
    try std.testing.expectEqual(@as(u16, 1), s1.peers[0].?.raw);
    try std.testing.expectEqual(@as(u16, 0), s1.peers[1].?.raw);
    try std.testing.expectEqual(@as(u16, 99), s1.lease.raw);
    try std.testing.expectEqual(@as(u64, 42), s1.epoch_counter);
}

test "canonicalOrder and sortCanonicalPool collapse permuted fixed-slot pools" {
    const Slot = struct {
        active: bool,
        ttl: u8,
        score: f32,
    };
    var a = [_]Slot{
        .{ .active = true, .ttl = 5, .score = 1.0 },
        .{ .active = false, .ttl = 0, .score = -0.0 },
        .{ .active = true, .ttl = 2, .score = 0.0 },
    };
    var b = [_]Slot{
        .{ .active = true, .ttl = 2, .score = 0.0 },
        .{ .active = true, .ttl = 5, .score = 1.0 },
        .{ .active = false, .ttl = 0, .score = -0.0 },
    };

    sortCanonicalPool(Slot, &a);
    sortCanonicalPool(Slot, &b);

    try std.testing.expect(canonicalEql(a, b));
    try std.testing.expectEqual(canonicalHash(a), canonicalHash(b));
    try std.testing.expectEqual(std.math.Order.lt, canonicalOrder(Slot, a[0], a[1]));
    try std.testing.expectEqual(std.math.Order.lt, canonicalOrder(Slot, a[1], a[2]));
}

test "canonicalizeSymIds handles tagged unions, error unions, and packed structs" {
    const NodeId = SymId(.node);
    const Flags = packed struct(u8) {
        ready: bool = false,
        _pad: u7 = 0,
    };
    const Event = union(enum) {
        idle: void,
        assign: NodeId,
    };
    const Err = error{Failed};
    const State = struct {
        flags: Flags,
        event: Event,
        result: Err!NodeId,
        err_result: Err!NodeId,
    };

    var a = State{
        .flags = .{ .ready = true },
        .event = .{ .assign = NodeId.init(50) },
        .result = NodeId.init(60),
        .err_result = error.Failed,
    };
    var b = State{
        .flags = .{ .ready = true },
        .event = .{ .assign = NodeId.init(9) },
        .result = NodeId.init(10),
        .err_result = error.Failed,
    };
    var idle = State{
        .flags = .{ .ready = false },
        .event = .idle,
        .result = NodeId.init(77),
        .err_result = error.Failed,
    };

    canonicalizeSymIds(NodeId, 4, &a);
    canonicalizeSymIds(NodeId, 4, &b);
    canonicalizeSymIds(NodeId, 4, &idle);

    try std.testing.expect(canonicalEql(a, b));
    try std.testing.expectEqual(@as(u16, 0), a.event.assign.raw);
    try std.testing.expectEqual(@as(u16, 1), (try a.result).raw);
    try std.testing.expectEqual(@as(u16, 0), (try idle.result).raw);
}

test "canonicalizeSymIds walks mutable slices and rejects const slices, pointers, and untagged unions" {
    const PeerId = SymId(.peer);

    const MutSliceState = struct {
        leader: ?PeerId = null,
        pool: []PeerId,
    };

    var pool_a = [_]PeerId{ PeerId.init(42), PeerId.init(7) };
    var pool_b = [_]PeerId{ PeerId.init(9), PeerId.init(3) };
    var a = MutSliceState{ .leader = PeerId.init(7), .pool = &pool_a };
    var b = MutSliceState{ .leader = PeerId.init(3), .pool = &pool_b };

    canonicalizeSymIds(PeerId, 4, &a);
    canonicalizeSymIds(PeerId, 4, &b);

    try std.testing.expectEqual(@as(u16, 0), a.leader.?.raw);
    try std.testing.expectEqual(@as(u16, 1), a.pool[0].raw);
    try std.testing.expectEqual(@as(u16, 0), a.pool[1].raw);
    try std.testing.expectEqual(a.leader.?.raw, b.leader.?.raw);
    try std.testing.expectEqualSlices(PeerId, a.pool, b.pool);

    const ConstSliceState = struct {
        leader: ?PeerId = null,
        pool: []const PeerId,
    };
    const RawPtrState = struct {
        peer: *PeerId,
    };
    const UntaggedUnionState = union {
        peer: PeerId,
        raw: u16,
    };

    try std.testing.expect(canCanonicalizeSymIds(PeerId, MutSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, ConstSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, RawPtrState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, UntaggedUnionState));

    const RecursiveSliceState = struct {
        id: PeerId,
        children: []@This(),
    };
    const AllowZeroSliceState = struct {
        pool: []allowzero PeerId,
    };
    const RecursiveConstSliceState = struct {
        id: PeerId,
        children: []const @This(),
    };
    const RecursivePtrState = struct {
        id: PeerId,
        parent: ?*const @This(),
    };
    const VolatileSliceState = struct {
        pool: []volatile PeerId,
    };
    const UnderAlignedSliceState = struct {
        pool: []align(1) PeerId,
    };
    const VectorPtrState = struct {
        ptrs: @Vector(2, *PeerId),
    };
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, RecursiveSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, AllowZeroSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, RecursiveConstSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, RecursivePtrState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, VolatileSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, UnderAlignedSliceState));
    try std.testing.expect(!canCanonicalizeSymIds(PeerId, VectorPtrState));
}
