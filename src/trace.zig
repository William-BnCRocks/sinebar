const std = @import("std");
const env = @import("env.zig");
const poisons = @import("poisons.zig");
const hash = @import("hash.zig");

pub const magic: [4]u8 = "SBTR".*;
pub const current_format_version: u16 = 1;
pub const header_byte_len: usize = 18;
pub const fault_plan_byte_len: usize = 32;
pub const default_max_decoded_bytes: usize = 64 * 1024 * 1024;

pub const TraceError = error{
    TruncatedTrace,
    InvalidTraceMagic,
    UnsupportedTraceVersion,
    ActionSchemaMismatch,
    CorruptTraceRecord,
    InvalidActionPayload,
    TrailingTraceBytes,
    BufferTooSmall,
    TooManyTraceSteps,
    OutOfMemory,
};

pub const DecodeBudgetError = error{
    DecodeBudgetExceeded,
};

pub const TraceDecodeError = TraceError || DecodeBudgetError;

pub const TraceHeader = struct {
    format_version: u16,
    action_schema_hash: u64,
    step_count: u32,
};

pub fn TraceStep(comptime Action: type) type {
    comptime validateActionType(Action);
    return struct {
        fault_plan: env.StepFaultPlan = .none,
        action: Action,

        pub fn init(action: Action) @This() {
            return .{
                .fault_plan = .none,
                .action = action,
            };
        }

        pub fn withFault(action: Action, fault_plan: env.StepFaultPlan) @This() {
            return .{
                .fault_plan = fault_plan,
                .action = action,
            };
        }

        pub fn monoDeltaNs(self: @This()) u64 {
            return self.fault_plan.mono_delta_ns;
        }

        pub fn wallDeltaNs(self: @This()) i64 {
            return self.fault_plan.wall_delta_ns;
        }
    };
}

pub fn isSerializableActionType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .void, .bool => true,
        .int => |info| info.bits <= 128,
        .float => |info| info.bits == 32 or info.bits == 64,
        .optional => |opt| isSerializableActionType(opt.child),
        .array => |arr| isSerializableActionType(arr.child),
        .@"enum" => |en| en.mode == .exhaustive and @typeInfo(en.tag_type).int.bits <= 128 and en.field_names.len > 0 and en.field_names.len <= std.math.maxInt(u16),
        .@"struct" => |st| blk: {
            inline for (st.field_types, st.field_attrs) |FieldT, fattr| {
                if (fattr.@"comptime") break :blk false;
                if (!isSerializableActionType(FieldT)) break :blk false;
            }
            break :blk true;
        },
        .@"union" => |un| blk: {
            const Tag = un.tag_type orelse break :blk false;
            if (!isSerializableActionType(Tag)) break :blk false;
            if (un.field_names.len == 0 or un.field_names.len > std.math.maxInt(u16)) break :blk false;
            inline for (un.field_types) |FieldT| {
                if (!isSerializableActionType(FieldT)) break :blk false;
            }
            break :blk true;
        },
        else => false,
    };
}

fn validateActionType(comptime T: type) void {
    switch (@typeInfo(T)) {
        .void, .bool => {},
        .int => |info| {
            if (info.bits > 128) {
                @compileError("trace: integer width > 128 bits is not supported in Action: " ++ @typeName(T));
            }
        },
        .float => |info| {
            if (info.bits != 32 and info.bits != 64) {
                @compileError("trace: only f32 and f64 floats are supported in Action: " ++ @typeName(T));
            }
        },
        .optional => |opt| validateActionType(opt.child),
        .array => |arr| validateActionType(arr.child),
        .@"enum" => |en| {
            if (en.mode != .exhaustive) {
                @compileError("trace: non-exhaustive enums are not supported in Action: " ++ @typeName(T));
            }
            if (@typeInfo(en.tag_type).int.bits > 128) {
                @compileError("trace: enum backing integer width > 128 bits is not supported in Action: " ++ @typeName(T));
            }
            if (en.field_names.len == 0 or en.field_names.len > std.math.maxInt(u16)) {
                @compileError("trace: enum must have 1..65535 variants: " ++ @typeName(T));
            }
        },
        .@"struct" => |st| {
            inline for (st.field_types, st.field_attrs) |FieldT, fattr| {
                if (fattr.@"comptime") {
                    @compileError("trace: comptime struct fields are not supported in Action: " ++ @typeName(T));
                }
                validateActionType(FieldT);
            }
        },
        .@"union" => |un| {
            const Tag = un.tag_type orelse {
                @compileError("trace: untagged union is not supported in Action: " ++ @typeName(T));
            };
            validateActionType(Tag);
            if (un.field_names.len == 0 or un.field_names.len > std.math.maxInt(u16)) {
                @compileError("trace: tagged union must have 1..65535 variants: " ++ @typeName(T));
            }
            inline for (un.field_types) |FieldT| {
                validateActionType(FieldT);
            }
        },
        else => @compileError("trace: unsupported type in Action (raw pointers and slices are forbidden): " ++ @typeName(T)),
    }
}

pub fn actionSchemaHash(comptime Action: type) u64 {
    comptime validateActionType(Action);
    return comptime blk: {
        @setEvalBranchQuota(100_000);
        var hasher = std.hash.Wyhash.init(0x517e_ba70_5b72_0001);
        hashSchemaInto(&hasher, Action);
        break :blk hasher.final();
    };
}

fn hashSchemaU32(hasher: *std.hash.Wyhash, val: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, val, .little);
    hasher.update(&buf);
}

fn hashSchemaU64(hasher: *std.hash.Wyhash, val: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, val, .little);
    hasher.update(&buf);
}

fn hashSchemaSentinelInto(hasher: *std.hash.Wyhash, comptime T: type, value: T) void {
    if (T == usize) {
        hashSchemaU64(hasher, @intCast(value));
        return;
    }
    if (T == isize) {
        const s64: i64 = @intCast(value);
        hashSchemaU64(hasher, @bitCast(s64));
        return;
    }
    switch (@typeInfo(T)) {
        .void => hasher.update(&[_]u8{0}),
        .bool => hasher.update(&[_]u8{@intFromBool(value)}),
        .int => |info| {
            if (info.bits == 0) {
                hasher.update(&[_]u8{0});
                return;
            }
            const UnsignedRaw = @Int(.unsigned, info.bits);
            const raw: UnsignedRaw = @bitCast(value);
            const byte_count = comptime (info.bits + 7) / 8;
            const Padded = @Int(.unsigned, byte_count * 8);
            var buf: [byte_count]u8 = undefined;
            std.mem.writeInt(Padded, &buf, @intCast(raw), .little);
            hasher.update(&buf);
        },
        .float => |info| {
            const IntBits = @Int(.unsigned, info.bits);
            const raw: IntBits = @bitCast(value);
            hashSchemaSentinelInto(hasher, IntBits, raw);
        },
        .optional => |opt| {
            if (value) |payload| {
                hasher.update(&[_]u8{1});
                hashSchemaSentinelInto(hasher, opt.child, payload);
            } else {
                hasher.update(&[_]u8{0});
            }
        },
        .array => |arr| {
            for (value) |elem| {
                hashSchemaSentinelInto(hasher, arr.child, elem);
            }
        },
        .@"enum" => |en| {
            const tag_int: en.tag_type = @backingInt(value);
            hashSchemaSentinelInto(hasher, en.tag_type, tag_int);
        },
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                hashSchemaSentinelInto(hasher, FieldT, @field(value, fname));
            }
        },
        .@"union" => |un| {
            const Tag = un.tag_type.?;
            const active_tag: Tag = value;
            hashSchemaSentinelInto(hasher, Tag, active_tag);
            switch (value) {
                inline else => |payload| {
                    hashSchemaSentinelInto(hasher, @TypeOf(payload), payload);
                },
            }
        },
        else => unreachable,
    }
}

fn hashSchemaInto(hasher: *std.hash.Wyhash, comptime T: type) void {
    if (T == usize) {
        hasher.update("usize");
        return;
    }
    if (T == isize) {
        hasher.update("isize");
        return;
    }
    switch (@typeInfo(T)) {
        .void => hasher.update("void"),
        .bool => hasher.update("bool"),
        .int => |info| {
            hasher.update(if (info.signedness == .signed) "sint" else "uint");
            hashSchemaU32(hasher, info.bits);
        },
        .float => |info| {
            hasher.update("float");
            hashSchemaU32(hasher, info.bits);
        },
        .optional => |opt| {
            hasher.update("opt");
            hashSchemaInto(hasher, opt.child);
        },
        .array => |arr| {
            hasher.update("arr");
            hashSchemaU64(hasher, @intCast(arr.len));
            hashSchemaInto(hasher, arr.child);
            if (arr.sentinel_ptr) |s_ptr| {
                hasher.update(&[_]u8{1});
                const sentinel_val: *const arr.child = @ptrCast(@alignCast(s_ptr));
                hashSchemaSentinelInto(hasher, arr.child, sentinel_val.*);
            } else {
                hasher.update(&[_]u8{0});
            }
        },
        .@"enum" => |en| {
            hasher.update("enum");
            hashSchemaInto(hasher, en.tag_type);
            hashSchemaU32(hasher, @intCast(en.field_names.len));
            inline for (en.field_names, en.field_values) |fname, fval| {
                hashSchemaU32(hasher, @intCast(fname.len));
                hasher.update(fname);
                const is_neg: u8 = if (fval < 0) 1 else 0;
                hasher.update(&[_]u8{is_neg});
                const mag: u128 = @intCast(if (fval < 0) -fval else fval);
                var mag_buf: [16]u8 = undefined;
                std.mem.writeInt(u128, &mag_buf, mag, .little);
                hasher.update(&mag_buf);
            }
        },
        .@"struct" => |st| {
            hasher.update("struct");
            hashSchemaU32(hasher, @intCast(st.field_names.len));
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                hashSchemaU32(hasher, @intCast(fname.len));
                hasher.update(fname);
                hashSchemaInto(hasher, FieldT);
            }
        },
        .@"union" => |un| {
            hasher.update("union");
            hashSchemaInto(hasher, un.tag_type.?);
            hashSchemaU32(hasher, @intCast(un.field_names.len));
            inline for (un.field_names, un.field_types) |fname, FieldT| {
                hashSchemaU32(hasher, @intCast(fname.len));
                hasher.update(fname);
                hashSchemaInto(hasher, FieldT);
            }
        },
        else => unreachable,
    }
}

pub fn maxEncodedActionSize(comptime T: type) usize {
    comptime validateActionType(T);
    if (T == usize or T == isize) return 8;
    return switch (@typeInfo(T)) {
        .void => 0,
        .bool => 1,
        .int => |info| (info.bits + 7) / 8,
        .float => |info| info.bits / 8,
        .optional => |opt| 1 + maxEncodedActionSize(opt.child),
        .array => |arr| arr.len * maxEncodedActionSize(arr.child),
        .@"enum" => 2,
        .@"struct" => |st| blk: {
            var sum: usize = 0;
            inline for (st.field_types) |FieldT| {
                sum += maxEncodedActionSize(FieldT);
            }
            break :blk sum;
        },
        .@"union" => |un| blk: {
            var max_payload: usize = 0;
            inline for (un.field_types) |FieldT| {
                const sz = maxEncodedActionSize(FieldT);
                if (sz > max_payload) max_payload = sz;
            }
            break :blk 2 + max_payload;
        },
        else => unreachable,
    };
}

fn encodeValueBounded(comptime T: type, value: T, list: *std.ArrayList(u8)) TraceError!void {
    if (T == usize) {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, @intCast(value), .little);
        list.appendSliceBounded(&buf) catch return error.BufferTooSmall;
        return;
    }
    if (T == isize) {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(i64, &buf, @intCast(value), .little);
        list.appendSliceBounded(&buf) catch return error.BufferTooSmall;
        return;
    }
    switch (@typeInfo(T)) {
        .void => {},
        .bool => {
            list.appendBounded(@intFromBool(value)) catch return error.BufferTooSmall;
        },
        .int => |info| {
            if (info.bits == 0) return;
            const UnsignedRaw = @Int(.unsigned, info.bits);
            const raw: UnsignedRaw = @bitCast(value);
            const byte_count = comptime (info.bits + 7) / 8;
            const Padded = @Int(.unsigned, byte_count * 8);
            var buf: [byte_count]u8 = undefined;
            std.mem.writeInt(Padded, &buf, @intCast(raw), .little);
            list.appendSliceBounded(&buf) catch return error.BufferTooSmall;
        },
        .float => |info| {
            const IntBits = @Int(.unsigned, info.bits);
            const raw: IntBits = @bitCast(value);
            try encodeValueBounded(IntBits, raw, list);
        },
        .optional => |opt| {
            if (value) |payload| {
                list.appendBounded(1) catch return error.BufferTooSmall;
                try encodeValueBounded(opt.child, payload, list);
            } else {
                list.appendBounded(0) catch return error.BufferTooSmall;
            }
        },
        .array => |arr| {
            if (arr.child == u8) {
                list.appendSliceBounded(&value) catch return error.BufferTooSmall;
            } else {
                for (value) |elem| {
                    try encodeValueBounded(arr.child, elem, list);
                }
            }
        },
        .@"enum" => |en| {
            var variant_idx: u16 = 0;
            inline for (en.field_names, 0..) |fname, idx| {
                if (value == @field(T, fname)) {
                    variant_idx = @intCast(idx);
                }
            }
            var buf: [2]u8 = undefined;
            std.mem.writeInt(u16, &buf, variant_idx, .little);
            list.appendSliceBounded(&buf) catch return error.BufferTooSmall;
        },
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                try encodeValueBounded(FieldT, @field(value, fname), list);
            }
        },
        .@"union" => |un| {
            switch (value) {
                inline else => |payload, active_tag| {
                    const tag_name = @tagName(active_tag);
                    const variant_idx: u16 = comptime blk: {
                        for (un.field_names, 0..) |fname, idx| {
                            if (std.mem.eql(u8, fname, tag_name)) break :blk @intCast(idx);
                        }
                        unreachable;
                    };
                    var buf: [2]u8 = undefined;
                    std.mem.writeInt(u16, &buf, variant_idx, .little);
                    list.appendSliceBounded(&buf) catch return error.BufferTooSmall;
                    try encodeValueBounded(@TypeOf(payload), payload, list);
                },
            }
        },
        else => unreachable,
    }
}

fn decodeValueStrict(comptime T: type, bytes: []const u8, cursor: *usize) TraceError!T {
    if (T == usize) {
        if (bytes.len - cursor.* < 8) return error.TruncatedTrace;
        const raw = std.mem.readInt(u64, bytes[cursor.*..][0..8], .little);
        cursor.* += 8;
        return std.math.cast(usize, raw) orelse return error.InvalidActionPayload;
    }
    if (T == isize) {
        if (bytes.len - cursor.* < 8) return error.TruncatedTrace;
        const raw = std.mem.readInt(i64, bytes[cursor.*..][0..8], .little);
        cursor.* += 8;
        return std.math.cast(isize, raw) orelse return error.InvalidActionPayload;
    }
    return switch (@typeInfo(T)) {
        .void => {},
        .bool => {
            if (cursor.* >= bytes.len) return error.TruncatedTrace;
            const b = bytes[cursor.*];
            cursor.* += 1;
            return switch (b) {
                0 => false,
                1 => true,
                else => error.InvalidActionPayload,
            };
        },
        .int => |info| {
            if (info.bits == 0) return 0;
            const byte_count = comptime (info.bits + 7) / 8;
            if (bytes.len - cursor.* < byte_count) return error.TruncatedTrace;
            const Padded = @Int(.unsigned, byte_count * 8);
            const padded = std.mem.readInt(Padded, bytes[cursor.*..][0..byte_count], .little);
            cursor.* += byte_count;
            const UnsignedRaw = @Int(.unsigned, info.bits);
            const raw = std.math.cast(UnsignedRaw, padded) orelse return error.InvalidActionPayload;
            return @bitCast(raw);
        },
        .float => |info| {
            const IntBits = @Int(.unsigned, info.bits);
            const raw = try decodeValueStrict(IntBits, bytes, cursor);
            return @bitCast(raw);
        },
        .optional => |opt| {
            if (cursor.* >= bytes.len) return error.TruncatedTrace;
            const tag = bytes[cursor.*];
            cursor.* += 1;
            return switch (tag) {
                0 => null,
                1 => try decodeValueStrict(opt.child, bytes, cursor),
                else => error.InvalidActionPayload,
            };
        },
        .array => |arr| {
            var out: T = undefined;
            if (arr.child == u8) {
                if (bytes.len - cursor.* < arr.len) return error.TruncatedTrace;
                @memcpy(out[0..arr.len], bytes[cursor.*..][0..arr.len]);
                cursor.* += arr.len;
            } else {
                for (out[0..arr.len]) |*elem| {
                    elem.* = try decodeValueStrict(arr.child, bytes, cursor);
                }
            }
            if (arr.sentinel_ptr) |s_ptr| {
                const sentinel_val: *const arr.child = @ptrCast(@alignCast(s_ptr));
                out[arr.len] = sentinel_val.*;
            }
            return out;
        },
        .@"enum" => |en| {
            if (bytes.len - cursor.* < 2) return error.TruncatedTrace;
            const variant_idx = std.mem.readInt(u16, bytes[cursor.*..][0..2], .little);
            cursor.* += 2;
            inline for (en.field_names, 0..) |fname, idx| {
                if (variant_idx == idx) {
                    return @field(T, fname);
                }
            }
            return error.InvalidActionPayload;
        },
        .@"struct" => |st| {
            var out: T = undefined;
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                @field(out, fname) = try decodeValueStrict(FieldT, bytes, cursor);
            }
            return out;
        },
        .@"union" => |un| {
            if (bytes.len - cursor.* < 2) return error.TruncatedTrace;
            const variant_idx = std.mem.readInt(u16, bytes[cursor.*..][0..2], .little);
            cursor.* += 2;
            inline for (un.field_names, un.field_types, 0..) |fname, FieldT, idx| {
                if (variant_idx == idx) {
                    const payload = try decodeValueStrict(FieldT, bytes, cursor);
                    return @unionInit(T, fname, payload);
                }
            }
            return error.InvalidActionPayload;
        },
        else => unreachable,
    };
}

pub fn maxEncodedStepSize(comptime Action: type) usize {
    comptime validateActionType(Action);
    return fault_plan_byte_len + comptime maxEncodedActionSize(Action);
}

pub fn encodeStepInto(
    comptime Action: type,
    step: TraceStep(Action),
    out_buf: []u8,
) TraceError![]u8 {
    comptime validateActionType(Action);
    var list = std.ArrayList(u8).initBuffer(out_buf);
    const plan_bytes = step.fault_plan.toBytes();
    if (!isValidStepFaultPlanBytes(plan_bytes)) return error.CorruptTraceRecord;
    list.appendSliceBounded(&plan_bytes) catch return error.BufferTooSmall;
    try encodeValueBounded(Action, step.action, &list);
    return list.items;
}

pub fn decodeStep(comptime Action: type, bytes: []const u8) TraceError!TraceStep(Action) {
    comptime validateActionType(Action);
    if (bytes.len < fault_plan_byte_len) return error.CorruptTraceRecord;
    const plan_bytes: [fault_plan_byte_len]u8 = bytes[0..fault_plan_byte_len].*;
    if (!isValidStepFaultPlanBytes(plan_bytes)) return error.CorruptTraceRecord;
    const fault_plan = env.StepFaultPlan.fromBytes(plan_bytes);

    var cursor: usize = fault_plan_byte_len;
    const action = decodeValueStrict(Action, bytes, &cursor) catch |err| switch (err) {
        error.TruncatedTrace => return error.CorruptTraceRecord,
        else => return err,
    };
    if (cursor != bytes.len) return error.CorruptTraceRecord;
    return .{
        .fault_plan = fault_plan,
        .action = action,
    };
}

fn encodeHeader(comptime Action: type, step_count: u32) [header_byte_len]u8 {
    var out: [header_byte_len]u8 = undefined;
    out[0..4].* = magic;
    std.mem.writeInt(u16, out[4..6], current_format_version, .little);
    std.mem.writeInt(u64, out[6..14], actionSchemaHash(Action), .little);
    std.mem.writeInt(u32, out[14..18], step_count, .little);
    return out;
}

pub fn encodeTraceInto(
    comptime Action: type,
    steps: []const TraceStep(Action),
    out_buf: []u8,
) TraceError![]u8 {
    comptime validateActionType(Action);
    if (steps.len > std.math.maxInt(u32)) return error.TooManyTraceSteps;

    var list = std.ArrayList(u8).initBuffer(out_buf);
    const header = encodeHeader(Action, @intCast(steps.len));
    list.appendSliceBounded(&header) catch return error.BufferTooSmall;

    for (steps) |step| {
        const len_pos = list.items.len;
        list.appendSliceBounded(&[_]u8{ 0, 0, 0, 0 }) catch return error.BufferTooSmall;
        const payload_start = list.items.len;

        const plan_bytes = step.fault_plan.toBytes();
        if (!isValidStepFaultPlanBytes(plan_bytes)) return error.CorruptTraceRecord;
        list.appendSliceBounded(&plan_bytes) catch return error.BufferTooSmall;
        try encodeValueBounded(Action, step.action, &list);

        const rec_len: u32 = @intCast(list.items.len - payload_start);
        std.mem.writeInt(u32, list.items[len_pos..][0..4], rec_len, .little);
    }

    return list.items;
}

pub fn encodeTrace(
    comptime Action: type,
    allocator: std.mem.Allocator,
    steps: []const TraceStep(Action),
) TraceError![]u8 {
    comptime validateActionType(Action);
    if (steps.len > std.math.maxInt(u32)) return error.TooManyTraceSteps;

    const max_step_bytes = 4 + fault_plan_byte_len + comptime maxEncodedActionSize(Action);
    const body_bytes = std.math.mul(usize, steps.len, max_step_bytes) catch return error.OutOfMemory;
    const max_total = std.math.add(usize, header_byte_len, body_bytes) catch return error.OutOfMemory;
    const temp = try allocator.alloc(u8, max_total);
    defer allocator.free(temp);

    const written = try encodeTraceInto(Action, steps, temp);
    return try allocator.dupe(u8, written);
}

fn isKnownEnumTag(comptime E: type, raw: @typeInfo(E).@"enum".tag_type) bool {
    inline for (@typeInfo(E).@"enum".field_values) |v| {
        if (raw == v) return true;
    }
    return false;
}

fn isValidStepFaultPlanBytes(plan_bytes: [fault_plan_byte_len]u8) bool {
    if (plan_bytes[31] != 0) return false;
    if (!isKnownEnumTag(env.StreamFaultKind, plan_bytes[28])) return false;
    if (!isKnownEnumTag(env.DiskFaultKind, plan_bytes[29])) return false;
    if (!isKnownEnumTag(env.StreamChannel, plan_bytes[30])) return false;
    return true;
}

pub fn decodeHeader(comptime Action: type, bytes: []const u8) TraceError!TraceHeader {
    comptime validateActionType(Action);
    if (bytes.len < header_byte_len) return error.TruncatedTrace;
    if (!std.mem.eql(u8, bytes[0..4], &magic)) return error.InvalidTraceMagic;

    const version = std.mem.readInt(u16, bytes[4..6], .little);
    if (version != current_format_version) return error.UnsupportedTraceVersion;

    const schema_hash = std.mem.readInt(u64, bytes[6..14], .little);
    if (schema_hash != actionSchemaHash(Action)) return error.ActionSchemaMismatch;

    const step_count = std.mem.readInt(u32, bytes[14..18], .little);
    return .{
        .format_version = version,
        .action_schema_hash = schema_hash,
        .step_count = step_count,
    };
}

pub const SchemaMismatch = struct {
    expected: u64,
    actual: u64,
};

pub fn schemaMismatch(comptime Action: type, bytes: []const u8) ?SchemaMismatch {
    _ = decodeHeader(Action, bytes) catch |err| {
        if (err != error.ActionSchemaMismatch) return null;
        return .{
            .expected = actionSchemaHash(Action),
            .actual = std.mem.readInt(u64, bytes[6..14], .little),
        };
    };
    return null;
}

pub fn TraceIterator(comptime Action: type) type {
    comptime validateActionType(Action);
    return struct {
        header: TraceHeader,
        bytes: []const u8,
        offset: usize,
        next_index: u32 = 0,

        pub fn init(bytes: []const u8) TraceError!@This() {
            const hdr = try decodeHeader(Action, bytes);
            return .{
                .header = hdr,
                .bytes = bytes,
                .offset = header_byte_len,
                .next_index = 0,
            };
        }

        pub fn currentByteOffset(self: @This()) usize {
            return self.offset;
        }

        pub fn remaining(self: @This()) u32 {
            return self.header.step_count - self.next_index;
        }

        pub fn next(self: *@This()) TraceError!?TraceStep(Action) {
            if (self.next_index >= self.header.step_count) {
                if (self.offset != self.bytes.len) return error.TrailingTraceBytes;
                return null;
            }
            if (self.bytes.len - self.offset < 4) return error.TruncatedTrace;
            const rec_len = std.mem.readInt(u32, self.bytes[self.offset..][0..4], .little);
            const payload_offset = self.offset + 4;

            if (rec_len < fault_plan_byte_len) return error.CorruptTraceRecord;
            if (self.bytes.len - payload_offset < rec_len) return error.TruncatedTrace;

            const rec_bytes = self.bytes[payload_offset..][0..rec_len];
            const plan_bytes = rec_bytes[0..fault_plan_byte_len].*;
            if (!isValidStepFaultPlanBytes(plan_bytes)) return error.CorruptTraceRecord;
            const plan = env.StepFaultPlan.fromBytes(plan_bytes);
            var action_cursor: usize = fault_plan_byte_len;
            const action = try decodeValueStrict(Action, rec_bytes, &action_cursor);
            if (action_cursor != rec_len) return error.CorruptTraceRecord;

            self.offset = payload_offset + rec_len;
            self.next_index += 1;
            return .{
                .fault_plan = plan,
                .action = action,
            };
        }
    };
}

pub fn writeJsonString(writer: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    try writer.writeByte('"');
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x80) {
            switch (c) {
                '"' => try writer.writeAll("\\\""),
                '\\' => try writer.writeAll("\\\\"),
                0x08 => try writer.writeAll("\\b"),
                0x0c => try writer.writeAll("\\f"),
                '\n' => try writer.writeAll("\\n"),
                '\r' => try writer.writeAll("\\r"),
                '\t' => try writer.writeAll("\\t"),
                0x00...0x07, 0x0b, 0x0e...0x1f => try writer.print("\\u{x:0>4}", .{c}),
                else => try writer.writeByte(c),
            }
            i += 1;
        } else {
            const seq_len = std.unicode.utf8ByteSequenceLength(c) catch {
                try writer.writeAll("\\ufffd");
                i += 1;
                continue;
            };
            if (i + seq_len <= s.len) {
                if (std.unicode.utf8Decode(s[i .. i + seq_len])) |_| {
                    try writer.writeAll(s[i .. i + seq_len]);
                    i += seq_len;
                    continue;
                } else |_| {}
            }
            try writer.writeAll("\\ufffd");
            i += 1;
        }
    }
    try writer.writeByte('"');
}

fn writeJsonInt(comptime T: type, writer: *std.Io.Writer, value: T) std.Io.Writer.Error!void {
    const quoted = T == usize or T == isize or @typeInfo(T).int.bits > 53;
    try writer.print(if (quoted) "\"{d}\"" else "{d}", .{value});
}

pub fn writeJsonValue(comptime T: type, writer: *std.Io.Writer, value: T) std.Io.Writer.Error!void {
    comptime validateActionType(T);
    switch (@typeInfo(T)) {
        .void => try writer.writeAll("{}"),
        .bool => try writer.writeAll(if (value) "true" else "false"),
        .int => try writeJsonInt(T, writer, value),
        .float => if (std.math.isFinite(value))
            try writer.print("{e}", .{value})
        else
            try writer.print("\"{d}\"", .{value}),
        .optional => |opt| if (value) |payload|
            try writeJsonValue(opt.child, writer, payload)
        else
            try writer.writeAll("null"),
        .array => |arr| {
            try writer.writeByte('[');
            for (value, 0..) |elem, i| {
                if (i > 0) try writer.writeByte(',');
                try writeJsonValue(arr.child, writer, elem);
            }
            try writer.writeByte(']');
        },
        .@"enum" => try writeJsonString(writer, @tagName(value)),
        .@"struct" => |st| {
            try writer.writeByte('{');
            inline for (st.field_names, st.field_types, 0..) |fname, FieldT, i| {
                if (i > 0) try writer.writeByte(',');
                try writeJsonString(writer, fname);
                try writer.writeByte(':');
                try writeJsonValue(FieldT, writer, @field(value, fname));
            }
            try writer.writeByte('}');
        },
        .@"union" => switch (value) {
            inline else => |payload, active_tag| {
                try writer.writeByte('{');
                try writeJsonString(writer, @tagName(active_tag));
                try writer.writeByte(':');
                try writeJsonValue(@TypeOf(payload), writer, payload);
                try writer.writeByte('}');
            },
        },
        else => unreachable,
    }
}

fn writeRawTagJson(comptime E: type, writer: *std.Io.Writer, raw: u8) std.Io.Writer.Error!void {
    if (std.enums.fromInt(E, raw)) |known| {
        try writeJsonString(writer, @tagName(known));
    } else {
        try writer.print("{d}", .{raw});
    }
}

pub fn writeFaultPlanJson(writer: *std.Io.Writer, plan: env.StepFaultPlan) std.Io.Writer.Error!void {
    if (std.mem.eql(u8, &plan.toBytes(), &env.StepFaultPlan.none.toBytes())) {
        return writer.writeAll("null");
    }
    try writer.print(
        "{{\"mono_delta_ns\":\"{d}\",\"wall_delta_ns\":\"{d}\",\"oom_on_nth_alloc\":",
        .{ plan.mono_delta_ns, plan.wall_delta_ns },
    );
    if (plan.oomIndex()) |nth| {
        try writer.print("{d}", .{nth});
    } else {
        try writer.writeAll("null");
    }
    try writer.writeAll(",\"stream\":{\"kind\":");
    try writeRawTagJson(env.StreamFaultKind, writer, plan.stream_fault_kind);
    try writer.writeAll(",\"channel\":");
    try writeRawTagJson(env.StreamChannel, writer, plan.stream_channel);
    try writer.print(
        ",\"target_op\":{d},\"max_bytes\":{d}}},\"disk\":{{\"kind\":",
        .{ plan.stream_target_op, plan.stream_max_bytes },
    );
    try writeRawTagJson(env.DiskFaultKind, writer, plan.disk_fault_kind);
    try writer.print(
        ",\"target_op\":{d},\"max_bytes\":{d}}}}}",
        .{ plan.disk_target_op, plan.disk_max_bytes },
    );
}

pub fn writeStepJson(
    comptime Action: type,
    writer: *std.Io.Writer,
    step: TraceStep(Action),
) std.Io.Writer.Error!void {
    try writer.writeAll("{\"action\":");
    try writeJsonValue(Action, writer, step.action);
    try writer.writeAll(",\"fault_plan\":");
    try writeFaultPlanJson(writer, step.fault_plan);
    try writer.writeByte('}');
}

const Base64Stream = struct {
    writer: *std.Io.Writer,
    pending: [3]u8 = undefined,
    len: usize = 0,

    fn write(self: *Base64Stream, bytes: []const u8) std.Io.Writer.Error!void {
        for (bytes) |b| {
            self.pending[self.len] = b;
            self.len += 1;
            if (self.len == self.pending.len) try self.finish();
        }
    }

    fn finish(self: *Base64Stream) std.Io.Writer.Error!void {
        if (self.len == 0) return;
        var out: [4]u8 = undefined;
        try self.writer.writeAll(std.base64.standard.Encoder.encode(&out, self.pending[0..self.len]));
        self.len = 0;
    }
};

pub fn writeTraceBase64(
    comptime Action: type,
    writer: *std.Io.Writer,
    steps: []const TraceStep(Action),
) (TraceError || std.Io.Writer.Error)!void {
    if (steps.len > std.math.maxInt(u32)) return error.TooManyTraceSteps;
    var stream: Base64Stream = .{ .writer = writer };
    try stream.write(&encodeHeader(Action, @intCast(steps.len)));
    for (steps) |step| {
        var step_buf: [maxEncodedStepSize(Action)]u8 = undefined;
        const encoded = try encodeStepInto(Action, step, &step_buf);
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(encoded.len), .little);
        try stream.write(&len_buf);
        try stream.write(encoded);
    }
    try stream.finish();
}

pub fn decodeTraceBase64WithDiag(
    comptime Action: type,
    allocator: std.mem.Allocator,
    text: []const u8,
    diag_out: ?*DecodeDiagnostic,
) (TraceDecodeError || error{InvalidTraceBase64})![]TraceStep(Action) {
    const decoder = std.base64.standard.Decoder;
    const byte_len = decoder.calcSizeForSlice(text) catch return error.InvalidTraceBase64;
    const bytes = try allocator.alloc(u8, byte_len);
    defer allocator.free(bytes);
    decoder.decode(bytes, text) catch return error.InvalidTraceBase64;
    return decodeTraceWithDiag(Action, allocator, bytes, diag_out);
}

pub fn decodeTraceBase64(
    comptime Action: type,
    allocator: std.mem.Allocator,
    text: []const u8,
) (TraceDecodeError || error{InvalidTraceBase64})![]TraceStep(Action) {
    return decodeTraceBase64WithDiag(Action, allocator, text, null);
}

fn stepsAreEncodable(comptime Action: type, steps: []const TraceStep(Action)) bool {
    if (steps.len > std.math.maxInt(u32)) return false;
    for (steps) |step| {
        if (!isValidStepFaultPlanBytes(step.fault_plan.toBytes())) return false;
    }
    return true;
}

pub fn writeTraceJson(
    comptime Action: type,
    writer: *std.Io.Writer,
    steps: []const TraceStep(Action),
) std.Io.Writer.Error!void {
    try writer.print(
        "{{\"action_schema_hash\":\"0x{x:0>16}\",\"sbtr_format_version\":{d},\"step_count\":{d},\"steps\":[",
        .{ actionSchemaHash(Action), current_format_version, steps.len },
    );
    for (steps, 0..) |step, i| {
        if (i > 0) try writer.writeByte(',');
        try writeStepJson(Action, writer, step);
    }
    try writer.writeAll("],\"sbtr_base64\":");
    if (stepsAreEncodable(Action, steps)) {
        try writer.writeByte('"');
        writeTraceBase64(Action, writer, steps) catch |err| switch (err) {
            error.WriteFailed => return error.WriteFailed,
            else => unreachable,
        };
        try writer.writeByte('"');
    } else {
        try writer.writeAll("null");
    }
    try writer.writeByte('}');
}

pub fn writeOptSchemaHashJson(writer: *std.Io.Writer, schema_hash: ?u64) std.Io.Writer.Error!void {
    if (schema_hash) |h| {
        try writer.print("\"0x{x:0>16}\"", .{h});
    } else {
        try writer.writeAll("null");
    }
}

pub const DecodeDiagnostic = struct {
    err: TraceDecodeError,
    record_index: ?u32 = null,
    byte_offset: usize = 0,
    declared_steps: ?u32 = null,
    expected_schema_hash: ?u64 = null,
    actual_schema_hash: ?u64 = null,

    fn forHeader(comptime Action: type, bytes: []const u8, err: TraceError) DecodeDiagnostic {
        const mismatch = schemaMismatch(Action, bytes);
        return .{
            .err = err,
            .expected_schema_hash = if (mismatch) |m| m.expected else null,
            .actual_schema_hash = if (mismatch) |m| m.actual else null,
        };
    }

    pub fn writeSummary(self: DecodeDiagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("sbtr_decode_error error={s} byte_offset={d}", .{
            @errorName(self.err),
            self.byte_offset,
        });
        if (self.record_index) |idx| {
            try writer.print(" record_index={d}", .{idx});
        }
        if (self.declared_steps) |n| {
            try writer.print(" declared_steps={d}", .{n});
        }
        if (self.expected_schema_hash) |h| {
            try writer.print(" expected_schema_hash=0x{x:0>16}", .{h});
        }
        if (self.actual_schema_hash) |h| {
            try writer.print(" actual_schema_hash=0x{x:0>16}", .{h});
        }
    }

    pub fn format(self: DecodeDiagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    pub fn writeJson(self: DecodeDiagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("{\"error\":");
        try writeJsonString(writer, @errorName(self.err));
        try writer.writeAll(",\"record_index\":");
        if (self.record_index) |idx| {
            try writer.print("{d}", .{idx});
        } else {
            try writer.writeAll("null");
        }
        try writer.print(",\"byte_offset\":{d},\"declared_steps\":", .{self.byte_offset});
        if (self.declared_steps) |n| {
            try writer.print("{d}", .{n});
        } else {
            try writer.writeAll("null");
        }
        try writer.writeAll(",\"expected_schema_hash\":");
        try writeOptSchemaHashJson(writer, self.expected_schema_hash);
        try writer.writeAll(",\"actual_schema_hash\":");
        try writeOptSchemaHashJson(writer, self.actual_schema_hash);
        try writer.writeByte('}');
    }
};

pub fn decodeTraceIntoWithDiag(
    comptime Action: type,
    bytes: []const u8,
    out_steps: []TraceStep(Action),
    diag_out: ?*DecodeDiagnostic,
) TraceError![]TraceStep(Action) {
    var iter = TraceIterator(Action).init(bytes) catch |err| {
        if (diag_out) |d| d.* = .forHeader(Action, bytes, err);
        return err;
    };
    if (iter.header.step_count > out_steps.len) {
        if (diag_out) |d| d.* = .{
            .err = error.BufferTooSmall,
            .record_index = null,
            .byte_offset = header_byte_len,
            .declared_steps = iter.header.step_count,
        };
        return error.BufferTooSmall;
    }

    var i: usize = 0;
    while (true) {
        const rec_offset = iter.currentByteOffset();
        const rec_idx = iter.next_index;
        const maybe_step = iter.next() catch |err| {
            if (diag_out) |d| d.* = .{
                .err = err,
                .record_index = if (err == error.TrailingTraceBytes) null else rec_idx,
                .byte_offset = rec_offset,
                .declared_steps = iter.header.step_count,
            };
            return err;
        };
        const step = maybe_step orelse break;
        out_steps[i] = step;
        i += 1;
    }
    return out_steps[0..i];
}

pub fn decodeTraceInto(
    comptime Action: type,
    bytes: []const u8,
    out_steps: []TraceStep(Action),
) TraceError![]TraceStep(Action) {
    return decodeTraceIntoWithDiag(Action, bytes, out_steps, null);
}

fn checkedDecodedBytes(
    comptime Action: type,
    step_count: usize,
    max_decoded_bytes: usize,
) error{DecodeBudgetExceeded}!usize {
    const required = std.math.mul(usize, step_count, @sizeOf(TraceStep(Action))) catch {
        return error.DecodeBudgetExceeded;
    };
    if (required > max_decoded_bytes) return error.DecodeBudgetExceeded;
    return required;
}

pub fn decodeTraceWithBudget(
    comptime Action: type,
    allocator: std.mem.Allocator,
    bytes: []const u8,
    max_decoded_bytes: usize,
    diag_out: ?*DecodeDiagnostic,
) TraceDecodeError![]TraceStep(Action) {
    const hdr = decodeHeader(Action, bytes) catch |err| {
        if (diag_out) |d| d.* = .forHeader(Action, bytes, err);
        return err;
    };
    const max_possible_steps = (bytes.len - header_byte_len) / (4 + fault_plan_byte_len);
    if (hdr.step_count > max_possible_steps) {
        if (diag_out) |d| {
            var it = TraceIterator(Action).init(bytes) catch |err| {
                d.* = .forHeader(Action, bytes, err);
                return err;
            };
            while (true) {
                const maybe_step = it.next() catch |err| {
                    d.* = .{
                        .err = err,
                        .record_index = it.next_index,
                        .byte_offset = it.offset,
                        .declared_steps = hdr.step_count,
                    };
                    return err;
                };
                if (maybe_step == null) break;
            }
            d.* = .{
                .err = error.TruncatedTrace,
                .record_index = it.next_index,
                .byte_offset = it.offset,
                .declared_steps = hdr.step_count,
            };
        }
        return error.TruncatedTrace;
    }

    _ = checkedDecodedBytes(Action, hdr.step_count, max_decoded_bytes) catch |err| {
        if (diag_out) |d| d.* = .{
            .err = err,
            .record_index = null,
            .byte_offset = header_byte_len,
            .declared_steps = hdr.step_count,
        };
        return err;
    };

    const steps = allocator.alloc(TraceStep(Action), hdr.step_count) catch |err| {
        if (diag_out) |d| d.* = .{
            .err = err,
            .record_index = null,
            .byte_offset = header_byte_len,
            .declared_steps = hdr.step_count,
        };
        return err;
    };
    errdefer allocator.free(steps);

    _ = try decodeTraceIntoWithDiag(Action, bytes, steps, diag_out);
    return steps;
}

pub fn decodeTraceWithDiag(
    comptime Action: type,
    allocator: std.mem.Allocator,
    bytes: []const u8,
    diag_out: ?*DecodeDiagnostic,
) TraceDecodeError![]TraceStep(Action) {
    return decodeTraceWithBudget(Action, allocator, bytes, default_max_decoded_bytes, diag_out);
}

pub fn decodeTrace(
    comptime Action: type,
    allocator: std.mem.Allocator,
    bytes: []const u8,
) TraceDecodeError![]TraceStep(Action) {
    return decodeTraceWithDiag(Action, allocator, bytes, null);
}

fn decodeFuzzFaultPlan(cursor: *poisons.ByteCursor) env.StepFaultPlan {
    const selector = cursor.nextU8();
    if ((selector & 0x03) != 0) {
        return .none;
    }
    var plan: env.StepFaultPlan = .none;
    const mode = (selector >> 2) & 0x07;
    switch (mode) {
        0 => {
            plan.mono_delta_ns = poisons.decodeInt(u16, cursor);
        },
        1 => {
            plan.mono_delta_ns = poisons.decodeInt(u16, cursor);
            plan.wall_delta_ns = poisons.decodeInt(i16, cursor);
        },
        2 => {
            plan.oom_on_nth_alloc = cursor.nextU8() % 16;
        },
        3 => {
            const kinds = [_]env.StreamFaultKind{ .partial, .would_block, .peer_eof, .rst };
            const kind = kinds[cursor.nextU8() % kinds.len];
            plan.stream_fault_kind = @backingInt(kind);
            plan.stream_target_op = cursor.nextU8() % 8;
            plan.stream_max_bytes = if (kind == .partial) (cursor.nextU8() % 64) + 1 else 0;
        },
        4 => {
            const kinds = [_]env.DiskFaultKind{ .torn_write, .fsync_err, .dir_fsync_err, .crash_now };
            const kind = kinds[cursor.nextU8() % kinds.len];
            plan.disk_fault_kind = @backingInt(kind);
            plan.disk_target_op = cursor.nextU8() % 8;
            plan.disk_max_bytes = if (kind == .torn_write) (cursor.nextU8() % 64) + 1 else 0;
        },
        else => {
            plan.mono_delta_ns = cursor.nextU8();
        },
    }
    return plan;
}

fn validateIntRangeSpec(comptime T: type, comptime spec: anytype) struct { min: T, max: T } {
    const SpecT = @TypeOf(spec);
    const spec_info = @typeInfo(SpecT);
    if (spec_info != .@"struct") {
        @compileError("trace: fuzz_bounds entry for integer type " ++ @typeName(T) ++ " must be a struct .{ .min = ..., .max = ... }");
    }
    if (!@hasField(SpecT, "min") or !@hasField(SpecT, "max")) {
        @compileError("trace: fuzz_bounds entry for integer type " ++ @typeName(T) ++ " must specify both .min and .max");
    }
    inline for (spec_info.@"struct".field_names) |fname| {
        if (!std.mem.eql(u8, fname, "min") and !std.mem.eql(u8, fname, "max")) {
            @compileError("trace: unknown field '" ++ fname ++ "' in integer fuzz_bounds for " ++ @typeName(T));
        }
    }
    const min_val: T = @field(spec, "min");
    const max_val: T = @field(spec, "max");
    if (min_val > max_val) {
        @compileError("trace: fuzz_bounds min must be <= max for " ++ @typeName(T));
    }
    return .{ .min = min_val, .max = max_val };
}

fn validateContainerBounds(comptime T: type, comptime bounds: anytype) void {
    const BoundsT = @TypeOf(bounds);
    const binfo = @typeInfo(BoundsT);
    if (binfo != .@"struct") {
        @compileError("trace: fuzz_bounds on " ++ @typeName(T) ++ " must be a struct literal mapping field names to bounds");
    }
    inline for (binfo.@"struct".field_names) |bname| {
        if (!@hasField(T, bname)) {
            @compileError("trace: fuzz_bounds references unknown field '" ++ bname ++ "' on " ++ @typeName(T));
        }
        const FieldT = @FieldType(T, bname);
        validateFuzzBounds(FieldT, @field(bounds, bname));
    }
}

fn validateFuzzBounds(comptime T: type, comptime override: anytype) void {
    const has_override = @TypeOf(override) != void;
    switch (@typeInfo(T)) {
        .int => {
            if (has_override) {
                _ = validateIntRangeSpec(T, override);
            }
        },
        .optional => |opt| {
            validateFuzzBounds(opt.child, override);
        },
        .array => |arr| {
            validateFuzzBounds(arr.child, override);
        },
        .@"struct" => |st| {
            if (@hasDecl(T, "fuzz_bounds")) {
                validateContainerBounds(T, T.fuzz_bounds);
            }
            if (has_override) {
                validateContainerBounds(T, override);
            }
            inline for (st.field_types) |FieldT| {
                validateFuzzBounds(FieldT, {});
            }
        },
        .@"union" => |un| {
            if (@hasDecl(T, "fuzz_bounds")) {
                validateContainerBounds(T, T.fuzz_bounds);
            }
            if (has_override) {
                validateContainerBounds(T, override);
            }
            inline for (un.field_types) |FieldT| {
                validateFuzzBounds(FieldT, {});
            }
        },
        else => {
            if (has_override) {
                @compileError("trace: fuzz_bounds is not supported for field type " ++ @typeName(T));
            }
        },
    }
}

fn decodeBoundedInt(
    comptime T: type,
    comptime min_val: T,
    comptime max_val: T,
    cursor: *poisons.ByteCursor,
) T {
    if (min_val == max_val) return min_val;
    const UnsignedT = @Int(.unsigned, @typeInfo(T).int.bits);
    const span: UnsignedT = @bitCast(max_val -% min_val);
    if (span == std.math.maxInt(UnsignedT)) {
        return poisons.decodeInt(T, cursor);
    }
    const count: UnsignedT = span + 1;
    const offset: UnsignedT = if (span <= std.math.maxInt(u8))
        @intCast(@as(u16, cursor.nextU8()) % @as(u16, @intCast(count)))
    else if (span <= std.math.maxInt(u16))
        @intCast(@as(u32, cursor.nextInt(u16)) % @as(u32, @intCast(count)))
    else
        cursor.nextInt(UnsignedT) % count;
    const min_bits: UnsignedT = @bitCast(min_val);
    return @bitCast(min_bits +% offset);
}

fn decodeFuzzValueWithBounds(
    comptime T: type,
    comptime override: anytype,
    cursor: *poisons.ByteCursor,
) T {
    const has_override = @TypeOf(override) != void;
    return switch (@typeInfo(T)) {
        .void => {},
        .bool => (cursor.nextU8() & 1) != 0,
        .int => if (comptime has_override) blk: {
            const range = comptime validateIntRangeSpec(T, override);
            break :blk decodeBoundedInt(T, range.min, range.max, cursor);
        } else poisons.decodeInt(T, cursor),
        .float => |info| if (info.bits == 32) poisons.decodeF32(cursor) else poisons.decodeF64(cursor),
        .optional => |opt| if ((cursor.nextU8() & 3) == 0)
            null
        else
            decodeFuzzValueWithBounds(opt.child, override, cursor),
        .array => |arr| blk: {
            var out: T = undefined;
            for (out[0..arr.len]) |*elem| {
                elem.* = decodeFuzzValueWithBounds(arr.child, override, cursor);
            }
            if (arr.sentinel_ptr) |s_ptr| {
                const sentinel_val: *const arr.child = @ptrCast(@alignCast(s_ptr));
                out[arr.len] = sentinel_val.*;
            }
            break :blk out;
        },
        .@"enum" => |en| blk: {
            const pick = cursor.nextInt(u16) % @as(u16, @intCast(en.field_names.len));
            inline for (en.field_names, 0..) |fname, idx| {
                if (pick == idx) break :blk @field(T, fname);
            }
            break :blk @field(T, en.field_names[0]);
        },
        .@"struct" => |st| blk: {
            var out: T = undefined;
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                if (comptime has_override and @hasField(@TypeOf(override), fname)) {
                    @field(out, fname) = decodeFuzzValueWithBounds(FieldT, @field(override, fname), cursor);
                } else if (comptime @hasDecl(T, "fuzz_bounds") and @hasField(@TypeOf(T.fuzz_bounds), fname)) {
                    @field(out, fname) = decodeFuzzValueWithBounds(FieldT, @field(T.fuzz_bounds, fname), cursor);
                } else {
                    @field(out, fname) = decodeFuzzValueWithBounds(FieldT, {}, cursor);
                }
            }
            break :blk out;
        },
        .@"union" => |un| blk: {
            const pick = cursor.nextInt(u16) % @as(u16, @intCast(un.field_names.len));
            inline for (un.field_names, un.field_types, 0..) |fname, FieldT, idx| {
                if (pick == idx) {
                    const payload = if (comptime has_override and @hasField(@TypeOf(override), fname))
                        decodeFuzzValueWithBounds(FieldT, @field(override, fname), cursor)
                    else if (comptime @hasDecl(T, "fuzz_bounds") and @hasField(@TypeOf(T.fuzz_bounds), fname))
                        decodeFuzzValueWithBounds(FieldT, @field(T.fuzz_bounds, fname), cursor)
                    else
                        decodeFuzzValueWithBounds(FieldT, {}, cursor);
                    break :blk @unionInit(T, fname, payload);
                }
            }
            const FirstT = un.field_types[0];
            const first_name = un.field_names[0];
            const first_payload = if (comptime has_override and @hasField(@TypeOf(override), first_name))
                decodeFuzzValueWithBounds(FirstT, @field(override, first_name), cursor)
            else if (comptime @hasDecl(T, "fuzz_bounds") and @hasField(@TypeOf(T.fuzz_bounds), first_name))
                decodeFuzzValueWithBounds(FirstT, @field(T.fuzz_bounds, first_name), cursor)
            else
                decodeFuzzValueWithBounds(FirstT, {}, cursor);
            break :blk @unionInit(T, first_name, first_payload);
        },
        else => unreachable,
    };
}

pub fn decodeFuzzBytes(
    comptime Action: type,
    fuzz_bytes: []const u8,
    out_steps: []TraceStep(Action),
) []TraceStep(Action) {
    comptime {
        validateActionType(Action);
        validateFuzzBounds(Action, {});
    }
    if (fuzz_bytes.len == 0 or out_steps.len == 0) return out_steps[0..0];

    var cursor = poisons.ByteCursor.init(fuzz_bytes);
    var count: usize = 0;
    while (cursor.remaining() > 0 and count < out_steps.len) : (count += 1) {
        const plan = decodeFuzzFaultPlan(&cursor);
        const action = decodeFuzzValueWithBounds(Action, {}, &cursor);
        out_steps[count] = .{
            .fault_plan = plan,
            .action = action,
        };
    }
    return out_steps[0..count];
}

fn appendEscapedCommentText(
    text: []const u8,
    list: *std.ArrayList(u8),
    gpa: std.mem.Allocator,
) error{OutOfMemory}!void {
    for (text) |ch| {
        switch (ch) {
            '\n' => try list.appendSlice(gpa, "\\n"),
            '\r' => try list.appendSlice(gpa, "\\r"),
            '\t' => try list.appendSlice(gpa, "\\t"),
            else => if (ch >= 0x20 and ch <= 0x7e)
                try list.append(gpa, ch)
            else
                try list.print(gpa, "\\x{x:0>2}", .{ch}),
        }
    }
}

fn appendFormattedValue(
    comptime T: type,
    value: T,
    list: *std.ArrayList(u8),
    gpa: std.mem.Allocator,
) error{OutOfMemory}!void {
    switch (@typeInfo(T)) {
        .void => try list.appendSlice(gpa, "{}"),
        .bool => try list.appendSlice(gpa, if (value) "true" else "false"),
        .int, .float => try list.print(gpa, "{d}", .{value}),
        .optional => |opt| {
            if (value) |payload| {
                try appendFormattedValue(opt.child, payload, list, gpa);
            } else {
                try list.appendSlice(gpa, "null");
            }
        },
        .array => |arr| {
            try list.appendSlice(gpa, ".{ ");
            for (value, 0..) |elem, idx| {
                if (idx > 0) try list.appendSlice(gpa, ", ");
                try appendFormattedValue(arr.child, elem, list, gpa);
            }
            try list.appendSlice(gpa, " }");
        },
        .@"enum" => {
            try list.append(gpa, '.');
            try appendEscapedCommentText(@tagName(value), list, gpa);
        },
        .@"struct" => |st| {
            try list.appendSlice(gpa, ".{ ");
            inline for (st.field_names, st.field_types, 0..) |fname, FieldT, idx| {
                if (idx > 0) try list.appendSlice(gpa, ", ");
                try list.append(gpa, '.');
                try appendEscapedCommentText(fname, list, gpa);
                try list.appendSlice(gpa, " = ");
                try appendFormattedValue(FieldT, @field(value, fname), list, gpa);
            }
            try list.appendSlice(gpa, " }");
        },
        .@"union" => {
            switch (value) {
                inline else => |payload, active_tag| {
                    const PayloadT = @TypeOf(payload);
                    if (PayloadT == void) {
                        try list.append(gpa, '.');
                        try appendEscapedCommentText(@tagName(active_tag), list, gpa);
                    } else {
                        try list.appendSlice(gpa, ".{ .");
                        try appendEscapedCommentText(@tagName(active_tag), list, gpa);
                        try list.appendSlice(gpa, " = ");
                        try appendFormattedValue(PayloadT, payload, list, gpa);
                        try list.appendSlice(gpa, " }");
                    }
                },
            }
        },
        else => unreachable,
    }
}

pub fn formatTraceAlloc(
    comptime Action: type,
    allocator: std.mem.Allocator,
    steps: []const TraceStep(Action),
) error{OutOfMemory}![]u8 {
    comptime validateActionType(Action);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);

    try list.print(
        allocator,
        "SBTR v{d} (schema_hash=0x{x:0>16}, steps={d})\n",
        .{ current_format_version, actionSchemaHash(Action), steps.len },
    );

    for (steps, 0..) |step, idx| {
        try list.print(
            allocator,
            "  [{d}] mono_delta_ns={d} wall_delta_ns={d}",
            .{ idx, step.fault_plan.mono_delta_ns, step.fault_plan.wall_delta_ns },
        );
        if (step.fault_plan.oomIndex()) |oom_idx| {
            try list.print(allocator, " oom_on_nth_alloc={d}", .{oom_idx});
        }
        const sk = step.fault_plan.streamKind();
        if (sk != .none) {
            const sc = step.fault_plan.streamChannel();
            if (sc == .any) {
                try list.print(
                    allocator,
                    " stream_fault={s}@{d}(max={d})",
                    .{ @tagName(sk), step.fault_plan.stream_target_op, step.fault_plan.stream_max_bytes },
                );
            } else {
                try list.print(
                    allocator,
                    " stream_fault={s}:{s}@{d}(max={d})",
                    .{ @tagName(sc), @tagName(sk), step.fault_plan.stream_target_op, step.fault_plan.stream_max_bytes },
                );
            }
        }
        const dk = step.fault_plan.diskKind();
        if (dk != .none) {
            try list.print(
                allocator,
                " disk_fault={s}@{d}(max={d})",
                .{ @tagName(dk), step.fault_plan.disk_target_op, step.fault_plan.disk_max_bytes },
            );
        }
        try list.appendSlice(allocator, " action=");
        try appendFormattedValue(Action, step.action, &list, allocator);
        try list.append(allocator, '\n');
    }

    return try list.toOwnedSlice(allocator);
}

pub fn emitZigRegressionTestWithReplay(
    comptime Action: type,
    allocator: std.mem.Allocator,
    test_name: []const u8,
    steps: []const TraceStep(Action),
    replay_body: []const u8,
) TraceError![]u8 {
    comptime validateActionType(Action);
    const sbtr_bytes = try encodeTrace(Action, allocator, steps);
    defer allocator.free(sbtr_bytes);

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);

    try list.appendSlice(allocator, "test \"");
    for (test_name) |ch| {
        switch (ch) {
            '\\' => try list.appendSlice(allocator, "\\\\"),
            '"' => try list.appendSlice(allocator, "\\\""),
            '\n' => try list.appendSlice(allocator, "\\n"),
            '\r' => try list.appendSlice(allocator, "\\r"),
            '\t' => try list.appendSlice(allocator, "\\t"),
            else => if (ch >= 0x20 and ch <= 0x7e)
                try list.append(allocator, ch)
            else
                try list.print(allocator, "\\x{x:0>2}", .{ch}),
        }
    }
    try list.appendSlice(allocator, "\" {\n");
    try list.appendSlice(allocator, "    const regression_sbtr = [_]u8{");
    for (sbtr_bytes, 0..) |b, idx| {
        if (idx > 0) try list.appendSlice(allocator, ",");
        if (idx % 16 == 0) {
            try list.appendSlice(allocator, "\n       ");
        }
        try list.print(allocator, " 0x{x:0>2}", .{b});
    }
    try list.appendSlice(allocator, "\n    };\n");
    try list.appendSlice(allocator, replay_body);
    if (replay_body.len == 0 or replay_body[replay_body.len - 1] != '\n') {
        try list.append(allocator, '\n');
    }
    try list.appendSlice(allocator, "}\n");

    return try list.toOwnedSlice(allocator);
}

pub fn emitZigRegressionTest(
    comptime Action: type,
    allocator: std.mem.Allocator,
    test_name: []const u8,
    steps: []const TraceStep(Action),
) TraceError![]u8 {
    return emitZigRegressionTestWithReplay(
        Action,
        allocator,
        test_name,
        steps,
        "    _ = &regression_sbtr;\n",
    );
}

test "SBTR encodeTrace/decodeTrace round-trip, schema-mismatch rejection, and printer/emitter" {
    const NodeId = enum(u8) { alpha = 0, beta = 1 };
    const SampleActionV1 = union(enum) {
        acquire: NodeId,
        advance_clock: u64,
        write_payload: struct {
            slot: u16,
            tag: [4]u8,
            urgent: bool,
        },
        reset,
    };

    const SampleActionV2 = union(enum) {
        acquire: NodeId,
        advance_clock: u32,
        write_payload: struct {
            slot: u16,
            tag: [4]u8,
            urgent: bool,
        },
        reset,
    };

    try std.testing.expect(actionSchemaHash(SampleActionV1) != actionSchemaHash(SampleActionV2));

    const Step = TraceStep(SampleActionV1);
    const steps = [_]Step{
        .{
            .fault_plan = env.StepFaultPlan.withClock(100, -25),
            .action = .{ .acquire = .alpha },
        },
        .{
            .fault_plan = env.StepFaultPlan.withOom(2),
            .action = .{
                .write_payload = .{
                    .slot = 7,
                    .tag = "ABCD".*,
                    .urgent = true,
                },
            },
        },
        .{
            .fault_plan = .none,
            .action = .reset,
        },
    };

    const encoded = try encodeTrace(SampleActionV1, std.testing.allocator, &steps);
    defer std.testing.allocator.free(encoded);

    const decoded = try decodeTrace(SampleActionV1, std.testing.allocator, encoded);
    defer std.testing.allocator.free(decoded);

    try std.testing.expectEqual(steps.len, decoded.len);
    for (steps, decoded) |expected, actual| {
        try std.testing.expectEqual(expected, actual);
    }

    try std.testing.expectError(
        error.ActionSchemaMismatch,
        decodeTrace(SampleActionV2, std.testing.allocator, encoded),
    );

    var bad_magic = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(bad_magic);
    bad_magic[0] = 'X';
    try std.testing.expectError(
        error.InvalidTraceMagic,
        decodeTrace(SampleActionV1, std.testing.allocator, bad_magic),
    );

    var bad_version = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(bad_version);
    std.mem.writeInt(u16, bad_version[4..6], 99, .little);
    try std.testing.expectError(
        error.UnsupportedTraceVersion,
        decodeTrace(SampleActionV1, std.testing.allocator, bad_version),
    );

    const first_plan_offset = header_byte_len + 4;
    var bad_stream_kind = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(bad_stream_kind);
    bad_stream_kind[first_plan_offset + 28] = 0xff;
    try std.testing.expectError(
        error.CorruptTraceRecord,
        decodeTrace(SampleActionV1, std.testing.allocator, bad_stream_kind),
    );

    var bad_disk_kind = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(bad_disk_kind);
    bad_disk_kind[first_plan_offset + 29] = 0xfe;
    try std.testing.expectError(
        error.CorruptTraceRecord,
        decodeTrace(SampleActionV1, std.testing.allocator, bad_disk_kind),
    );

    var bad_reserved_0 = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(bad_reserved_0);
    bad_reserved_0[first_plan_offset + 30] = 0x7f;
    try std.testing.expectError(
        error.CorruptTraceRecord,
        decodeTrace(SampleActionV1, std.testing.allocator, bad_reserved_0),
    );

    var bad_reserved_1 = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(bad_reserved_1);
    bad_reserved_1[first_plan_offset + 31] = 0x80;
    try std.testing.expectError(
        error.CorruptTraceRecord,
        decodeTrace(SampleActionV1, std.testing.allocator, bad_reserved_1),
    );

    var bad_plan = env.StepFaultPlan.none;
    bad_plan.stream_fault_kind = 99;
    const bad_enc_steps = [_]Step{.{ .fault_plan = bad_plan, .action = .reset }};
    try std.testing.expectError(
        error.CorruptTraceRecord,
        encodeTrace(SampleActionV1, std.testing.allocator, &bad_enc_steps),
    );

    const printed = try formatTraceAlloc(SampleActionV1, std.testing.allocator, decoded);
    defer std.testing.allocator.free(printed);
    try std.testing.expect(std.mem.indexOf(u8, printed, "SBTR v1") != null);
    try std.testing.expect(std.mem.indexOf(u8, printed, "oom_on_nth_alloc=2") != null);

    const zig_src = try emitZigRegressionTest(
        SampleActionV1,
        std.testing.allocator,
        "reproduce sample regression",
        decoded,
    );
    defer std.testing.allocator.free(zig_src);
    try std.testing.expect(std.mem.indexOf(u8, zig_src, "const regression_sbtr = [_]u8{") != null);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, zig_src, "//"));

    const replay_src = try emitZigRegressionTestWithReplay(
        SampleActionV1,
        std.testing.allocator,
        "reproduce with replay body",
        decoded,
        "    const steps = try sinebar.trace.decodeTrace(SampleActionV1, std.testing.allocator, &regression_sbtr);\n    defer std.testing.allocator.free(steps);\n",
    );
    defer std.testing.allocator.free(replay_src);
    try std.testing.expect(std.mem.indexOf(u8, replay_src, "decodeTrace(SampleActionV1") != null);

    const HighBitEnum = enum(u64) {
        low = 0,
        high = (@as(u64, 1) << 63) + 7,
    };
    const HighBitAction = union(enum) {
        tag: HighBitEnum,
    };
    try std.testing.expect(actionSchemaHash(HighBitAction) != 0);

    const ExplicitTagA = union(enum(u8)) {
        move: u8 = 1,
        stop: void = 2,
    };
    const ExplicitTagB = union(enum(u8)) {
        move: u8 = 7,
        stop: void = 2,
    };
    try std.testing.expect(actionSchemaHash(ExplicitTagA) != actionSchemaHash(ExplicitTagB));

    const SentinelA = [2:0]u8;
    const SentinelB = [2:255]u8;
    const NonSentinel = [2]u8;
    try std.testing.expect(actionSchemaHash(SentinelA) != actionSchemaHash(SentinelB));
    try std.testing.expect(actionSchemaHash(SentinelA) != actionSchemaHash(NonSentinel));

    const CollapsingEnum = enum(u8) {
        a = 0,
        b = 1,
        pub fn canonicalView(_: @This()) u8 {
            return 0;
        }
    };
    try std.testing.expect(actionSchemaHash([1:CollapsingEnum.a]CollapsingEnum) != actionSchemaHash([1:CollapsingEnum.b]CollapsingEnum));

    const sent_steps = [_]TraceStep(SentinelA){
        .{ .action = .{ 'o', 'k' } },
    };
    const sent_bytes = try encodeTrace(SentinelA, std.testing.allocator, &sent_steps);
    defer std.testing.allocator.free(sent_bytes);
    try std.testing.expectError(error.ActionSchemaMismatch, decodeHeader(SentinelB, sent_bytes));
    const sent_dec = try decodeTrace(SentinelA, std.testing.allocator, sent_bytes);
    defer std.testing.allocator.free(sent_dec);
    try std.testing.expectEqual(@as(u8, 0), sent_dec[0].action[2]);

    var fuzz_sent_out: [4]TraceStep(SentinelB) = undefined;
    const fuzz_sent = decodeFuzzBytes(SentinelB, &[_]u8{ 1, 2, 3, 4, 5, 6 }, &fuzz_sent_out);
    try std.testing.expect(fuzz_sent.len > 0);
    try std.testing.expectEqual(@as(u8, 255), fuzz_sent[0].action[2]);

    const ComptimeFieldStruct = struct {
        comptime version: u8 = 1,
        value: u16,
    };
    try std.testing.expect(!isSerializableActionType(ComptimeFieldStruct));

    const NewlineTagEnum = enum(u8) {
        @"first\nsecond" = 0,
    };
    const nl_steps = [_]TraceStep(NewlineTagEnum){.{ .action = .@"first\nsecond" }};
    const escaped_src = try emitZigRegressionTest(
        NewlineTagEnum,
        std.testing.allocator,
        "quote \"and\"\nnewline",
        &nl_steps,
    );
    defer std.testing.allocator.free(escaped_src);
    try std.testing.expect(std.mem.indexOf(u8, escaped_src, "test \"quote \\\"and\\\"\\nnewline\"") != null);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, escaped_src, "//"));
    const nl_printed = try formatTraceAlloc(NewlineTagEnum, std.testing.allocator, &nl_steps);
    defer std.testing.allocator.free(nl_printed);
    try std.testing.expect(std.mem.indexOf(u8, nl_printed, "action=.first\\nsecond\n") != null);
}

test "decodeFuzzBytes maps arbitrary fuzz inputs infallibly into valid TraceStep slices" {
    const FuzzAction = union(enum) {
        nop,
        set_delta: i32,
        scale: f32,
        pair: struct { a: u8, b: bool },
    };

    var out: [32]TraceStep(FuzzAction) = undefined;
    const empty_res = decodeFuzzBytes(FuzzAction, "", &out);
    try std.testing.expectEqual(@as(usize, 0), empty_res.len);

    const noise = [_]u8{ 0x00, 0xff, 0x42, 0x13, 0x37, 0x80, 0x7f, 0x01, 0xfe, 0xca, 0x55, 0xaa };
    const steps_a = decodeFuzzBytes(FuzzAction, &noise, &out);
    try std.testing.expect(steps_a.len > 0);

    var out_b: [32]TraceStep(FuzzAction) = undefined;
    const steps_b = decodeFuzzBytes(FuzzAction, &noise, &out_b);
    try std.testing.expectEqual(steps_a.len, steps_b.len);
    for (steps_a, steps_b) |sa, sb| {
        try std.testing.expect(hash.canonicalEql(sa, sb));
        try std.testing.expectEqual(hash.canonicalHash(sa), hash.canonicalHash(sb));
    }
}

test "encodeStepInto and decodeStep round-trip and reject invalid buffers and records" {
    const MiniAction = union(enum) {
        nop,
        set: u32,
    };
    const step: TraceStep(MiniAction) = .{
        .fault_plan = env.StepFaultPlan.withOom(2),
        .action = .{ .set = 0x1234_5678 },
    };

    const max_sz = comptime maxEncodedStepSize(MiniAction);
    var small_buf: [16]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, encodeStepInto(MiniAction, step, &small_buf));

    var buf: [max_sz]u8 = undefined;
    const encoded = try encodeStepInto(MiniAction, step, &buf);
    const decoded = try decodeStep(MiniAction, encoded);
    try std.testing.expect(hash.canonicalEql(step.fault_plan, decoded.fault_plan));
    try std.testing.expect(hash.canonicalEql(step.action, decoded.action));

    try std.testing.expectError(error.CorruptTraceRecord, decodeStep(MiniAction, encoded[0 .. encoded.len - 1]));

    var extra: [max_sz + 1]u8 = undefined;
    @memcpy(extra[0..encoded.len], encoded);
    extra[encoded.len] = 0xaa;
    try std.testing.expectError(error.CorruptTraceRecord, decodeStep(MiniAction, extra[0 .. encoded.len + 1]));

    var bad_plan = buf;
    bad_plan[31] = 1;
    try std.testing.expectError(error.CorruptTraceRecord, decodeStep(MiniAction, bad_plan[0..encoded.len]));
    var bad_ch = buf;
    bad_ch[30] = 0x7f;
    try std.testing.expectError(error.CorruptTraceRecord, decodeStep(MiniAction, bad_ch[0..encoded.len]));
}

test "TraceStep.init and TraceStep.withFault construct steps cleanly" {
    const Action = union(enum) { ping: u16, reset: void };
    const Step = TraceStep(Action);

    const plain = Step.init(.{ .ping = 7 });
    try std.testing.expectEqual(env.StepFaultPlan.none, plain.fault_plan);
    try std.testing.expectEqual(@as(u64, 0), plain.monoDeltaNs());
    try std.testing.expectEqual(@as(i64, 0), plain.wallDeltaNs());
    try std.testing.expectEqual(Action{ .ping = 7 }, plain.action);

    const plan = env.StepFaultPlan.withClock(250, -50).andOom(1);
    const faulted = Step.withFault(.reset, plan);
    try std.testing.expectEqual(plan, faulted.fault_plan);
    try std.testing.expectEqual(@as(u64, 250), faulted.monoDeltaNs());
    try std.testing.expectEqual(@as(i64, -50), faulted.wallDeltaNs());
    try std.testing.expectEqual(Action.reset, faulted.action);
}

test "decodeFuzzBytes honors fuzz_bounds on structs, unions, signed ints, optionals, and arrays" {
    const SlotAction = struct {
        slot: u8,
        delta: i8,
        opt_slot: ?u8,
        pair: [2]u16,
        fixed: i16,
        unbounded: u8,

        pub const fuzz_bounds = .{
            .slot = .{ .min = 0, .max = 5 },
            .delta = .{ .min = -3, .max = 4 },
            .opt_slot = .{ .min = 1, .max = 6 },
            .pair = .{ .min = 10, .max = 20 },
            .fixed = .{ .min = -7, .max = -7 },
        };
    };

    var prng = std.Random.SplitMix64.init(0x517e_ba70_f022_0001);
    var noise: [2048]u8 = undefined;
    for (&noise) |*b| b.* = @truncate(prng.next());

    var out: [128]TraceStep(SlotAction) = undefined;
    const steps = decodeFuzzBytes(SlotAction, &noise, &out);
    try std.testing.expect(steps.len >= 32);

    var saw_slot_0 = false;
    var saw_slot_5 = false;
    var saw_neg_delta = false;
    var saw_pos_delta = false;
    for (steps) |s| {
        const a = s.action;
        try std.testing.expect(a.slot <= 5);
        try std.testing.expect(a.delta >= -3 and a.delta <= 4);
        if (a.opt_slot) |opt| {
            try std.testing.expect(opt >= 1 and opt <= 6);
        }
        for (a.pair) |v| {
            try std.testing.expect(v >= 10 and v <= 20);
        }
        try std.testing.expectEqual(@as(i16, -7), a.fixed);
        if (a.slot == 0) saw_slot_0 = true;
        if (a.slot == 5) saw_slot_5 = true;
        if (a.delta < 0) saw_neg_delta = true;
        if (a.delta > 0) saw_pos_delta = true;
    }
    try std.testing.expect(saw_slot_0);
    try std.testing.expect(saw_slot_5);
    try std.testing.expect(saw_neg_delta);
    try std.testing.expect(saw_pos_delta);

    const UnionAction = union(enum) {
        del: u8,
        put: struct {
            slot: u8,
            weight: i32,
        },
        nop: void,

        pub const fuzz_bounds = .{
            .del = .{ .min = 0, .max = 5 },
            .put = .{
                .slot = .{ .min = 0, .max = 5 },
                .weight = .{ .min = -100, .max = 100 },
            },
        };
    };

    var union_out: [128]TraceStep(UnionAction) = undefined;
    const union_steps = decodeFuzzBytes(UnionAction, &noise, &union_out);
    try std.testing.expect(union_steps.len >= 32);
    for (union_steps) |s| {
        switch (s.action) {
            .del => |slot| try std.testing.expect(slot <= 5),
            .put => |p| {
                try std.testing.expect(p.slot <= 5);
                try std.testing.expect(p.weight >= -100 and p.weight <= 100);
            },
            .nop => {},
        }
    }
}

test "TraceIterator streams SBTR steps with zero allocation and preserves failing offsets" {
    const Action = enum(u8) { alpha, beta };
    const steps = [_]TraceStep(Action){
        TraceStep(Action).init(.alpha),
        TraceStep(Action).withFault(.beta, env.StepFaultPlan.withClock(42, -7)),
    };
    var buf: [256]u8 = undefined;
    const encoded = try encodeTraceInto(Action, &steps, &buf);

    var iter = try TraceIterator(Action).init(encoded);
    try std.testing.expectEqual(@as(u32, 2), iter.remaining());
    try std.testing.expectEqual(header_byte_len, iter.currentByteOffset());

    const s0 = (try iter.next()).?;
    try std.testing.expectEqual(Action.alpha, s0.action);
    try std.testing.expectEqual(@as(u32, 1), iter.remaining());

    const s1 = (try iter.next()).?;
    try std.testing.expectEqual(Action.beta, s1.action);
    try std.testing.expectEqual(@as(u64, 42), s1.monoDeltaNs());
    try std.testing.expectEqual(@as(i64, -7), s1.wallDeltaNs());
    try std.testing.expectEqual(@as(u32, 0), iter.remaining());

    try std.testing.expectEqual(@as(?TraceStep(Action), null), try iter.next());
}

test "trace: decodeTraceIntoWithDiag and DecodeDiagnostic report record index, byte offset, and JSON" {
    const Action = enum(u8) { alpha, beta };
    const Step = TraceStep(Action);
    const steps = [_]Step{ Step.init(.alpha), Step.init(.beta) };
    var buf: [256]u8 = undefined;
    const encoded = try encodeTraceInto(Action, &steps, &buf);

    var corrupt: [256]u8 = undefined;
    @memcpy(corrupt[0..encoded.len], encoded);
    const rec1_offset: usize = header_byte_len + 4 + fault_plan_byte_len + 2;
    corrupt[rec1_offset + 4 + 31] = 0xff;

    var out: [4]Step = undefined;
    var diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(
        error.CorruptTraceRecord,
        decodeTraceIntoWithDiag(Action, corrupt[0..encoded.len], &out, &diag),
    );
    try std.testing.expectEqual(error.CorruptTraceRecord, diag.err);
    try std.testing.expectEqual(@as(?u32, 1), diag.record_index);
    try std.testing.expectEqual(rec1_offset, diag.byte_offset);
    try std.testing.expectEqual(@as(?u32, 2), diag.declared_steps);

    var summary_buf: [192]u8 = undefined;
    var sw = std.Io.Writer.fixed(&summary_buf);
    try diag.writeSummary(&sw);
    try std.testing.expectEqualStrings(
        "sbtr_decode_error error=CorruptTraceRecord byte_offset=56 record_index=1 declared_steps=2",
        sw.buffered(),
    );

    var json_buf: [192]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try diag.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("CorruptTraceRecord", parsed.value.object.get("error").?.string);
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("record_index").?.integer);
    try std.testing.expectEqual(@as(i64, @intCast(rec1_offset)), parsed.value.object.get("byte_offset").?.integer);
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("declared_steps").?.integer);

    var trailing: [260]u8 = undefined;
    @memcpy(trailing[0..encoded.len], encoded);
    trailing[encoded.len] = 0x77;
    try std.testing.expectError(
        error.TrailingTraceBytes,
        decodeTraceWithDiag(Action, std.testing.allocator, trailing[0 .. encoded.len + 1], &diag),
    );
    try std.testing.expectEqual(@as(?u32, null), diag.record_index);
    try std.testing.expectEqual(encoded.len, diag.byte_offset);

    try std.testing.expectError(
        error.OutOfMemory,
        decodeTraceWithDiag(Action, std.testing.failing_allocator, encoded, &diag),
    );
    try std.testing.expectEqual(error.OutOfMemory, diag.err);
    try std.testing.expectEqual(@as(?u32, null), diag.record_index);
    try std.testing.expectEqual(header_byte_len, diag.byte_offset);
    try std.testing.expectEqual(@as(?u32, 2), diag.declared_steps);

    var esc_buf: [96]u8 = undefined;
    var ew = std.Io.Writer.fixed(&esc_buf);
    try writeJsonString(&ew, "a\"b\\c\n\x01\xc3\xa9\xff");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\n\\u0001\xc3\xa9\\ufffd\"", ew.buffered());
    const esc_parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, ew.buffered(), .{});
    defer esc_parsed.deinit();
    try std.testing.expectEqualStrings("a\"b\\c\n\x01\xc3\xa9\xef\xbf\xbd", esc_parsed.value.string);
}

test "trace: decodeTraceWithDiag preflight truncation reports exact failing record index and offset" {
    const Action = enum(u8) { a = 0, b = 1 };
    const alloc = std.testing.allocator;
    const steps = [_]TraceStep(Action){
        TraceStep(Action).init(.a),
        TraceStep(Action).init(.b),
    };
    const encoded = try encodeTrace(Action, alloc, &steps);
    defer alloc.free(encoded);

    const trunc_offset = header_byte_len + (encoded.len - header_byte_len) / 2;
    const truncated = encoded[0..trunc_offset];

    var into_buf: [2]TraceStep(Action) = undefined;
    var into_diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(
        error.TruncatedTrace,
        decodeTraceIntoWithDiag(Action, truncated, &into_buf, &into_diag),
    );

    var alloc_diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(
        error.TruncatedTrace,
        decodeTraceWithDiag(Action, alloc, truncated, &alloc_diag),
    );

    try std.testing.expectEqual(@as(?u32, 1), into_diag.record_index);
    try std.testing.expectEqual(trunc_offset, into_diag.byte_offset);
    try std.testing.expectEqual(into_diag.err, alloc_diag.err);
    try std.testing.expectEqual(into_diag.record_index, alloc_diag.record_index);
    try std.testing.expectEqual(into_diag.byte_offset, alloc_diag.byte_offset);
    try std.testing.expectEqual(into_diag.declared_steps, alloc_diag.declared_steps);
}

test "trace: decodeTrace enforces checked decoded-memory budget before allocation while TraceIterator streams unbounded" {
    const WideAction = union(enum) {
        noop: void,
        blob: [65536]u8,
    };
    const alloc = std.testing.allocator;

    const step_count: u32 = @intCast((default_max_decoded_bytes / @sizeOf(TraceStep(WideAction))) + 1);
    var one_rec_buf: [64]u8 = undefined;
    const noop_step: TraceStep(WideAction) = TraceStep(WideAction).init(.noop);
    const one_rec = try encodeStepInto(WideAction, noop_step, &one_rec_buf);

    const total_wire_len = header_byte_len + @as(usize, step_count) * (4 + one_rec.len);
    const wire = try alloc.alloc(u8, total_wire_len);
    defer alloc.free(wire);

    @memcpy(wire[0..4], &magic);
    std.mem.writeInt(u16, wire[4..6], current_format_version, .little);
    std.mem.writeInt(u64, wire[6..14], actionSchemaHash(WideAction), .little);
    std.mem.writeInt(u32, wire[14..18], step_count, .little);

    var cursor: usize = header_byte_len;
    for (0..step_count) |_| {
        std.mem.writeInt(u32, wire[cursor..][0..4], @intCast(one_rec.len), .little);
        cursor += 4;
        @memcpy(wire[cursor .. cursor + one_rec.len], one_rec);
        cursor += one_rec.len;
    }
    try std.testing.expectEqual(total_wire_len, cursor);

    var diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(
        error.DecodeBudgetExceeded,
        decodeTraceWithDiag(WideAction, std.testing.failing_allocator, wire, &diag),
    );
    try std.testing.expectEqual(error.DecodeBudgetExceeded, diag.err);
    try std.testing.expectEqual(@as(?u32, null), diag.record_index);
    try std.testing.expectEqual(header_byte_len, diag.byte_offset);
    try std.testing.expectEqual(@as(?u32, step_count), diag.declared_steps);

    var iter = try TraceIterator(WideAction).init(wire);
    var streamed: u32 = 0;
    while (try iter.next()) |step| {
        try std.testing.expect(step.action == .noop);
        streamed += 1;
    }
    try std.testing.expectEqual(step_count, streamed);
}

test "trace: decodeTraceWithBudget enforces exact byte boundary, zero-step traces, and multiplication overflow" {
    const Action = enum(u8) { a = 0, b = 1 };
    const alloc = std.testing.allocator;
    const steps = [_]TraceStep(Action){
        TraceStep(Action).init(.a),
        TraceStep(Action).init(.b),
    };
    const encoded = try encodeTrace(Action, alloc, &steps);
    defer alloc.free(encoded);

    const exact_bytes = steps.len * @sizeOf(TraceStep(Action));
    var diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(
        error.DecodeBudgetExceeded,
        decodeTraceWithBudget(Action, std.testing.failing_allocator, encoded, exact_bytes - 1, &diag),
    );
    try std.testing.expectEqual(error.DecodeBudgetExceeded, diag.err);
    try std.testing.expectEqual(@as(?u32, 2), diag.declared_steps);

    const decoded = try decodeTraceWithBudget(Action, alloc, encoded, exact_bytes, &diag);
    defer alloc.free(decoded);
    try std.testing.expectEqual(@as(usize, 2), decoded.len);

    const empty_encoded = try encodeTrace(Action, alloc, &.{});
    defer alloc.free(empty_encoded);
    const empty_decoded = try decodeTraceWithBudget(Action, alloc, empty_encoded, 0, &diag);
    defer alloc.free(empty_decoded);
    try std.testing.expectEqual(@as(usize, 0), empty_decoded.len);

    try std.testing.expectError(
        error.DecodeBudgetExceeded,
        checkedDecodedBytes(Action, std.math.maxInt(usize), std.math.maxInt(usize)),
    );
}

test "trace: TraceError remains narrow for non-budget APIs while budget decoders return TraceDecodeError" {
    const Action = enum(u8) { a = 0 };
    try std.testing.expect(@typeInfo(TraceError).error_set.error_names.?.len == 10);
    try std.testing.expectEqual(TraceError, @typeInfo(@TypeOf(encodeTrace(Action, std.testing.allocator, &.{}))).error_union.error_set);
    try std.testing.expectEqual(TraceError, @typeInfo(@TypeOf(decodeHeader(Action, &.{}))).error_union.error_set);
    try std.testing.expectEqual(TraceError, @typeInfo(@TypeOf(TraceIterator(Action).init(&.{}))).error_union.error_set);
    try std.testing.expectEqual(TraceError, @typeInfo(@TypeOf(decodeTraceInto(Action, &.{}, &.{}))).error_union.error_set);
    try std.testing.expectEqual(TraceDecodeError, @typeInfo(@TypeOf(decodeTrace(Action, std.testing.allocator, &.{}))).error_union.error_set);
    try std.testing.expectEqual(TraceDecodeError, @typeInfo(@TypeOf(decodeTraceWithDiag(Action, std.testing.allocator, &.{}, null))).error_union.error_set);
    try std.testing.expectEqual(TraceDecodeError, @typeInfo(@TypeOf(decodeTraceWithBudget(Action, std.testing.allocator, &.{}, 0, null))).error_union.error_set);
}

test "writeTraceJson embeds every step losslessly and its base64 decodes to the encodeTrace bytes" {
    const alloc = std.testing.allocator;
    const Mode = enum { fast, slow };
    const Action = union(enum) {
        put: struct { key: u64, mode: ?Mode, bytes: [2]u8 },
        scale: f32,
        signed: i7,
        reset,
    };
    const Step = TraceStep(Action);
    const steps = [_]Step{
        .init(.{ .put = .{ .key = std.math.maxInt(u64), .mode = .slow, .bytes = .{ 0, 255 } } }),
        .withFault(.{ .scale = std.math.nan(f32) }, env.StepFaultPlan.withOom(3).andClock(9, -7)),
        .withFault(.{ .scale = 1.5 }, .withStreamFault(.partial, 2, 11)),
        .withFault(.{ .signed = -64 }, .withDiskFault(.torn_write, 1, 5)),
        .init(.reset),
    };

    for (0..steps.len + 1) |count| {
        const slice = steps[0..count];
        var out: std.Io.Writer.Allocating = .init(alloc);
        defer out.deinit();
        try writeTraceJson(Action, &out.writer, slice);

        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(@as(i64, @intCast(count)), obj.get("step_count").?.integer);
        try std.testing.expectEqual(count, obj.get("steps").?.array.items.len);

        const decoded = try decodeTraceBase64(Action, alloc, obj.get("sbtr_base64").?.string);
        defer alloc.free(decoded);
        const direct = try encodeTrace(Action, alloc, slice);
        defer alloc.free(direct);
        const reencoded = try encodeTrace(Action, alloc, decoded);
        defer alloc.free(reencoded);
        try std.testing.expectEqualSlices(u8, direct, reencoded);
    }

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try writeTraceJson(Action, &out.writer, &steps);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, out.written(), .{});
    defer parsed.deinit();
    const items = parsed.value.object.get("steps").?.array.items;
    const put = items[0].object.get("action").?.object.get("put").?.object;
    try std.testing.expectEqualStrings("18446744073709551615", put.get("key").?.string);
    try std.testing.expectEqualStrings("slow", put.get("mode").?.string);
    try std.testing.expect(items[0].object.get("fault_plan").? == .null);
    const oom_plan = items[1].object.get("fault_plan").?.object;
    try std.testing.expectEqual(@as(i64, 3), oom_plan.get("oom_on_nth_alloc").?.integer);
    try std.testing.expectEqualStrings("-7", oom_plan.get("wall_delta_ns").?.string);
    const stream = items[2].object.get("fault_plan").?.object.get("stream").?.object;
    try std.testing.expectEqualStrings("partial", stream.get("kind").?.string);
    const disk = items[3].object.get("fault_plan").?.object.get("disk").?.object;
    try std.testing.expectEqualStrings("torn_write", disk.get("kind").?.string);

    try std.testing.expectError(error.InvalidTraceBase64, decodeTraceBase64(Action, alloc, "U0JU!"));
    try std.testing.expectError(error.TruncatedTrace, decodeTraceBase64(Action, alloc, "U0JU"));
}

test "writeTraceJson reports null sbtr_base64 for a fault plan that cannot be encoded" {
    const Action = enum { tick };
    var plan: env.StepFaultPlan = .none;
    plan.disk_fault_kind = 0xEE;
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try writeTraceJson(Action, &out.writer, &.{.withFault(.tick, plan)});
    try std.testing.expect(std.mem.find(u8, out.written(), "\"kind\":238") != null);
    try std.testing.expect(std.mem.endsWith(u8, out.written(), "\"sbtr_base64\":null}"));
}

test "trace: a schema mismatch reports the expected and actual action schema hashes" {
    const Old = union(enum) { add: u8 };
    const New = union(enum) { add: u16 };
    const alloc = std.testing.allocator;
    const encoded = try encodeTrace(Old, alloc, &.{.init(.{ .add = 1 })});
    defer alloc.free(encoded);

    var diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(error.ActionSchemaMismatch, decodeTraceWithDiag(New, alloc, encoded, &diag));
    try std.testing.expectEqual(@as(?u64, actionSchemaHash(New)), diag.expected_schema_hash);
    try std.testing.expectEqual(@as(?u64, actionSchemaHash(Old)), diag.actual_schema_hash);

    var into: [1]TraceStep(New) = undefined;
    var into_diag: DecodeDiagnostic = undefined;
    try std.testing.expectError(error.ActionSchemaMismatch, decodeTraceIntoWithDiag(New, encoded, &into, &into_diag));
    try std.testing.expectEqual(diag, into_diag);

    var buf: [512]u8 = undefined;
    var expected_buf: [128]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "{f}", .{diag});
    const expected_text = try std.fmt.bufPrint(&expected_buf, " expected_schema_hash=0x{x:0>16} actual_schema_hash=0x{x:0>16}", .{
        actionSchemaHash(New), actionSchemaHash(Old),
    });
    try std.testing.expect(std.mem.endsWith(u8, text, expected_text));

    var writer: std.Io.Writer = .fixed(&buf);
    try diag.writeJson(&writer);
    const expected_json = try std.fmt.bufPrint(&expected_buf, ",\"expected_schema_hash\":\"0x{x:0>16}\",\"actual_schema_hash\":\"0x{x:0>16}\"}}", .{
        actionSchemaHash(New), actionSchemaHash(Old),
    });
    try std.testing.expect(std.mem.endsWith(u8, writer.buffered(), expected_json));

    try std.testing.expectError(error.InvalidTraceMagic, decodeTraceWithDiag(New, alloc, "NOPE00000000000000", &diag));
    try std.testing.expectEqual(@as(?u64, null), diag.expected_schema_hash);
    try std.testing.expectEqual(@as(?SchemaMismatch, null), schemaMismatch(Old, encoded));
}
