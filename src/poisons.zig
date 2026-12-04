const std = @import("std");

/// Deterministic byte cursor for total, infallible mapping of fuzz or PRNG bytes
/// into hostile domain values. When input bytes are exhausted, draws deterministic
/// fallback bytes from a SplitMix64 mixer seeded by the input length.
pub const ByteCursor = struct {
    bytes: []const u8,
    pos: usize = 0,
    fallback: std.Random.SplitMix64,

    pub fn init(bytes: []const u8) ByteCursor {
        const seed = std.hash.Wyhash.hash(0x9e37_79b9_7f4a_7c15, bytes);
        return .{
            .bytes = bytes,
            .pos = 0,
            .fallback = std.Random.SplitMix64.init(seed),
        };
    }

    pub fn remaining(self: ByteCursor) usize {
        return self.bytes.len - self.pos;
    }

    pub fn nextU8(self: *ByteCursor) u8 {
        if (self.pos < self.bytes.len) {
            const b = self.bytes[self.pos];
            self.pos += 1;
            return b;
        }
        return @truncate(self.fallback.next());
    }

    /// Reads any integer type `T` (including non-byte-aligned bit widths such as `u1`..`u128`).
    pub fn nextInt(self: *ByteCursor, comptime T: type) T {
        const info = @typeInfo(T);
        comptime std.debug.assert(info == .int);
        const bits = info.int.bits;
        comptime std.debug.assert(bits <= 65528);
        if (bits == 0) return 0;

        const byte_count = (bits + 7) / 8;
        const WideU = @Int(.unsigned, byte_count * 8);
        var buf: [byte_count]u8 = undefined;
        for (&buf) |*b| {
            b.* = self.nextU8();
        }
        const wide = std.mem.readInt(WideU, &buf, .little);
        const UnsignedT = @Int(.unsigned, bits);
        const truncated: UnsignedT = @truncate(wide);
        return @bitCast(truncated);
    }

    pub fn choose(self: *ByteCursor, comptime T: type, pool: []const T) T {
        std.debug.assert(pool.len > 0);
        const idx = @as(usize, self.nextU8()) % pool.len;
        return pool[idx];
    }
};

/// Canonical hostile `f32` pool covering `NaN` (quiet + payload), `±Inf`, `±0.0`,
/// subnormals, sub-pixel geometry edges, and finite extremes.
pub const f32_poisons = [_]f32{
    0.0,
    -0.0,
    1.0,
    -1.0,
    0.5,
    -0.5,
    1.5,
    2.0,
    std.math.floatTrueMin(f32),
    -std.math.floatTrueMin(f32),
    std.math.floatMin(f32),
    -std.math.floatMin(f32),
    std.math.floatEps(f32),
    -std.math.floatEps(f32),
    std.math.floatMax(f32),
    -std.math.floatMax(f32),
    std.math.inf(f32),
    -std.math.inf(f32),
    std.math.nan(f32),
    @bitCast(@as(u32, 0xffc0_0001)), // negative quiet NaN with payload
};

/// Canonical hostile `f64` pool covering `NaN` (quiet + payload), `±Inf`, `±0.0`,
/// subnormals, precision-boundary integers (`2^53 ± 1`), and finite extremes.
pub const f64_poisons = [_]f64{
    0.0,
    -0.0,
    1.0,
    -1.0,
    0.5,
    -0.5,
    1.5,
    2.0,
    9007199254740991.0, // 2^53 - 1
    9007199254740992.0, // 2^53
    -9007199254740992.0,
    std.math.floatTrueMin(f64),
    -std.math.floatTrueMin(f64),
    std.math.floatMin(f64),
    -std.math.floatMin(f64),
    std.math.floatEps(f64),
    -std.math.floatEps(f64),
    std.math.floatMax(f64),
    -std.math.floatMax(f64),
    std.math.inf(f64),
    -std.math.inf(f64),
    std.math.nan(f64),
    @bitCast(@as(u64, 0xfff8_0000_0000_0001)), // negative quiet NaN with payload
};

fn clampToInt(comptime T: type, comptime val: comptime_int) T {
    const min_v = std.math.minInt(T);
    const max_v = std.math.maxInt(T);
    if (val < min_v) return min_v;
    if (val > max_v) return max_v;
    return @intCast(val);
}

/// Returns a deterministic hostile boundary pool for any integer type `T`
/// (`0`, `1`, `2`, `maxInt - 2`, `maxInt - 1`, `maxInt`, plus signed `minInt`,
/// `minInt + 1`, `-2`, `-1` or unsigned half-range wraparound pivots).
/// Safely clamps values for narrow integer widths (e.g. `u1`, `i2`, `u8`, `i8`).
pub fn intPoisons(comptime T: type) [10]T {
    const info = @typeInfo(T);
    comptime std.debug.assert(info == .int);
    const max_v = std.math.maxInt(T);
    const min_v = std.math.minInt(T);
    if (info.int.signedness == .signed) {
        return .{
            clampToInt(T, 0),
            clampToInt(T, 1),
            clampToInt(T, -1),
            clampToInt(T, 2),
            clampToInt(T, -2),
            min_v,
            clampToInt(T, @as(comptime_int, min_v) + 1),
            clampToInt(T, @as(comptime_int, max_v) - 2),
            clampToInt(T, @as(comptime_int, max_v) - 1),
            max_v,
        };
    } else {
        const half: comptime_int = @as(comptime_int, max_v) / 2;
        return .{
            clampToInt(T, 0),
            clampToInt(T, 1),
            clampToInt(T, 2),
            clampToInt(T, half - 1),
            clampToInt(T, half),
            clampToInt(T, half + 1),
            clampToInt(T, @as(comptime_int, max_v) - 3),
            clampToInt(T, @as(comptime_int, max_v) - 2),
            clampToInt(T, @as(comptime_int, max_v) - 1),
            max_v,
        };
    }
}

/// Hostile UTF-8 and raw byte-frame slices: empty, NUL-embedded, non-ASCII
/// whitespace/control/unassigned codepoints (`U+0085` NEL, `U+200B` ZWSP,
/// `U+0378` unassigned), overlong encodings, lone continuations, surrogate halves,
/// truncated multi-byte sequences, and 255/256/257-byte boundary frames.
pub const utf8_and_frame_poisons = [_][]const u8{
    "",
    "\x00",
    "a\x00b",
    "\xc2\x85", // U+0085 (NEXT LINE)
    "\xe2\x80\x8b", // U+200B (ZERO WIDTH SPACE)
    "\xcd\xb8", // U+0378 (unassigned codepoint)
    "\xef\xbb\xbf", // UTF-8 BOM
    "\x80", // lone continuation byte
    "\xc0\xaf", // overlong '/'
    "\xe0\x80\xaf", // 3-byte overlong '/'
    "\xed\xa0\x80", // UTF-16 high surrogate half U+D800
    "\xed\xbf\xbf", // UTF-16 low surrogate half U+DFFF
    "\xc2", // truncated 2-byte sequence
    "\xe2\x82", // truncated 3-byte sequence
    "\xf0\x9f\x92", // truncated 4-byte sequence
    "\xf4\x90\x80\x80", // above U+10FFFF
    "\xff\xfe\xfd\xfc", // invalid 0xFF..0xFC header bytes
    &@as([255]u8, @splat('a')),
    &@as([256]u8, @splat('a')),
    &@as([257]u8, @splat('a')),
    (&@as([255]u8, @splat('a'))) ++ "\xc3\xa9", // 257-byte valid UTF-8 crossing 256-byte boundary
    (&@as([255]u8, @splat('a'))) ++ "\xc3", // 256-byte truncated UTF-8 at exact 256-byte boundary
};

/// Boundary frame lengths (`0`, `1`, `2`, `63..65`, `127..129`, `255..257`,
/// `1023..1025`, `4095..4097`, `16383..16385`, `65535..65536`).
pub const boundary_lengths = [_]usize{
    0,     1,     2,
    63,    64,    65,
    127,   128,   129,
    255,   256,   257,
    1023,  1024,  1025,
    4095,  4096,  4097,
    16383, 16384, 16385,
    65535, 65536,
};

/// Infallibly decodes a hostile or arbitrary `f32` from `cursor` (biasing 75%
/// toward `f32_poisons` and 25% toward raw bit patterns).
pub fn decodeF32(cursor: *ByteCursor) f32 {
    const selector = cursor.nextU8();
    if ((selector & 0x3) != 0) {
        return f32_poisons[@as(usize, selector >> 2) % f32_poisons.len];
    }
    return @bitCast(cursor.nextInt(u32));
}

/// Infallibly decodes a hostile or arbitrary `f64` from `cursor` (biasing 75%
/// toward `f64_poisons` and 25% toward raw bit patterns).
pub fn decodeF64(cursor: *ByteCursor) f64 {
    const selector = cursor.nextU8();
    if ((selector & 0x3) != 0) {
        return f64_poisons[@as(usize, selector >> 2) % f64_poisons.len];
    }
    return @bitCast(cursor.nextInt(u64));
}

/// Infallibly decodes an integer of type `T` from `cursor` (biasing 75% toward
/// `intPoisons(T)` and 25% toward full-width decoded integers).
pub fn decodeInt(comptime T: type, cursor: *ByteCursor) T {
    const pool = comptime intPoisons(T);
    const selector = cursor.nextU8();
    if ((selector & 0x3) != 0) {
        return pool[@as(usize, selector >> 2) % pool.len];
    }
    return cursor.nextInt(T);
}

/// Selects a hostile UTF-8 or boundary-length frame slice from `utf8_and_frame_poisons`,
/// or copies a bounded hostile byte frame into `out_buf`.
pub fn decodeFrame(cursor: *ByteCursor, out_buf: []u8) []const u8 {
    const selector = cursor.nextU8();
    if ((selector & 0x1) == 0 or out_buf.len == 0) {
        const sample = utf8_and_frame_poisons[@as(usize, selector >> 1) % utf8_and_frame_poisons.len];
        const n = @min(sample.len, out_buf.len);
        @memcpy(out_buf[0..n], sample[0..n]);
        return out_buf[0..n];
    }
    const target_len = @min(
        out_buf.len,
        boundary_lengths[@as(usize, cursor.nextU8()) % boundary_lengths.len],
    );
    for (out_buf[0..target_len]) |*b| {
        b.* = cursor.nextU8();
    }
    return out_buf[0..target_len];
}

test "f32 and f64 poison pools contain NaN, Inf, signed zeros, and subnormals" {
    var saw_nan32 = false;
    var saw_pos_inf32 = false;
    var saw_neg_inf32 = false;
    var saw_neg_zero32 = false;
    var saw_subnormal32 = false;

    for (f32_poisons) |v| {
        if (std.math.isNan(v)) saw_nan32 = true;
        if (std.math.isPositiveInf(v)) saw_pos_inf32 = true;
        if (std.math.isNegativeInf(v)) saw_neg_inf32 = true;
        if (v == 0.0 and std.math.signbit(v)) saw_neg_zero32 = true;
        if (v != 0.0 and !std.math.isNan(v) and @abs(v) < std.math.floatMin(f32)) saw_subnormal32 = true;
    }
    try std.testing.expect(saw_nan32 and saw_pos_inf32 and saw_neg_inf32 and saw_neg_zero32 and saw_subnormal32);

    var saw_nan64 = false;
    var saw_pos_inf64 = false;
    var saw_neg_inf64 = false;
    var saw_neg_zero64 = false;
    var saw_subnormal64 = false;

    for (f64_poisons) |v| {
        if (std.math.isNan(v)) saw_nan64 = true;
        if (std.math.isPositiveInf(v)) saw_pos_inf64 = true;
        if (std.math.isNegativeInf(v)) saw_neg_inf64 = true;
        if (v == 0.0 and std.math.signbit(v)) saw_neg_zero64 = true;
        if (v != 0.0 and !std.math.isNan(v) and @abs(v) < std.math.floatMin(f64)) saw_subnormal64 = true;
    }
    try std.testing.expect(saw_nan64 and saw_pos_inf64 and saw_neg_inf64 and saw_neg_zero64 and saw_subnormal64);
}

test "intPoisons and UTF-8/frame poisons cover boundary invariants including narrow ints" {
    const u1_pool = intPoisons(u1);
    try std.testing.expect(std.mem.indexOfScalar(u1, &u1_pool, 0) != null);
    try std.testing.expect(std.mem.indexOfScalar(u1, &u1_pool, 1) != null);

    const i2_pool = intPoisons(i2);
    try std.testing.expect(std.mem.indexOfScalar(i2, &i2_pool, -2) != null);
    try std.testing.expect(std.mem.indexOfScalar(i2, &i2_pool, 1) != null);

    const u32_pool = intPoisons(u32);
    try std.testing.expect(std.mem.indexOfScalar(u32, &u32_pool, 0) != null);
    try std.testing.expect(std.mem.indexOfScalar(u32, &u32_pool, 1) != null);
    try std.testing.expect(std.mem.indexOfScalar(u32, &u32_pool, std.math.maxInt(u32) - 2) != null);
    try std.testing.expect(std.mem.indexOfScalar(u32, &u32_pool, std.math.maxInt(u32) - 1) != null);
    try std.testing.expect(std.mem.indexOfScalar(u32, &u32_pool, std.math.maxInt(u32)) != null);

    const i64_pool = intPoisons(i64);
    try std.testing.expect(std.mem.indexOfScalar(i64, &i64_pool, std.math.minInt(i64)) != null);
    try std.testing.expect(std.mem.indexOfScalar(i64, &i64_pool, -1) != null);
    try std.testing.expect(std.mem.indexOfScalar(i64, &i64_pool, std.math.maxInt(i64)) != null);

    var saw_257_valid = false;
    var saw_invalid_utf8 = false;
    for (utf8_and_frame_poisons) |s| {
        if (s.len == 257 and std.unicode.utf8ValidateSlice(s)) {
            saw_257_valid = true;
        }
        if (!std.unicode.utf8ValidateSlice(s)) {
            saw_invalid_utf8 = true;
        }
    }
    try std.testing.expect(saw_257_valid);
    try std.testing.expect(saw_invalid_utf8);
}

test "ByteCursor decoders are total and deterministic across empty, short, and narrow-int slices" {
    var c1 = ByteCursor.init("");
    var c2 = ByteCursor.init("");
    for (0..32) |_| {
        const f1 = decodeF32(&c1);
        const f2 = decodeF32(&c2);
        try std.testing.expectEqual(@as(u32, @bitCast(f1)), @as(u32, @bitCast(f2)));

        const d1 = decodeF64(&c1);
        const d2 = decodeF64(&c2);
        try std.testing.expectEqual(@as(u64, @bitCast(d1)), @as(u64, @bitCast(d2)));

        try std.testing.expectEqual(decodeInt(u64, &c1), decodeInt(u64, &c2));
        try std.testing.expectEqual(decodeInt(u1, &c1), decodeInt(u1, &c2));
        try std.testing.expectEqual(decodeInt(i2, &c1), decodeInt(i2, &c2));
        try std.testing.expectEqual(decodeInt(u12, &c1), decodeInt(u12, &c2));

        var buf1: [300]u8 = undefined;
        var buf2: [300]u8 = undefined;
        try std.testing.expectEqualSlices(u8, decodeFrame(&c1, &buf1), decodeFrame(&c2, &buf2));
    }
}

test "selector exhaustion reaches every entry in f32, f64, int, and frame poison pools" {
    var f32_reached: [f32_poisons.len]bool = @splat(false);
    var f64_reached: [f64_poisons.len]bool = @splat(false);
    const u32_pool = comptime intPoisons(u32);
    var u32_reached: [u32_pool.len]bool = @splat(false);
    var frame_reached: [utf8_and_frame_poisons.len]bool = @splat(false);

    for (0..256) |sel_usize| {
        const sel: u8 = @intCast(sel_usize);

        if ((sel & 0x3) != 0) {
            var c_f32 = ByteCursor.init(&.{sel});
            const v32_bits: u32 = @bitCast(decodeF32(&c_f32));
            for (f32_poisons, 0..) |p, idx| {
                if (@as(u32, @bitCast(p)) == v32_bits) f32_reached[idx] = true;
            }

            var c_f64 = ByteCursor.init(&.{sel});
            const v64_bits: u64 = @bitCast(decodeF64(&c_f64));
            for (f64_poisons, 0..) |p, idx| {
                if (@as(u64, @bitCast(p)) == v64_bits) f64_reached[idx] = true;
            }

            var c_u32 = ByteCursor.init(&.{sel});
            const vu32 = decodeInt(u32, &c_u32);
            for (u32_pool, 0..) |p, idx| {
                if (p == vu32) u32_reached[idx] = true;
            }
        }

        if ((sel & 0x1) == 0) {
            var c_frame = ByteCursor.init(&.{sel});
            var out_buf: [257]u8 = undefined;
            const frame = decodeFrame(&c_frame, &out_buf);
            for (utf8_and_frame_poisons, 0..) |p, idx| {
                if (std.mem.eql(u8, p, frame)) frame_reached[idx] = true;
            }
        }
    }

    for (f32_reached) |r| try std.testing.expect(r);
    for (f64_reached) |r| try std.testing.expect(r);
    for (u32_reached) |r| try std.testing.expect(r);
    for (frame_reached) |r| try std.testing.expect(r);
}
