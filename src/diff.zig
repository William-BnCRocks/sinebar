const std = @import("std");
const hash = @import("hash.zig");
pub const sbpp = @import("sbpp.zig");

pub const sbpp_magic = sbpp.sbpp_magic;
pub const sbpp_protocol_version = sbpp.sbpp_protocol_version;
pub const max_frame_payload_bytes = sbpp.max_frame_payload_bytes;
pub const frame_header_bytes = sbpp.frame_header_bytes;
pub const hello_payload_bytes = sbpp.hello_payload_bytes;
pub const ack_start_payload_bytes = sbpp.ack_start_payload_bytes;
pub const step_result_payload_bytes = sbpp.step_result_payload_bytes;
pub const FrameType = sbpp.FrameType;
pub const StepOutcome = sbpp.StepOutcome;
pub const StepResultPayload = sbpp.StepResultPayload;
pub const StepDigest = sbpp.StepDigest;
pub const ChildConfig = sbpp.ChildConfig;
pub const RunStatus = sbpp.RunStatus;
pub const ChildRunResult = sbpp.ChildRunResult;
pub const DiffStatus = sbpp.DiffStatus;
pub const CrossBinaryResult = sbpp.CrossBinaryResult;
pub const FrameHeader = sbpp.FrameHeader;
pub const encodeFrameHeader = sbpp.encodeFrameHeader;
pub const decodeFrameHeader = sbpp.decodeFrameHeader;
pub const encodeHelloPayload = sbpp.encodeHelloPayload;
pub const validateHelloPayload = sbpp.validateHelloPayload;
pub const encodeStepPayloadInto = sbpp.encodeStepPayloadInto;
pub const DecodedStepPayload = sbpp.DecodedStepPayload;
pub const decodeStepPayload = sbpp.decodeStepPayload;
pub const encodeAckStartPayload = sbpp.encodeAckStartPayload;
pub const decodeAckStartPayload = sbpp.decodeAckStartPayload;
pub const DecodedStepResult = sbpp.DecodedStepResult;
pub const encodeStepResultPayload = sbpp.encodeStepResultPayload;
pub const decodeStepResultPayload = sbpp.decodeStepResultPayload;
pub const SbppChild = sbpp.SbppChild;
pub const SbppDriver = sbpp.SbppDriver;

/// Comparison tolerance for `DifferentialOracle` and `valuesMatch`.
pub const Tolerance = union(enum) {
    /// Exact bit-pattern equality for floats and canonical equality for all
    /// other types.
    bit_exact,
    /// Unit-in-the-last-place (ULP) bound for IEEE-754 `f32`/`f64` values,
    /// with canonical equality for all non-float fields.
    ulp: struct {
        max_ulps: u64 = 1,
        allow_nan_equal: bool = true,
        signed_zero_equal: bool = true,
    },
};

fn orderedFloatBits32(v: f32) u32 {
    const bits: u32 = @bitCast(v);
    if ((bits & 0x8000_0000) != 0) {
        return 0x8000_0000 - (bits & 0x7fff_ffff);
    }
    return 0x8000_0000 + bits;
}

fn orderedFloatBits64(v: f64) u64 {
    const bits: u64 = @bitCast(v);
    if ((bits & 0x8000_0000_0000_0000) != 0) {
        return 0x8000_0000_0000_0000 - (bits & 0x7fff_ffff_ffff_ffff);
    }
    return 0x8000_0000_0000_0000 + bits;
}

/// Returns the IEEE-754 ULP distance between `a` and `b`, or `null` if either
/// value is `NaN`, if one is infinite and the other is finite, or if they are
/// opposite-signed infinities. `-0.0` and `+0.0` have distance `0`.
pub fn ulpDistanceF32(a: f32, b: f32) ?u32 {
    if (std.math.isNan(a) or std.math.isNan(b)) return null;
    if (std.math.isInf(a) or std.math.isInf(b)) {
        if (a == b) return 0;
        return null;
    }
    const oa = orderedFloatBits32(a);
    const ob = orderedFloatBits32(b);
    return if (oa >= ob) oa - ob else ob - oa;
}

/// Returns the IEEE-754 ULP distance between `a` and `b`, or `null` if either
/// value is `NaN`, if one is infinite and the other is finite, or if they are
/// opposite-signed infinities. `-0.0` and `+0.0` have distance `0`.
pub fn ulpDistanceF64(a: f64, b: f64) ?u64 {
    if (std.math.isNan(a) or std.math.isNan(b)) return null;
    if (std.math.isInf(a) or std.math.isInf(b)) {
        if (a == b) return 0;
        return null;
    }
    const oa = orderedFloatBits64(a);
    const ob = orderedFloatBits64(b);
    return if (oa >= ob) oa - ob else ob - oa;
}

fn floatMatchWithUlp(comptime F: type, a: F, b: F, tol: Tolerance, max_ulp_out: *u64) bool {
    switch (tol) {
        .bit_exact => {
            const IntT = @Int(.unsigned, @typeInfo(F).float.bits);
            return @as(IntT, @bitCast(a)) == @as(IntT, @bitCast(b));
        },
        .ulp => |u| {
            if (std.math.isNan(a) and std.math.isNan(b)) return u.allow_nan_equal;
            if (std.math.isNan(a) or std.math.isNan(b)) return false;
            if (a == 0 and b == 0 and !u.signed_zero_equal) {
                const IntT = @Int(.unsigned, @typeInfo(F).float.bits);
                return @as(IntT, @bitCast(a)) == @as(IntT, @bitCast(b));
            }
            const dist: u64 = switch (F) {
                f32 => @as(u64, ulpDistanceF32(a, b) orelse return false),
                f64 => ulpDistanceF64(a, b) orelse return false,
                else => {
                    const IntT = @Int(.unsigned, @typeInfo(F).float.bits);
                    return @as(IntT, @bitCast(a)) == @as(IntT, @bitCast(b));
                },
            };
            if (dist > max_ulp_out.*) max_ulp_out.* = dist;
            return dist <= u.max_ulps;
        },
    }
}

fn invokeCanonicalViewValue(comptime T: type, ptr: *const T) @typeInfo(@TypeOf(T.canonicalView)).@"fn".return_type.? {
    const fn_info = @typeInfo(@TypeOf(T.canonicalView)).@"fn";
    if (fn_info.param_types.len != 1) {
        @compileError("diff: canonicalView on " ++ @typeName(T) ++ " must take 1 parameter");
    }
    const ParamT = fn_info.param_types[0] orelse @compileError("diff: canonicalView must take a concrete parameter");
    if (ParamT == *const T) return T.canonicalView(ptr);
    if (ParamT == T) return T.canonicalView(ptr.*);
    @compileError("diff: canonicalView parameter must be *const " ++ @typeName(T) ++ " or " ++ @typeName(T));
}

fn valuesMatchTracked(comptime T: type, a: T, b: T, tol: Tolerance, max_ulp_out: *u64) bool {
    switch (@typeInfo(T)) {
        .void => return true,
        .bool, .int => return a == b,
        .@"enum" => {
            if (comptime @hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalViewValue(T, &a);
                const vb = invokeCanonicalViewValue(T, &b);
                return valuesMatchTracked(@TypeOf(va), va, vb, tol, max_ulp_out);
            }
            return a == b;
        },
        .float => return floatMatchWithUlp(T, a, b, tol, max_ulp_out),
        .optional => |opt| {
            if (a == null and b == null) return true;
            if (a == null or b == null) return false;
            return valuesMatchTracked(opt.child, a.?, b.?, tol, max_ulp_out);
        },
        .array => |arr| {
            for (0..arr.len) |i| {
                if (!valuesMatchTracked(arr.child, a[i], b[i], tol, max_ulp_out)) return false;
            }
            return true;
        },
        .pointer => |ptr| {
            if (ptr.size == .slice) {
                if (a.len != b.len) return false;
                for (a, b) |ea, eb| {
                    if (!valuesMatchTracked(ptr.child, ea, eb, tol, max_ulp_out)) return false;
                }
                return true;
            }
            @compileError("diff: unsupported non-slice pointer type: " ++ @typeName(T));
        },
        .@"struct" => |st| {
            if (comptime @hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalViewValue(T, &a);
                const vb = invokeCanonicalViewValue(T, &b);
                return valuesMatchTracked(@TypeOf(va), va, vb, tol, max_ulp_out);
            }
            inline for (st.field_names, st.field_types) |fname, FieldT| {
                const fa: FieldT = @field(a, fname);
                const fb: FieldT = @field(b, fname);
                if (!valuesMatchTracked(FieldT, fa, fb, tol, max_ulp_out)) return false;
            }
            return true;
        },
        .@"union" => |un| {
            if (comptime @hasDecl(T, "canonicalView")) {
                const va = invokeCanonicalViewValue(T, &a);
                const vb = invokeCanonicalViewValue(T, &b);
                return valuesMatchTracked(@TypeOf(va), va, vb, tol, max_ulp_out);
            }
            if (un.tag_type == null) {
                @compileError("diff: untagged union is not supported: " ++ @typeName(T));
            }
            const tag_a = std.meta.activeTag(a);
            const tag_b = std.meta.activeTag(b);
            if (tag_a != tag_b) return false;
            inline for (un.field_names, un.field_types) |fname, FieldT| {
                if (tag_a == @field(un.tag_type.?, fname)) {
                    const pa: FieldT = @field(a, fname);
                    const pb: FieldT = @field(b, fname);
                    return valuesMatchTracked(FieldT, pa, pb, tol, max_ulp_out);
                }
            }
            return true;
        },
        else => @compileError("diff: unsupported type for valuesMatch: " ++ @typeName(T)),
    }
}

/// Compares two values `a` and `b` under `tol` (bit-exact or ULP-bounded for
/// IEEE-754 floats, recursively across structs, arrays, slices, optionals,
/// tagged unions, and `canonicalView()` hooks).
pub fn valuesMatch(comptime T: type, a: T, b: T, tol: Tolerance) bool {
    var observed: u64 = 0;
    return valuesMatchTracked(T, a, b, tol, &observed);
}

/// In-process differential oracle comparing a reference implementation against
/// a candidate implementation over inputs or output slices.
pub fn DifferentialOracle(comptime Input: type, comptime Output: type) type {
    return struct {
        pub const DiffFailure = struct {
            index: usize,
            max_ulp_observed: u64 = 0,
            reference: Output,
            candidate: Output,
        };

        pub const CompareResult = struct {
            passed: bool,
            compared_count: usize,
            max_ulp_observed: u64 = 0,
            failure: ?DiffFailure = null,
        };

        pub fn compareOne(reference: Output, candidate: Output, tol: Tolerance) bool {
            return valuesMatch(Output, reference, candidate, tol);
        }

        pub fn comparePair(
            input: Input,
            comptime refFn: fn (Input) Output,
            comptime candFn: fn (Input) Output,
            tol: Tolerance,
        ) bool {
            return compareOne(refFn(input), candFn(input), tol);
        }

        pub fn compareBatch(
            inputs: []const Input,
            comptime refFn: fn (Input) Output,
            comptime candFn: fn (Input) Output,
            tol: Tolerance,
        ) CompareResult {
            var max_ulp: u64 = 0;
            for (inputs, 0..) |input, idx| {
                const ref_val = refFn(input);
                const cand_val = candFn(input);
                var item_ulp: u64 = 0;
                const ok = valuesMatchTracked(Output, ref_val, cand_val, tol, &item_ulp);
                if (item_ulp > max_ulp) max_ulp = item_ulp;
                if (!ok) {
                    return .{
                        .passed = false,
                        .compared_count = idx + 1,
                        .max_ulp_observed = max_ulp,
                        .failure = .{
                            .index = idx,
                            .max_ulp_observed = item_ulp,
                            .reference = ref_val,
                            .candidate = cand_val,
                        },
                    };
                }
            }
            return .{
                .passed = true,
                .compared_count = inputs.len,
                .max_ulp_observed = max_ulp,
            };
        }
    };
}

pub fn SliceCompareResult(comptime Elem: type) type {
    return struct {
        passed: bool,
        compared_count: usize,
        length_mismatch: bool = false,
        max_ulp_observed: u64 = 0,
        mismatch_index: ?usize = null,
        reference: ?Elem = null,
        candidate: ?Elem = null,
    };
}

/// Element-wise differential comparison over two slices (e.g. pixel buffers or
/// scanlines), returning the first mismatching index and observed ULP delta.
pub fn compareSlices(
    comptime Elem: type,
    reference: []const Elem,
    candidate: []const Elem,
    tol: Tolerance,
) SliceCompareResult(Elem) {
    const shared_len = @min(reference.len, candidate.len);
    const len_mismatch = reference.len != candidate.len;
    var max_ulp: u64 = 0;
    for (reference[0..shared_len], candidate[0..shared_len], 0..) |ref_el, cand_el, idx| {
        var item_ulp: u64 = 0;
        const ok = valuesMatchTracked(Elem, ref_el, cand_el, tol, &item_ulp);
        if (item_ulp > max_ulp) max_ulp = item_ulp;
        if (!ok) {
            return .{
                .passed = false,
                .compared_count = idx + 1,
                .length_mismatch = len_mismatch,
                .max_ulp_observed = max_ulp,
                .mismatch_index = idx,
                .reference = ref_el,
                .candidate = cand_el,
            };
        }
    }
    if (len_mismatch) {
        return .{
            .passed = false,
            .compared_count = shared_len,
            .length_mismatch = true,
            .max_ulp_observed = max_ulp,
            .mismatch_index = shared_len,
        };
    }
    return .{
        .passed = true,
        .compared_count = reference.len,
        .max_ulp_observed = max_ulp,
    };
}

test "ulpDistanceF32 and ulpDistanceF64 handle signed zeros, subnormals, infinities, and NaN" {
    try std.testing.expectEqual(@as(?u32, 0), ulpDistanceF32(-0.0, 0.0));
    try std.testing.expectEqual(@as(?u64, 0), ulpDistanceF64(-0.0, 0.0));

    const one_f32: f32 = 1.0;
    const next_f32: f32 = @bitCast(@as(u32, @bitCast(one_f32)) + 1);
    const next2_f32: f32 = @bitCast(@as(u32, @bitCast(one_f32)) + 2);
    try std.testing.expectEqual(@as(?u32, 1), ulpDistanceF32(one_f32, next_f32));
    try std.testing.expectEqual(@as(?u32, 2), ulpDistanceF32(one_f32, next2_f32));

    const min_sub_f32: f32 = @bitCast(@as(u32, 1));
    const neg_sub_f32: f32 = @bitCast(@as(u32, 0x8000_0001));
    try std.testing.expectEqual(@as(?u32, 2), ulpDistanceF32(neg_sub_f32, min_sub_f32));

    const pos_inf_f32 = std.math.inf(f32);
    const neg_inf_f32 = -std.math.inf(f32);
    try std.testing.expectEqual(@as(?u32, 0), ulpDistanceF32(pos_inf_f32, pos_inf_f32));
    try std.testing.expectEqual(@as(?u32, null), ulpDistanceF32(pos_inf_f32, neg_inf_f32));
    try std.testing.expectEqual(@as(?u32, null), ulpDistanceF32(pos_inf_f32, 1.0));
    try std.testing.expectEqual(@as(?u32, null), ulpDistanceF32(std.math.nan(f32), 1.0));

    const one_f64: f64 = 1.0;
    const next3_f64: f64 = @bitCast(@as(u64, @bitCast(one_f64)) + 3);
    try std.testing.expectEqual(@as(?u64, 3), ulpDistanceF64(one_f64, next3_f64));
    try std.testing.expectEqual(@as(?u64, null), ulpDistanceF64(std.math.nan(f64), std.math.nan(f64)));
}

test "DifferentialOracle, compareSlices, and valuesMatch honor bit_exact, ULP, canonicalView, packed structs, and unions" {
    const Sample = struct {
        id: u32,
        weight: f32,
    };

    const ref_fn = struct {
        fn run(x: u32) Sample {
            return .{ .id = x, .weight = @floatFromInt(x) };
        }
    }.run;

    const cand_1ulp_fn = struct {
        fn run(x: u32) Sample {
            const base: f32 = @floatFromInt(x);
            const bumped: f32 = if (x == 5) @bitCast(@as(u32, @bitCast(base)) + 1) else base;
            return .{ .id = x, .weight = bumped };
        }
    }.run;

    const Oracle = DifferentialOracle(u32, Sample);
    const inputs = [_]u32{ 1, 2, 3, 4, 5, 6 };

    const exact_res = Oracle.compareBatch(&inputs, ref_fn, cand_1ulp_fn, .bit_exact);
    try std.testing.expect(!exact_res.passed);
    try std.testing.expectEqual(@as(usize, 4), exact_res.failure.?.index);

    const ulp_res = Oracle.compareBatch(&inputs, ref_fn, cand_1ulp_fn, .{ .ulp = .{ .max_ulps = 1 } });
    try std.testing.expect(ulp_res.passed);
    try std.testing.expectEqual(@as(u64, 1), ulp_res.max_ulp_observed);

    // Signed zero handling
    try std.testing.expect(!valuesMatch(f32, -0.0, 0.0, .bit_exact));
    try std.testing.expect(valuesMatch(f32, -0.0, 0.0, .{ .ulp = .{ .max_ulps = 0, .signed_zero_equal = true } }));
    try std.testing.expect(!valuesMatch(f32, -0.0, 0.0, .{ .ulp = .{ .max_ulps = 0, .signed_zero_equal = false } }));

    // canonicalView respects ULP tolerance
    const Viewed = struct {
        raw: f32,
        scratch: u32,
        pub fn canonicalView(self: *const @This()) f32 {
            return self.raw;
        }
    };
    const v1: Viewed = .{ .raw = 1.0, .scratch = 10 };
    const v2: Viewed = .{ .raw = @bitCast(@as(u32, @bitCast(@as(f32, 1.0))) + 1), .scratch = 99 };
    try std.testing.expect(!valuesMatch(Viewed, v1, v2, .bit_exact));
    try std.testing.expect(valuesMatch(Viewed, v1, v2, .{ .ulp = .{ .max_ulps = 1 } }));

    // Packed struct, optional, and tagged union
    const Packed = packed struct { flag: bool, val: u7 };
    try std.testing.expect(valuesMatch(Packed, .{ .flag = true, .val = 5 }, .{ .flag = true, .val = 5 }, .bit_exact));
    try std.testing.expect(!valuesMatch(Packed, .{ .flag = true, .val = 5 }, .{ .flag = false, .val = 5 }, .bit_exact));

    const Tagged = union(enum) { none, f: f32 };
    const t1: Tagged = .{ .f = 1.0 };
    const t2: Tagged = .{ .f = @bitCast(@as(u32, @bitCast(@as(f32, 1.0))) + 1) };
    try std.testing.expect(valuesMatch(?Tagged, t1, t2, .{ .ulp = .{ .max_ulps = 1 } }));
    try std.testing.expect(!valuesMatch(?Tagged, t1, null, .{ .ulp = .{ .max_ulps = 1 } }));

    // Slice comparison
    const a = [_]f32{ 0.5, 1.0, 2.0 };
    const b = [_]f32{ 0.5, @bitCast(@as(u32, @bitCast(@as(f32, 1.0))) + 2), 2.0 };
    const s_fail = compareSlices(f32, &a, &b, .{ .ulp = .{ .max_ulps = 1 } });
    try std.testing.expect(!s_fail.passed);
    try std.testing.expectEqual(@as(?usize, 1), s_fail.mismatch_index);
    try std.testing.expectEqual(@as(u64, 2), s_fail.max_ulp_observed);

    const s_ok = compareSlices(f32, &a, &b, .{ .ulp = .{ .max_ulps = 2 } });
    try std.testing.expect(s_ok.passed);
    try std.testing.expectEqual(@as(u64, 2), s_ok.max_ulp_observed);
}

test "diff: compareSlices checks shared prefix before reporting length_mismatch" {
    const a = [_]u32{ 1, 2 };
    const b = [_]u32{ 9, 2, 3 };
    const r1 = compareSlices(u32, &a, &b, .bit_exact);
    try std.testing.expect(!r1.passed);
    try std.testing.expect(r1.length_mismatch);
    try std.testing.expectEqual(@as(?usize, 0), r1.mismatch_index);
    try std.testing.expectEqual(@as(usize, 1), r1.compared_count);
    try std.testing.expectEqual(@as(?u32, 1), r1.reference);
    try std.testing.expectEqual(@as(?u32, 9), r1.candidate);

    const c = [_]u32{ 1, 2, 3 };
    const r2 = compareSlices(u32, &a, &c, .bit_exact);
    try std.testing.expect(!r2.passed);
    try std.testing.expect(r2.length_mismatch);
    try std.testing.expectEqual(@as(?usize, 2), r2.mismatch_index);
    try std.testing.expectEqual(@as(usize, 2), r2.compared_count);
    try std.testing.expectEqual(@as(?u32, null), r2.reference);
}
