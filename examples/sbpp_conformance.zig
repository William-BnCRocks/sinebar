const std = @import("std");
const sinebar = @import("sinebar");

const vectors_json = @embedFile("sbpp_vectors");

const SimpleEnum = enum(u8) {
    noop = 0,
    increment = 1,
    reset = 2,
};

const FlagPayload = struct {
    active: bool,
    delta: i16,
};

const ReferenceUnion = union(enum) {
    nop,
    add: u32,
    set_flag: FlagPayload,
    tag: ?u8,
};

const ObservableState = struct {
    counter: u64,
    flag: bool,
};

const ConformanceFile = struct {
    protocol: []const u8,
    endianness: []const u8,
    constants: struct {
        magic_ascii: []const u8,
        magic_hex: []const u8,
        protocol_version: u16,
        frame_header_bytes: usize,
        hello_payload_bytes: usize,
        ack_start_payload_bytes: usize,
        step_result_payload_bytes: usize,
        fault_plan_bytes: usize,
        max_frame_payload_bytes: u32,
        frame_types: struct {
            hello: u8,
            step: u8,
            ack_start: u8,
            step_result: u8,
        },
        step_outcomes: struct {
            ok: u8,
            expected_err: u8,
            invariant_fail: u8,
        },
    },
    schemas: struct {
        simple_enum: SchemaVector,
        reference_union: SchemaVector,
    },
    invalid_hello_cases: []const InvalidHelloCase,
    step_vectors: []const StepVector,
    ack_start_vectors: []const AckStartVector,
    step_result_vectors: []const StepResultVector,
};

const SchemaVector = struct {
    zig_definition: []const u8,
    action_schema_hash_hex: []const u8,
    hello_payload_hex: []const u8,
    hello_frame_hex: []const u8,
};

const InvalidHelloCase = struct {
    name: []const u8,
    expected_schema_hash_hex: []const u8,
    payload_hex: []const u8,
    expected_error: []const u8,
};

const StepVector = struct {
    step_index: u32,
    schema: []const u8,
    description: []const u8,
    fault_plan_hex: []const u8,
    action_hex: []const u8,
    step_payload_hex: []const u8,
    step_frame_hex: []const u8,
};

const AckStartVector = struct {
    step_index: u32,
    payload_hex: []const u8,
    frame_hex: []const u8,
};

const StepResultVector = struct {
    step_index: u32,
    outcome: []const u8,
    outcome_byte: u8,
    observable_state: []const u8,
    observable_digest_hex: []const u8,
    payload_hex: []const u8,
    frame_hex: []const u8,
};

fn parseHexU64(hex: []const u8) !u64 {
    if (!std.mem.startsWith(u8, hex, "0x")) return error.InvalidHexPrefix;
    return std.fmt.parseInt(u64, hex[2..], 16);
}

fn decodeHexAlloc(alloc: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len % 2 != 0) return error.InvalidHexLength;
    const out = try alloc.alloc(u8, hex.len / 2);
    errdefer alloc.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

fn encodeFrameAlloc(alloc: std.mem.Allocator, frame_type: sinebar.diff.FrameType, payload: []const u8) ![]u8 {
    const hdr = sinebar.diff.encodeFrameHeader(frame_type, @intCast(payload.len));
    const out = try alloc.alloc(u8, sinebar.diff.frame_header_bytes + payload.len);
    @memcpy(out[0..sinebar.diff.frame_header_bytes], &hdr);
    @memcpy(out[sinebar.diff.frame_header_bytes..], payload);
    return out;
}

fn expectGoldenFrameMatches(
    alloc: std.mem.Allocator,
    expected_type: sinebar.diff.FrameType,
    live_payload: []const u8,
    vec_frame_hex: []const u8,
) !void {
    const live_frame = try encodeFrameAlloc(alloc, expected_type, live_payload);
    defer alloc.free(live_frame);
    const vec_frame = try decodeHexAlloc(alloc, vec_frame_hex);
    defer alloc.free(vec_frame);
    try std.testing.expectEqualSlices(u8, live_frame, vec_frame);

    try std.testing.expect(vec_frame.len >= sinebar.diff.frame_header_bytes);
    const parsed = sinebar.diff.decodeFrameHeader(vec_frame[0..sinebar.diff.frame_header_bytes]) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(expected_type, parsed.frame_type);
    try std.testing.expectEqual(@as(u32, @intCast(live_payload.len)), parsed.payload_len);
    try std.testing.expectEqualSlices(u8, live_payload, vec_frame[sinebar.diff.frame_header_bytes..]);
}

test "SBPP v1 conformance vectors match live wire framing, HELLO, STEP, ACK_START, and STEP_RESULT codecs" {
    const alloc = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(ConformanceFile, alloc, vectors_json, .{});
    defer parsed.deinit();
    const doc = parsed.value;

    // 1. Protocol constants & wire layout.
    try std.testing.expectEqualStrings("sinebar-pipe/1", doc.protocol);
    try std.testing.expectEqualStrings("little", doc.endianness);
    try std.testing.expectEqualStrings(&sinebar.diff.sbpp_magic, doc.constants.magic_ascii);
    const magic_bytes = try decodeHexAlloc(alloc, doc.constants.magic_hex);
    defer alloc.free(magic_bytes);
    try std.testing.expectEqualSlices(u8, &sinebar.diff.sbpp_magic, magic_bytes);
    try std.testing.expectEqual(sinebar.diff.sbpp_protocol_version, doc.constants.protocol_version);
    try std.testing.expectEqual(sinebar.diff.frame_header_bytes, doc.constants.frame_header_bytes);
    try std.testing.expectEqual(sinebar.diff.hello_payload_bytes, doc.constants.hello_payload_bytes);
    try std.testing.expectEqual(sinebar.diff.ack_start_payload_bytes, doc.constants.ack_start_payload_bytes);
    try std.testing.expectEqual(sinebar.diff.step_result_payload_bytes, doc.constants.step_result_payload_bytes);
    try std.testing.expectEqual(@sizeOf(sinebar.StepFaultPlan), doc.constants.fault_plan_bytes);
    try std.testing.expectEqual(sinebar.diff.max_frame_payload_bytes, doc.constants.max_frame_payload_bytes);
    try std.testing.expectEqual(@backingInt(sinebar.diff.FrameType.hello), doc.constants.frame_types.hello);
    try std.testing.expectEqual(@backingInt(sinebar.diff.FrameType.step), doc.constants.frame_types.step);
    try std.testing.expectEqual(@backingInt(sinebar.diff.FrameType.ack_start), doc.constants.frame_types.ack_start);
    try std.testing.expectEqual(@backingInt(sinebar.diff.FrameType.step_result), doc.constants.frame_types.step_result);
    try std.testing.expectEqual(@backingInt(sinebar.diff.StepOutcome.ok), doc.constants.step_outcomes.ok);
    try std.testing.expectEqual(@backingInt(sinebar.diff.StepOutcome.expected_err), doc.constants.step_outcomes.expected_err);
    try std.testing.expectEqual(@backingInt(sinebar.diff.StepOutcome.invariant_fail), doc.constants.step_outcomes.invariant_fail);

    // 2. Golden HELLO vectors (SimpleEnum and ReferenceUnion).
    inline for (.{
        .{ SimpleEnum, doc.schemas.simple_enum },
        .{ ReferenceUnion, doc.schemas.reference_union },
    }) |entry| {
        const ActionT = entry[0];
        const vec = entry[1];
        const expected_hash = try parseHexU64(vec.action_schema_hash_hex);
        const live_hash = sinebar.trace.actionSchemaHash(ActionT);
        try std.testing.expectEqual(expected_hash, live_hash);

        const hello_payload = sinebar.diff.encodeHelloPayload(live_hash);
        const vec_payload = try decodeHexAlloc(alloc, vec.hello_payload_hex);
        defer alloc.free(vec_payload);
        try std.testing.expectEqualSlices(u8, &hello_payload, vec_payload);
        try std.testing.expectEqual(@as(?[]const u8, null), sinebar.diff.validateHelloPayload(vec_payload, live_hash));

        try expectGoldenFrameMatches(alloc, .hello, &hello_payload, vec.hello_frame_hex);
    }

    // 3. Invalid HELLO rejection vectors.
    try std.testing.expectEqual(@as(usize, 4), doc.invalid_hello_cases.len);
    for (doc.invalid_hello_cases) |case| {
        const expected_hash = try parseHexU64(case.expected_schema_hash_hex);
        const payload = try decodeHexAlloc(alloc, case.payload_hex);
        defer alloc.free(payload);
        const err_str = sinebar.diff.validateHelloPayload(payload, expected_hash) orelse
            return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(case.expected_error, err_str);
    }

    // 4. Golden STEP vectors (encode + strict decode parity).
    const expected_steps = [_]sinebar.TraceStep(ReferenceUnion){
        sinebar.TraceStep(ReferenceUnion).init(.nop),
        sinebar.TraceStep(ReferenceUnion).withFault(.{ .add = 42 }, sinebar.StepFaultPlan.withClock(1000, -500)),
        sinebar.TraceStep(ReferenceUnion).withFault(.{ .set_flag = .{ .active = true, .delta = -7 } }, sinebar.StepFaultPlan.withOom(3)),
        sinebar.TraceStep(ReferenceUnion).withFault(.{ .tag = 0xab }, sinebar.StepFaultPlan.withStreamFault(.rst, 2, 16)),
        sinebar.TraceStep(ReferenceUnion).init(.{ .tag = null }),
    };
    try std.testing.expectEqual(expected_steps.len, doc.step_vectors.len);

    for (expected_steps, doc.step_vectors, 0..) |step, vec, idx| {
        try std.testing.expectEqual(@as(u32, @intCast(idx)), vec.step_index);
        try std.testing.expectEqualStrings("reference_union", vec.schema);

        var payload_buf: [260]u8 = undefined;
        const live_payload = try sinebar.diff.encodeStepPayloadInto(ReferenceUnion, vec.step_index, step, &payload_buf);
        const encoded_step = live_payload[4..];

        const vec_fault_plan = try decodeHexAlloc(alloc, vec.fault_plan_hex);
        defer alloc.free(vec_fault_plan);
        try std.testing.expectEqualSlices(u8, encoded_step[0..@sizeOf(sinebar.StepFaultPlan)], vec_fault_plan);

        const vec_action = try decodeHexAlloc(alloc, vec.action_hex);
        defer alloc.free(vec_action);
        try std.testing.expectEqualSlices(u8, encoded_step[@sizeOf(sinebar.StepFaultPlan)..], vec_action);

        const vec_payload = try decodeHexAlloc(alloc, vec.step_payload_hex);
        defer alloc.free(vec_payload);
        try std.testing.expectEqualSlices(u8, live_payload, vec_payload);

        const decoded = try sinebar.diff.decodeStepPayload(ReferenceUnion, vec_payload);
        try std.testing.expectEqual(vec.step_index, decoded.step_index);
        try std.testing.expect(sinebar.hash.canonicalEql(step.fault_plan, decoded.step.fault_plan));
        try std.testing.expect(sinebar.hash.canonicalEql(step.action, decoded.step.action));

        try expectGoldenFrameMatches(alloc, .step, live_payload, vec.step_frame_hex);
    }

    // 5. Golden ACK_START vectors.
    try std.testing.expectEqual(@as(usize, 3), doc.ack_start_vectors.len);
    for (doc.ack_start_vectors) |vec| {
        const live_payload = sinebar.diff.encodeAckStartPayload(vec.step_index);

        const vec_payload = try decodeHexAlloc(alloc, vec.payload_hex);
        defer alloc.free(vec_payload);
        try std.testing.expectEqualSlices(u8, &live_payload, vec_payload);
        try std.testing.expectEqual(
            vec.step_index,
            sinebar.diff.decodeAckStartPayload(vec_payload[0..sinebar.diff.ack_start_payload_bytes]),
        );

        try expectGoldenFrameMatches(alloc, .ack_start, &live_payload, vec.frame_hex);
    }

    // 6. Golden STEP_RESULT & canonicalHash observable digest vectors.
    const expected_results = [_]struct {
        step_index: u32,
        outcome: sinebar.diff.StepOutcome,
        digest: u64,
    }{
        .{
            .step_index = 0,
            .outcome = .ok,
            .digest = sinebar.hash.canonicalHash(ObservableState{ .counter = 0, .flag = false }),
        },
        .{
            .step_index = 1,
            .outcome = .expected_err,
            .digest = sinebar.hash.canonicalHash(ObservableState{ .counter = 42, .flag = true }),
        },
        .{
            .step_index = 2,
            .outcome = .invariant_fail,
            .digest = 0xdeadbeefcafebabe,
        },
    };
    try std.testing.expectEqual(expected_results.len, doc.step_result_vectors.len);

    for (expected_results, doc.step_result_vectors) |exp, vec| {
        try std.testing.expectEqual(exp.step_index, vec.step_index);
        try std.testing.expectEqualStrings(@tagName(exp.outcome), vec.outcome);
        try std.testing.expectEqual(@backingInt(exp.outcome), vec.outcome_byte);
        try std.testing.expectEqual(exp.digest, try parseHexU64(vec.observable_digest_hex));

        const live_payload = sinebar.diff.encodeStepResultPayload(exp.step_index, .{
            .outcome = exp.outcome,
            .observable_digest = exp.digest,
        });

        const vec_payload = try decodeHexAlloc(alloc, vec.payload_hex);
        defer alloc.free(vec_payload);
        try std.testing.expectEqualSlices(u8, &live_payload, vec_payload);
        const decoded_res = sinebar.diff.decodeStepResultPayload(vec_payload[0..sinebar.diff.step_result_payload_bytes]) orelse
            return error.TestUnexpectedResult;
        try std.testing.expectEqual(exp.step_index, decoded_res.step_index);
        try std.testing.expectEqual(exp.outcome, decoded_res.result.outcome);
        try std.testing.expectEqual(exp.digest, decoded_res.result.observable_digest);

        try expectGoldenFrameMatches(alloc, .step_result, &live_payload, vec.frame_hex);
    }
}
