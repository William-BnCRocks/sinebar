const std = @import("std");
const trace = @import("trace.zig");

pub const sbpp_magic: [4]u8 = "SBPP".*;
pub const sbpp_protocol_version: u16 = 1;
pub const max_frame_payload_bytes: u32 = 4 * 1024 * 1024;
pub const frame_header_bytes: usize = 5;
pub const hello_payload_bytes: usize = 14;
pub const ack_start_payload_bytes: usize = 4;
pub const step_result_payload_bytes: usize = 13;

pub const FrameType = enum(u8) {
    hello = 1,
    step = 2,
    ack_start = 3,
    step_result = 4,
};

pub const StepOutcome = enum(u8) {
    ok = 0,
    expected_err = 1,
    invariant_fail = 2,
};

pub const StepResultPayload = struct {
    outcome: StepOutcome = .ok,
    observable_digest: u64 = 0,
};

pub const StepDigest = struct {
    outcome: StepOutcome,
    observable_digest: u64,

    pub fn eql(a: StepDigest, b: StepDigest) bool {
        return a.outcome == b.outcome and a.observable_digest == b.observable_digest;
    }
};

pub const FrameHeader = struct {
    frame_type: FrameType,
    payload_len: u32,
};

pub fn parseFrameTypeByte(byte: u8) ?FrameType {
    return switch (byte) {
        @backingInt(FrameType.hello) => .hello,
        @backingInt(FrameType.step) => .step,
        @backingInt(FrameType.ack_start) => .ack_start,
        @backingInt(FrameType.step_result) => .step_result,
        else => null,
    };
}

pub fn encodeFrameHeader(frame_type: FrameType, payload_len: u32) [frame_header_bytes]u8 {
    var header: [frame_header_bytes]u8 = undefined;
    header[0] = @backingInt(frame_type);
    std.mem.writeInt(u32, header[1..5], payload_len, .little);
    return header;
}

pub fn decodeFrameHeader(header: *const [frame_header_bytes]u8) ?FrameHeader {
    const frame_type = parseFrameTypeByte(header[0]) orelse return null;
    const payload_len = std.mem.readInt(u32, header[1..5], .little);
    return .{
        .frame_type = frame_type,
        .payload_len = payload_len,
    };
}

pub fn encodeHelloPayload(schema_hash: u64) [hello_payload_bytes]u8 {
    var buf: [hello_payload_bytes]u8 = undefined;
    @memcpy(buf[0..4], &sbpp_magic);
    std.mem.writeInt(u16, buf[4..6], sbpp_protocol_version, .little);
    std.mem.writeInt(u64, buf[6..14], schema_hash, .little);
    return buf;
}

pub fn validateHelloPayload(payload: []const u8, expected_schema_hash: u64) ?[]const u8 {
    if (payload.len != hello_payload_bytes) return "invalid_hello_length";
    if (!std.mem.eql(u8, payload[0..4], &sbpp_magic)) return "bad_hello_magic";
    const ver = std.mem.readInt(u16, payload[4..6], .little);
    if (ver != sbpp_protocol_version) return "unsupported_protocol_version";
    const got_hash = std.mem.readInt(u64, payload[6..14], .little);
    if (got_hash != expected_schema_hash) return "schema_hash_mismatch";
    return null;
}

pub fn encodeStepPayloadInto(
    comptime Action: type,
    step_idx: u32,
    step: trace.TraceStep(Action),
    out: []u8,
) trace.TraceError![]const u8 {
    if (out.len < 4) return error.BufferTooSmall;
    std.mem.writeInt(u32, out[0..4], step_idx, .little);
    const encoded = try trace.encodeStepInto(Action, step, out[4..]);
    return out[0 .. 4 + encoded.len];
}

pub fn DecodedStepPayload(comptime Action: type) type {
    return struct {
        step_index: u32,
        step: trace.TraceStep(Action),
    };
}

pub fn decodeStepPayload(comptime Action: type, payload: []const u8) !DecodedStepPayload(Action) {
    if (payload.len < 4) return error.CorruptStepFrame;
    const step_idx = std.mem.readInt(u32, payload[0..4], .little);
    const step = try trace.decodeStep(Action, payload[4..]);
    return .{
        .step_index = step_idx,
        .step = step,
    };
}

pub fn encodeAckStartPayload(step_idx: u32) [ack_start_payload_bytes]u8 {
    var buf: [ack_start_payload_bytes]u8 = undefined;
    std.mem.writeInt(u32, &buf, step_idx, .little);
    return buf;
}

pub fn decodeAckStartPayload(payload: *const [ack_start_payload_bytes]u8) u32 {
    return std.mem.readInt(u32, payload[0..4], .little);
}

pub const DecodedStepResult = struct {
    step_index: u32,
    result: StepResultPayload,
};

pub fn encodeStepResultPayload(step_idx: u32, res: StepResultPayload) [step_result_payload_bytes]u8 {
    var buf: [step_result_payload_bytes]u8 = undefined;
    std.mem.writeInt(u32, buf[0..4], step_idx, .little);
    buf[4] = @backingInt(res.outcome);
    std.mem.writeInt(u64, buf[5..13], res.observable_digest, .little);
    return buf;
}

pub fn decodeStepResultPayload(payload: *const [step_result_payload_bytes]u8) ?DecodedStepResult {
    const step_idx = std.mem.readInt(u32, payload[0..4], .little);
    const outcome: StepOutcome = switch (payload[4]) {
        @backingInt(StepOutcome.ok) => .ok,
        @backingInt(StepOutcome.expected_err) => .expected_err,
        @backingInt(StepOutcome.invariant_fail) => .invariant_fail,
        else => return null,
    };
    const digest = std.mem.readInt(u64, payload[5..13], .little);
    return .{
        .step_index = step_idx,
        .result = .{
            .outcome = outcome,
            .observable_digest = digest,
        },
    };
}
