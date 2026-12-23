const std = @import("std");
const sinebar = @import("sinebar");

const Env = sinebar.Env;
const Scenario = sinebar.scenario.Scenario;
const shadowScenario = sinebar.scenario.shadowScenario;
const bfsScenario = sinebar.scenario.bfsScenario;

const max_u64: u64 = std.math.maxInt(u64);

pub const http_head = struct {
    pub const Flaw = enum { none, length_beside_chunked, last_length_wins, optional_host, repeated_host };
    pub const Error = error{ SmugglingConflict, DuplicateContentLength, MissingHost, InvalidHost };

    pub const Action = union(enum) {
        end,
        host,
        chunked,
        content_length: u64,
    };

    pub const Framing = union(enum) { none, chunked, length: u64 };

    pub const Model = struct {
        pub const name: []const u8 = "http1_head";
        pub const Action = http_head.Action;
        pub const action_domain: []const http_head.Action = &.{
            .end,                     .host,                    .chunked,
            .{ .content_length = 0 }, .{ .content_length = 5 }, .{ .content_length = 9 },
        };
        pub const State = struct {
            hosts: u8 = 0,
            chunked: bool = false,
            length: ?u64 = null,
            accepted: Framing = .none,
        };

        pub fn init() State {
            return .{};
        }

        pub fn step(state: *State, action: http_head.Action) Error!void {
            const accepted = state.accepted;
            errdefer state.* = .{ .accepted = accepted };
            switch (action) {
                .host => {
                    if (state.hosts != 0) return error.InvalidHost;
                    state.hosts = 1;
                },
                .chunked => state.chunked = true,
                .content_length => |length| {
                    if (state.length) |earlier| if (earlier != length) return error.DuplicateContentLength;
                    state.length = length;
                },
                .end => {
                    if (state.chunked and state.length != null) return error.SmugglingConflict;
                    if (state.hosts == 0) return error.MissingHost;
                    const framing: Framing = if (state.chunked)
                        .chunked
                    else if (state.length) |length| .{ .length = length } else .none;
                    state.* = .{ .accepted = framing };
                },
            }
        }
    };

    pub fn Sut(comptime flaw: Flaw) type {
        return struct {
            const Self = @This();

            wire: [512]u8 = undefined,
            wire_len: usize = 0,
            state: Model.State = .{},

            pub fn init(_: *Env) Self {
                return .{};
            }

            pub fn step(self: *Self, _: *Env, action: http_head.Action) Error!void {
                var line_buf: [64]u8 = undefined;
                const line = switch (action) {
                    .end => "",
                    .host => "hOsT: edge.example:8443",
                    .chunked => "Transfer-Encoding: Chunked",
                    .content_length => |n| std.fmt.bufPrint(&line_buf, "content-LENGTH: {d}", .{n}) catch unreachable,
                };
                self.parseLine(line) catch |err| {
                    self.state = .{ .accepted = self.state.accepted };
                    return err;
                };
            }

            fn parseLine(self: *Self, line: []const u8) Error!void {
                const state = &self.state;
                if (line.len == 0) {
                    if (flaw != .length_beside_chunked and state.chunked and state.length != null) {
                        return error.SmugglingConflict;
                    }
                    if (flaw != .optional_host and state.hosts == 0) return error.MissingHost;
                    const framing: Framing = if (state.chunked)
                        .chunked
                    else if (state.length) |length| .{ .length = length } else .none;
                    state.* = .{ .accepted = framing };
                    return;
                }
                const colon = std.mem.findScalar(u8, line, ':').?;
                const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
                const field = line[0..colon];
                if (std.ascii.eqlIgnoreCase(field, "host")) {
                    if (flaw != .repeated_host and state.hosts != 0) return error.InvalidHost;
                    state.hosts = 1;
                } else if (std.ascii.eqlIgnoreCase(field, "transfer-encoding")) {
                    if (std.ascii.eqlIgnoreCase(value, "chunked")) state.chunked = true;
                } else if (std.ascii.eqlIgnoreCase(field, "content-length")) {
                    const length = std.fmt.parseInt(u64, value, 10) catch unreachable;
                    if (flaw != .last_length_wins) {
                        if (state.length) |earlier| if (earlier != length) return error.DuplicateContentLength;
                    }
                    state.length = length;
                }
            }

            pub fn projectToModel(self: *const Self) Model.State {
                return self.state;
            }
        };
    }
};

pub fn LengthField(comptime base: u8) type {
    return struct {
        const Field = @This();
        pub const Flaw = enum { none, wraps_on_overflow, lenient_integer_syntax };
        pub const Error = error{ InvalidLength, LengthOverflow };

        pub const Action = union(enum) { end, byte: u8 };

        const alphabet = if (base == 16) "0123456789abcdef+_" else "0123456789+_";
        const field_domain: [alphabet.len + 1]Field.Action = blk: {
            var domain: [alphabet.len + 1]Field.Action = undefined;
            domain[0] = .end;
            for (alphabet, domain[1..]) |byte, *slot| slot.* = .{ .byte = byte };
            break :blk domain;
        };

        pub const Model = struct {
            pub const name: []const u8 = if (base == 16) "chunk_size" else "content_length";
            pub const Action = Field.Action;
            pub const action_domain: []const Field.Action = &field_domain;
            pub const State = struct {
                digits: u8 = 0,
                value: u64 = 0,
                overflowed: bool = false,
                malformed: bool = false,
                accepted: ?u64 = null,

                pub const View = struct { digits: u8, accepted: ?u64 };

                pub fn canonicalView(self: *const @This()) View {
                    return .{ .digits = self.digits, .accepted = self.accepted };
                }
            };

            pub fn init() State {
                return .{};
            }

            pub fn step(state: *State, action: Field.Action) Error!void {
                switch (action) {
                    .byte => |byte| {
                        if (state.digits == 32) return;
                        state.digits += 1;
                        const digit = std.fmt.charToDigit(byte, base) catch {
                            state.malformed = true;
                            return;
                        };
                        const wide = @as(u128, state.value) * base + digit;
                        if (wide > max_u64) {
                            state.overflowed = true;
                        } else if (!state.overflowed) {
                            state.value = @intCast(wide);
                        }
                    },
                    .end => {
                        const line = state.*;
                        state.* = .{ .accepted = line.accepted };
                        if (line.digits == 0 or line.malformed) return error.InvalidLength;
                        if (line.overflowed) return error.LengthOverflow;
                        state.accepted = line.value;
                    },
                }
            }
        };

        pub fn Sut(comptime flaw: Flaw) type {
            return struct {
                const Self = @This();

                line: [32]u8 = undefined,
                len: u8 = 0,
                accepted: ?u64 = null,

                pub fn init(_: *Env) Self {
                    return .{};
                }

                pub fn step(self: *Self, _: *Env, action: Field.Action) Error!void {
                    switch (action) {
                        .byte => |byte| if (self.len < self.line.len) {
                            self.line[self.len] = byte;
                            self.len += 1;
                        },
                        .end => {
                            defer self.len = 0;
                            self.accepted = try parse(self.line[0..self.len]);
                        },
                    }
                }

                fn parse(text: []const u8) Error!u64 {
                    if (flaw == .lenient_integer_syntax) {
                        return std.fmt.parseInt(u64, text, base) catch |err| switch (err) {
                            error.Overflow => error.LengthOverflow,
                            error.InvalidCharacter => error.InvalidLength,
                        };
                    }
                    if (text.len == 0) return error.InvalidLength;
                    for (text) |byte| {
                        _ = std.fmt.charToDigit(byte, base) catch return error.InvalidLength;
                    }
                    var value: u64 = 0;
                    for (text) |byte| {
                        const digit = std.fmt.charToDigit(byte, base) catch unreachable;
                        if (flaw != .wraps_on_overflow and value > (max_u64 - digit) / base) {
                            return error.LengthOverflow;
                        }
                        value = value *% base +% digit;
                    }
                    return value;
                }

                pub fn projectToModel(self: *const Self) Model.State {
                    var state: Model.State = .{ .accepted = self.accepted };
                    for (self.line[0..self.len]) |byte| {
                        Model.step(&state, .{ .byte = byte }) catch unreachable;
                    }
                    return state;
                }
            };
        }
    };
}

pub const content_length = LengthField(10);
pub const chunk_size = LengthField(16);

pub const chunked_body = struct {
    pub const Flaw = enum { none, cap_sum_wraps, unchecked_terminator, last_chunk_ends_body };
    pub const Error = error{ PayloadTooLarge, InvalidChunkTerminator };
    pub const cap: u64 = 8;

    pub const Action = union(enum) {
        chunk: struct { size: u64, terminator: [2]u8 },
        trailer_line,
        blank_line,
    };

    pub const Model = struct {
        pub const name: []const u8 = "chunked_body";
        pub const Action = chunked_body.Action;
        pub const action_domain: []const chunked_body.Action = &.{
            .{ .chunk = .{ .size = 0, .terminator = "\r\n".* } },
            .{ .chunk = .{ .size = 1, .terminator = "\r\n".* } },
            .{ .chunk = .{ .size = 1, .terminator = "XX".* } },
            .{ .chunk = .{ .size = 1, .terminator = "\rX".* } },
            .{ .chunk = .{ .size = cap, .terminator = "\r\n".* } },
            .{ .chunk = .{ .size = cap + 1, .terminator = "\r\n".* } },
            .{ .chunk = .{ .size = max_u64, .terminator = "\r\n".* } },
            .trailer_line,
            .blank_line,
        };
        pub const State = struct {
            received: u64 = 0,
            in_trailers: bool = false,
            bodies: u32 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn inv_body_within_cap(state: *const State) bool {
            return state.received <= cap;
        }

        pub fn step(state: *State, action: chunked_body.Action) Error!void {
            const bodies = state.bodies;
            errdefer state.* = .{ .bodies = bodies };
            switch (action) {
                .chunk => |chunk| {
                    if (state.in_trailers) return;
                    if (chunk.size == 0) {
                        state.in_trailers = true;
                        return;
                    }
                    if (@as(u128, state.received) + chunk.size > cap) return error.PayloadTooLarge;
                    if (!std.mem.eql(u8, &chunk.terminator, "\r\n")) return error.InvalidChunkTerminator;
                    state.received += chunk.size;
                },
                .trailer_line => {},
                .blank_line => if (state.in_trailers) {
                    state.* = .{ .bodies = bodies +% 1 };
                },
            }
        }
    };

    pub fn Sut(comptime flaw: Flaw) type {
        return struct {
            const Self = @This();

            state: Model.State = .{},

            pub fn init(_: *Env) Self {
                return .{};
            }

            pub fn step(self: *Self, _: *Env, action: chunked_body.Action) Error!void {
                const state = &self.state;
                errdefer state.* = .{ .bodies = state.bodies };
                switch (action) {
                    .chunk => |chunk| {
                        if (state.in_trailers) return;
                        if (chunk.size == 0) {
                            if (flaw == .last_chunk_ends_body) {
                                state.* = .{ .bodies = state.bodies +% 1 };
                            } else {
                                state.in_trailers = true;
                            }
                            return;
                        }
                        const too_large = if (flaw == .cap_sum_wraps)
                            state.received +% chunk.size > cap
                        else
                            chunk.size > cap - state.received;
                        if (too_large) return error.PayloadTooLarge;
                        if (flaw != .unchecked_terminator) {
                            if (chunk.terminator[0] != '\r') return error.InvalidChunkTerminator;
                            if (chunk.terminator[1] != '\n') return error.InvalidChunkTerminator;
                        }
                        state.received +%= chunk.size;
                    },
                    .trailer_line => {},
                    .blank_line => if (state.in_trailers) {
                        state.* = .{ .bodies = state.bodies +% 1 };
                    },
                }
            }

            pub fn projectToModel(self: *const Self) Model.State {
                return self.state;
            }
        };
    }
};

pub const websocket_frame = struct {
    pub const Flaw = enum {
        none,
        reserved_bits_ignored,
        unmasked_accepted,
        padded_length_accepted,
        length_sign_bit_ignored,
        fragmented_control_accepted,
        long_control_accepted,
        truncated_payload_accepted,
        mask_phase_from_frame_start,
    };
    pub const Error = error{
        ReservedBitsSet,
        InvalidOpcode,
        UnmaskedClientFrame,
        TruncatedFrame,
        InvalidLengthEncoding,
        FragmentedControlFrame,
        ControlFrameTooLarge,
        PayloadTooLarge,
    };
    pub const max_payload: u64 = 65_536;
    pub const max_control_payload: u64 = 125;
    const mask_key = [4]u8{ 0x12, 0x34, 0x56, 0x78 };
    const max_header = 2 + 8 + 4;

    pub const Action = struct {
        fin: bool = true,
        reserved: u3 = 0,
        opcode: u4 = 1,
        masked: bool = true,
        length_bits: enum(u8) { seven, sixteen, sixty_four } = .seven,
        length: u64 = 0,
        missing_bytes: u8 = 0,
    };

    fn payloadByte(index: u64) u8 {
        return @truncate(0x41 +% index);
    }

    pub const Model = struct {
        pub const name: []const u8 = "websocket_client_frame";
        pub const Action = websocket_frame.Action;
        pub const action_domain: []const websocket_frame.Action = &.{
            .{},
            .{ .length = 1 },
            .{ .length = 125 },
            .{ .opcode = 0 },
            .{ .opcode = 3 },
            .{ .opcode = 8 },
            .{ .opcode = 9, .length = 125 },
            .{ .opcode = 9, .fin = false },
            .{ .opcode = 9, .length_bits = .sixteen, .length = 126 },
            .{ .reserved = 4 },
            .{ .masked = false },
            .{ .length_bits = .sixteen, .length = 125 },
            .{ .length_bits = .sixteen, .length = 126 },
            .{ .length_bits = .sixteen, .length = 65_535 },
            .{ .length_bits = .sixty_four, .length = 65_535 },
            .{ .length_bits = .sixty_four, .length = 65_536 },
            .{ .length_bits = .sixty_four, .length = 65_537 },
            .{ .length_bits = .sixty_four, .length = (1 << 63) + 65_536 },
            .{ .length_bits = .sixty_four, .length = max_u64 },
            .{ .length = 1, .missing_bytes = 1 },
            .{ .length = 1, .missing_bytes = 2 },
            .{ .missing_bytes = 5 },
            .{ .length_bits = .sixteen, .length = 126, .missing_bytes = 131 },
        };
        pub const State = struct {
            frames: u32 = 0,
            opcode: u8 = 0,
            payload_len: u64 = 0,
            first_byte: ?u8 = null,
        };

        pub fn init() State {
            return .{};
        }

        pub fn inv_payload_within_cap(state: *const State) bool {
            return state.payload_len <= max_payload;
        }

        pub fn step(state: *State, frame: websocket_frame.Action) Error!void {
            const extension: u64 = switch (frame.length_bits) {
                .seven => 0,
                .sixteen => 2,
                .sixty_four => 8,
            };
            const mask_len: u64 = if (frame.masked) 4 else 0;
            const total = @as(u128, 2) + extension + mask_len + frame.length;
            const present = total - @min(total, frame.missing_bytes);
            const is_control = frame.opcode >= 8;

            if (present < 2) return error.TruncatedFrame;
            if (frame.reserved != 0) return error.ReservedBitsSet;
            switch (frame.opcode) {
                0, 1, 2, 8, 9, 10 => {},
                else => return error.InvalidOpcode,
            }
            if (!frame.masked) return error.UnmaskedClientFrame;
            if (present < 2 + extension) return error.TruncatedFrame;
            switch (frame.length_bits) {
                .seven => {},
                .sixteen => if (frame.length < 126) return error.InvalidLengthEncoding,
                .sixty_four => if (frame.length < 65_536 or frame.length >= 1 << 63) return error.InvalidLengthEncoding,
            }
            if (is_control and !frame.fin) return error.FragmentedControlFrame;
            if (is_control and frame.length > max_control_payload) return error.ControlFrameTooLarge;
            if (frame.length > max_payload) return error.PayloadTooLarge;
            if (frame.missing_bytes != 0) return error.TruncatedFrame;
            state.* = .{
                .frames = state.frames +% 1,
                .opcode = frame.opcode,
                .payload_len = frame.length,
                .first_byte = if (frame.length > 0) payloadByte(0) else null,
            };
        }
    };

    const Encoded = struct {
        header: [max_header + 1]u8,
        available: u64,

        fn from(frame: websocket_frame.Action) Encoded {
            var out: [max_header + 1]u8 = @splat(0);
            out[0] = (if (frame.fin) @as(u8, 0x80) else 0) | (@as(u8, frame.reserved) << 4) | frame.opcode;
            const mask_bit: u8 = if (frame.masked) 0x80 else 0;
            var len: usize = 2;
            switch (frame.length_bits) {
                .seven => out[1] = mask_bit | @as(u7, @intCast(frame.length)),
                .sixteen => {
                    out[1] = mask_bit | 126;
                    std.mem.writeInt(u16, out[2..4], @intCast(frame.length), .big);
                    len = 4;
                },
                .sixty_four => {
                    out[1] = mask_bit | 127;
                    std.mem.writeInt(u64, out[2..10], frame.length, .big);
                    len = 10;
                },
            }
            if (frame.masked) {
                @memcpy(out[len..][0..4], &mask_key);
                len += 4;
            }
            if (frame.length > 0) out[len] = payloadByte(0) ^ (if (frame.masked) mask_key[0] else 0);
            const total = @as(u128, len) + frame.length;
            const present = total - @min(total, frame.missing_bytes);
            return .{ .header = out, .available = @intCast(@min(present, max_u64)) };
        }
    };

    pub fn Sut(comptime flaw: Flaw) type {
        return struct {
            const Self = @This();

            state: Model.State = .{},

            pub fn init(_: *Env) Self {
                return .{};
            }

            pub fn step(self: *Self, _: *Env, frame: websocket_frame.Action) Error!void {
                const encoded: Encoded = .from(frame);
                const bytes = &encoded.header;
                const available = encoded.available;
                if (available < 2) return error.TruncatedFrame;
                if (flaw != .reserved_bits_ignored and bytes[0] & 0x70 != 0) return error.ReservedBitsSet;
                const opcode = bytes[0] & 0x0f;
                if (opcode > 10 or (opcode > 2 and opcode < 8)) return error.InvalidOpcode;
                const masked = bytes[1] & 0x80 != 0;
                if (flaw != .unmasked_accepted and !masked) return error.UnmaskedClientFrame;

                var offset: u64 = 2;
                var length: u64 = bytes[1] & 0x7f;
                if (length == 126) {
                    if (available < 4) return error.TruncatedFrame;
                    length = std.mem.readInt(u16, bytes[2..4], .big);
                    if (flaw != .padded_length_accepted and length < 126) return error.InvalidLengthEncoding;
                    offset = 4;
                } else if (length == 127) {
                    if (available < 10) return error.TruncatedFrame;
                    length = std.mem.readInt(u64, bytes[2..10], .big);
                    if (flaw == .length_sign_bit_ignored) {
                        length &= max_u64 >> 1;
                    } else if (length >> 63 != 0) return error.InvalidLengthEncoding;
                    if (flaw != .padded_length_accepted and length <= 65_535) return error.InvalidLengthEncoding;
                    offset = 10;
                }
                if (opcode >= 8) {
                    if (flaw != .fragmented_control_accepted and bytes[0] & 0x80 == 0) {
                        return error.FragmentedControlFrame;
                    }
                    if (flaw != .long_control_accepted and length > max_control_payload) {
                        return error.ControlFrameTooLarge;
                    }
                }
                if (length > max_payload) return error.PayloadTooLarge;
                const mask_offset = offset;
                if (masked) offset += 4;
                if (available < offset) return error.TruncatedFrame;
                if (flaw != .truncated_payload_accepted and available - offset < length) return error.TruncatedFrame;

                var first: ?u8 = null;
                if (length > 0) {
                    const phase = if (flaw == .mask_phase_from_frame_start) offset % 4 else 0;
                    const key = if (masked) bytes[@intCast(mask_offset + phase)] else 0;
                    first = bytes[@intCast(offset)] ^ key;
                }
                self.state = .{
                    .frames = self.state.frames +% 1,
                    .opcode = opcode,
                    .payload_len = length,
                    .first_byte = first,
                };
            }

            pub fn projectToModel(self: *const Self) Model.State {
                return self.state;
            }
        };
    }
};

pub const multipart = struct {
    pub const Flaw = enum { none, truncated_body_accepted, boundary_prefix_matches, unnamed_part_accepted };
    pub const Error = error{ TruncatedBody, MalformedPart, PayloadTooLarge };
    pub const boundary = "edge";
    pub const max_body_tokens: u8 = 32;

    pub const Action = enum {
        finish,
        delimiter,
        close_delimiter,
        named_head,
        unnamed_head,
        text,
        longer_boundary_text,
    };

    fn bytesOf(action: multipart.Action) []const u8 {
        return switch (action) {
            .finish => "",
            .delimiter => "\r\n--" ++ boundary ++ "\r\n",
            .close_delimiter => "\r\n--" ++ boundary ++ "--",
            .named_head => "Content-Disposition: form-data; name=\"a\"\r\n\r\n",
            .unnamed_head => "Content-Disposition: form-data\r\n\r\n",
            .text => "x",
            .longer_boundary_text => "\r\n--" ++ boundary ++ "2\r\n",
        };
    }

    pub const Model = struct {
        pub const name: []const u8 = "multipart_body";
        pub const Action = multipart.Action;
        pub const action_domain: []const multipart.Action = std.enums.values(multipart.Action);
        pub const State = struct {
            tokens: u8 = 0,
            phase: enum(u8) { preamble, head, body, epilogue, malformed } = .preamble,
            open_parts: u8 = 0,
            accepted_parts: u32 = 0,

            pub const View = struct { tokens: u8, accepted_parts: u32 };

            pub fn canonicalView(self: *const @This()) View {
                return .{ .tokens = self.tokens, .accepted_parts = self.accepted_parts };
            }
        };

        pub fn init() State {
            return .{};
        }

        pub fn step(state: *State, action: multipart.Action) Error!void {
            const accepted_parts = state.accepted_parts;
            errdefer state.* = .{ .accepted_parts = accepted_parts };
            if (action == .finish) {
                switch (state.phase) {
                    .epilogue => {},
                    .malformed => return error.MalformedPart,
                    .preamble, .head, .body => return error.TruncatedBody,
                }
                state.* = .{ .accepted_parts = accepted_parts +% state.open_parts };
                return;
            }
            if (state.tokens == max_body_tokens) return error.PayloadTooLarge;
            state.tokens += 1;
            switch (state.phase) {
                .epilogue, .malformed => {},
                .preamble, .body => switch (action) {
                    .delimiter => state.phase = .head,
                    .close_delimiter => state.phase = .epilogue,
                    else => {},
                },
                .head => switch (action) {
                    .named_head => {
                        state.phase = .body;
                        state.open_parts += 1;
                    },
                    else => state.phase = .malformed,
                },
            }
        }
    };

    pub fn Sut(comptime flaw: Flaw) type {
        return struct {
            const Self = @This();

            body: [@as(usize, max_body_tokens) * 64]u8 = undefined,
            len: usize = 0,
            tokens: u8 = 0,
            accepted_parts: u32 = 0,

            pub fn init(_: *Env) Self {
                return .{};
            }

            pub fn step(self: *Self, _: *Env, action: multipart.Action) Error!void {
                errdefer {
                    self.len = 0;
                    self.tokens = 0;
                }
                if (action == .finish) {
                    self.accepted_parts +%= try countParts(self.body[0..self.len]);
                    self.len = 0;
                    self.tokens = 0;
                    return;
                }
                if (self.tokens == max_body_tokens) return error.PayloadTooLarge;
                self.tokens += 1;
                const bytes = bytesOf(action);
                @memcpy(self.body[self.len..][0..bytes.len], bytes);
                self.len += bytes.len;
            }

            const Mark = struct { start: usize, end: usize, closes: bool };

            fn nextMark(body: []const u8, from: usize) ?Mark {
                const marker = "\r\n--" ++ boundary;
                var at = from;
                while (std.mem.findPos(u8, body, at, marker)) |start| {
                    const after = start + marker.len;
                    const rest = body[after..];
                    if (std.mem.startsWith(u8, rest, "--")) return .{ .start = start, .end = after + 2, .closes = true };
                    if (std.mem.startsWith(u8, rest, "\r\n")) return .{ .start = start, .end = after + 2, .closes = false };
                    if (flaw == .boundary_prefix_matches) {
                        const line_end = std.mem.findPos(u8, body, after, "\r\n") orelse body.len;
                        return .{ .start = start, .end = @min(line_end + 2, body.len), .closes = false };
                    }
                    at = after;
                }
                return null;
            }

            fn countParts(body: []const u8) Error!u32 {
                var parts: u32 = 0;
                var mark = nextMark(body, 0) orelse return error.TruncatedBody;
                while (!mark.closes) {
                    const next = nextMark(body, mark.end);
                    const part = body[mark.end..if (next) |n| n.start else body.len];
                    if (next == null and part.len == 0) return error.TruncatedBody;
                    const head_end = std.mem.find(u8, part, "\r\n\r\n") orelse return error.MalformedPart;
                    if (!std.mem.startsWith(u8, part, "Content-Disposition:")) return error.MalformedPart;
                    const is_named = std.mem.find(u8, part[0..head_end], "; name=\"") != null;
                    if (flaw != .unnamed_part_accepted and !is_named) return error.MalformedPart;
                    parts += 1;
                    mark = next orelse {
                        if (flaw == .truncated_body_accepted) return parts;
                        return error.TruncatedBody;
                    };
                }
                return parts;
            }

            pub fn projectToModel(self: *const Self) Model.State {
                return .{ .tokens = self.tokens, .accepted_parts = self.accepted_parts };
            }
        };
    }
};

pub fn HeaderCount(comptime off_by_one: bool) type {
    return struct {
        pub const cap: u8 = 64;
        pub const Action = enum { header };
        pub const State = struct { count: u8 = 0, rejected: bool = false };
        pub const name: []const u8 = "http1_header_count";
        pub const action_domain: []const Action = &.{.header};

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .header;
            return out[0..1];
        }

        pub fn step(state: *State, _: Action) void {
            const full = if (off_by_one) state.count > cap else state.count >= cap;
            if (full) state.rejected = true else state.count += 1;
        }

        pub fn isTerminal(state: *const State) bool {
            return state.rejected;
        }

        pub fn inv_header_count_within_cap(state: *const State) bool {
            return state.count <= cap;
        }
    };
}

pub const MessageFlaw = enum { none, control_frame_ends_message, new_message_inside_message };

pub fn MessageAssembly(comptime flaw: MessageFlaw) type {
    return struct {
        pub const Action = enum { whole_message, first_fragment, middle_fragment, last_fragment, ping };
        pub const State = struct {
            peer_mid_message: bool = false,
            assembling: bool = false,
            failed: bool = false,
        };
        pub const name: []const u8 = "websocket_message_assembly";
        pub const action_domain: []const Action = std.enums.values(Action);

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            @memcpy(out[0..action_domain.len], action_domain);
            return out[0..action_domain.len];
        }

        pub fn step(state: *State, action: Action) void {
            const starts = action == .whole_message or action == .first_fragment;
            const legal = action == .ping or starts != state.peer_mid_message;
            switch (action) {
                .ping => if (flaw == .control_frame_ends_message) {
                    state.assembling = false;
                },
                .whole_message, .first_fragment => {
                    if (state.assembling and flaw != .new_message_inside_message) state.failed = true;
                    state.assembling = action == .first_fragment;
                },
                .middle_fragment, .last_fragment => {
                    if (!state.assembling) state.failed = true;
                    if (action == .last_fragment) state.assembling = false;
                },
            }
            if (!legal) {
                state.peer_mid_message = !state.failed;
                state.assembling = false;
                return;
            }
            state.peer_mid_message = switch (action) {
                .ping => state.peer_mid_message,
                .first_fragment, .middle_fragment => true,
                .whole_message, .last_fragment => false,
            };
        }

        pub fn isTerminal(state: *const State) bool {
            return state.failed;
        }

        pub fn inv_receiver_tracks_open_message(state: *const State) bool {
            return state.failed or state.peer_mid_message == state.assembling;
        }
    };
}

fn wire(comptime name: []const u8, comptime protocol: type, comptime flaw: protocol.Flaw) Scenario {
    return shadowScenario(name, protocol.Model, protocol.Sut(flaw), .{ .runs = 1024 });
}

fn wireSeeded(
    comptime name: []const u8,
    comptime protocol: type,
    comptime flaw: protocol.Flaw,
    comptime seed: u64,
) Scenario {
    return shadowScenario(name, protocol.Model, protocol.Sut(flaw), .{ .runs = 1024, .seed = seed });
}

const count_bounds: sinebar.verify.Options = .{ .max_depth = 80 };

pub const conforming = [_]Scenario{
    wire("http1/head", http_head, .none),
    wire("http1/content-length", content_length, .none),
    wire("http1/chunk-size", chunk_size, .none),
    wire("http1/chunked-body", chunked_body, .none),
    wire("websocket/client-frame", websocket_frame, .none),
    wire("multipart/body", multipart, .none),
    bfsScenario("http1/header-count", HeaderCount(false), count_bounds),
    bfsScenario("websocket/message-assembly", MessageAssembly(.none), .{}),
};

pub const Expected = struct {
    scenario: Scenario,
    steps: usize,
    kind: sinebar.FailureKind,
    code: []const u8,
};

fn missing(scenario: Scenario, steps: usize, code: []const u8) Expected {
    return .{ .scenario = scenario, .steps = steps, .kind = .missing_expected_error, .code = code };
}

pub const violations = [_]Expected{
    missing(wireSeeded("http1/head/length-beside-chunked", http_head, .length_beside_chunked, 2), 4, "SmugglingConflict"),
    missing(wire("http1/head/last-length-wins", http_head, .last_length_wins), 2, "DuplicateContentLength"),
    missing(wire("http1/head/optional-host", http_head, .optional_host), 1, "MissingHost"),
    missing(wire("http1/head/repeated-host", http_head, .repeated_host), 2, "InvalidHost"),
    missing(wire("http1/content-length/wraps", content_length, .wraps_on_overflow), 21, "LengthOverflow"),
    missing(wire("http1/content-length/sign-or-separator", content_length, .lenient_integer_syntax), 4, "InvalidLength"),
    missing(wire("http1/chunk-size/wraps", chunk_size, .wraps_on_overflow), 18, "LengthOverflow"),
    missing(wire("http1/chunk-size/sign-or-separator", chunk_size, .lenient_integer_syntax), 4, "InvalidLength"),
    missing(wire("http1/chunked-body/cap-sum-wraps", chunked_body, .cap_sum_wraps), 2, "PayloadTooLarge"),
    missing(wire("http1/chunked-body/unchecked-terminator", chunked_body, .unchecked_terminator), 1, "InvalidChunkTerminator"),
    .{
        .scenario = wire("http1/chunked-body/skips-trailers", chunked_body, .last_chunk_ends_body),
        .steps = 1,
        .kind = .state_mismatch,
        .code = "",
    },
    missing(wire("websocket/client-frame/reserved-bits", websocket_frame, .reserved_bits_ignored), 1, "ReservedBitsSet"),
    missing(wire("websocket/client-frame/unmasked", websocket_frame, .unmasked_accepted), 1, "UnmaskedClientFrame"),
    missing(wire("websocket/client-frame/padded-length", websocket_frame, .padded_length_accepted), 1, "InvalidLengthEncoding"),
    missing(wireSeeded("websocket/client-frame/length-sign-bit", websocket_frame, .length_sign_bit_ignored, 1), 1, "InvalidLengthEncoding"),
    missing(wire("websocket/client-frame/fragmented-control", websocket_frame, .fragmented_control_accepted), 1, "FragmentedControlFrame"),
    missing(wire("websocket/client-frame/long-control", websocket_frame, .long_control_accepted), 1, "ControlFrameTooLarge"),
    missing(wire("websocket/client-frame/truncated-payload", websocket_frame, .truncated_payload_accepted), 1, "TruncatedFrame"),
    .{
        .scenario = wire("websocket/client-frame/mask-phase", websocket_frame, .mask_phase_from_frame_start),
        .steps = 1,
        .kind = .state_mismatch,
        .code = "",
    },
    missing(wire("multipart/body/truncated", multipart, .truncated_body_accepted), 3, "TruncatedBody"),
    missing(wireSeeded("multipart/body/unnamed-part", multipart, .unnamed_part_accepted, 1), 4, "MalformedPart"),
    .{
        .scenario = wire("multipart/body/boundary-prefix", multipart, .boundary_prefix_matches),
        .steps = 3,
        .kind = .error_mismatch,
        .code = "TruncatedBody",
    },
    .{
        .scenario = bfsScenario("http1/header-count/off-by-one", HeaderCount(true), count_bounds),
        .steps = 65,
        .kind = .invariant_violation,
        .code = "inv_header_count_within_cap",
    },
    .{
        .scenario = bfsScenario("websocket/message-assembly/control-frame-ends-message", MessageAssembly(.control_frame_ends_message), .{}),
        .steps = 2,
        .kind = .invariant_violation,
        .code = "inv_receiver_tracks_open_message",
    },
    .{
        .scenario = bfsScenario("websocket/message-assembly/new-message-inside-message", MessageAssembly(.new_message_inside_message), .{}),
        .steps = 2,
        .kind = .invariant_violation,
        .code = "inv_receiver_tracks_open_message",
    },
};

pub const scenarios: [conforming.len + violations.len]Scenario = blk: {
    var all: [conforming.len + violations.len]Scenario = undefined;
    for (conforming, all[0..conforming.len]) |scenario, *slot| slot.* = scenario;
    for (violations, all[conforming.len..]) |entry, *slot| slot.* = entry.scenario;
    break :blk all;
};

const testing = std.testing;

test "conforming protocol decoders agree with their specifications" {
    for (conforming) |scenario| {
        var log: std.Io.Writer.Allocating = .init(testing.allocator);
        defer log.deinit();
        var report = try scenario.run(testing.allocator, .{}, &log.writer);
        defer report.deinit(testing.allocator);
        errdefer std.debug.print("{s}", .{log.written()});
        try testing.expect(report.outcome != .failed);
        try testing.expectEqual(null, report.replay_file);
    }
}

test "each protocol violation shrinks to its expected minimal trace and replays verbatim" {
    for (violations) |entry| {
        var log: std.Io.Writer.Allocating = .init(testing.allocator);
        defer log.deinit();
        errdefer std.debug.print("{s}: {s}", .{ entry.scenario.name, log.written() });
        var first = try entry.scenario.run(testing.allocator, .{}, &log.writer);
        defer first.deinit(testing.allocator);
        var second = try entry.scenario.run(testing.allocator, .{}, &log.writer);
        defer second.deinit(testing.allocator);
        const bytes = first.replay_file orelse return error.ViolationMissed;
        try testing.expectEqualStrings(bytes, second.replay_file.?);
        try testing.expectEqual(.verbatim, try entry.scenario.replayFile(testing.allocator, bytes, &log.writer));

        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, bytes, .{});
        defer parsed.deinit();
        const root = parsed.value.object;
        try testing.expectEqualStrings("minimal", root.get("minimality").?.string);
        const signature = root.get("signature").?.object;
        try testing.expectEqualStrings(@tagName(entry.kind), signature.get("failure_kind").?.string);
        const code = switch (entry.kind) {
            .invariant_violation => signature.get("failed_invariant_id").?.string,
            else => signature.get("expected_error_code").?.string,
        };
        try testing.expectEqualStrings(entry.code, code);
        try testing.expectEqual(@as(i64, @intCast(entry.steps)), root.get("trace").?.object.get("step_count").?.integer);
    }
}

test "scenario names are unique" {
    try testing.expectEqual(null, sinebar.scenario.duplicateName(&scenarios));
}
