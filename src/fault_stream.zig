const std = @import("std");
const env_mod = @import("env.zig");
const Env = env_mod.Env;
const StreamChannel = env_mod.StreamChannel;
const StreamOpOutcome = env_mod.StreamOpOutcome;
const StepFaultPlan = env_mod.StepFaultPlan;
const StreamFaultRule = env_mod.StreamFaultRule;

pub const FaultReader = struct {
    env_inst: *Env,
    source: Source,
    channel: StreamChannel = .read,
    last_outcome: ?StreamOpOutcome = null,
    interface: std.Io.Reader,

    pub const Source = union(enum) {
        slice: struct {
            bytes: []const u8,
            pos: usize = 0,
        },
        inner: *std.Io.Reader,
    };

    const vtable: std.Io.Reader.VTable = .{
        .stream = stream,
    };

    pub fn initSlice(env_inst: *Env, bytes: []const u8, interface_buffer: []u8) FaultReader {
        return .{
            .env_inst = env_inst,
            .source = .{ .slice = .{ .bytes = bytes } },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    pub fn initReader(env_inst: *Env, inner: *std.Io.Reader, interface_buffer: []u8) FaultReader {
        return .{
            .env_inst = env_inst,
            .source = .{ .inner = inner },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    pub fn reader(self: *FaultReader) *std.Io.Reader {
        return &self.interface;
    }

    fn stream(
        r: *std.Io.Reader,
        w: *std.Io.Writer,
        limit: std.Io.Limit,
    ) std.Io.Reader.StreamError!usize {
        const self: *FaultReader = @fieldParentPtr("interface", r);
        const outcome = self.env_inst.nextStreamOpOn(self.channel);
        self.last_outcome = outcome;
        switch (outcome) {
            .rst => return error.ReadFailed,
            .peer_eof => return error.EndOfStream,
            .would_block => return 0,
            .allow => |max_bytes| {
                if (max_bytes == 0) return 0;
                const eff_limit = limit.min(.limited(max_bytes));
                switch (self.source) {
                    .slice => |*slice_src| {
                        if (slice_src.pos >= slice_src.bytes.len) return error.EndOfStream;
                        const avail = eff_limit.sliceConst(slice_src.bytes[slice_src.pos..]);
                        if (avail.len == 0) return 0;
                        const n = try w.write(avail);
                        slice_src.pos += n;
                        return n;
                    },
                    .inner => |inner_reader| {
                        return inner_reader.stream(w, eff_limit);
                    },
                }
            },
        }
    }
};

pub const FaultWriter = struct {
    env_inst: *Env,
    sink: Sink,
    channel: StreamChannel = .write,
    last_outcome: ?StreamOpOutcome = null,
    bytes_written: usize = 0,
    interface: std.Io.Writer,

    pub const Sink = union(enum) {
        fixed: struct {
            buf: []u8,
            len: usize = 0,
        },
        inner: *std.Io.Writer,
    };

    const vtable: std.Io.Writer.VTable = .{
        .drain = drain,
        .flush = flush,
    };

    pub fn initFixed(env_inst: *Env, dest: []u8, interface_buffer: []u8) FaultWriter {
        return .{
            .env_inst = env_inst,
            .sink = .{ .fixed = .{ .buf = dest } },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
            },
        };
    }

    pub fn initWriter(env_inst: *Env, inner: *std.Io.Writer, interface_buffer: []u8) FaultWriter {
        return .{
            .env_inst = env_inst,
            .sink = .{ .inner = inner },
            .interface = .{
                .vtable = &vtable,
                .buffer = interface_buffer,
            },
        };
    }

    pub fn writer(self: *FaultWriter) *std.Io.Writer {
        return &self.interface;
    }

    pub fn written(self: *const FaultWriter) []const u8 {
        return switch (self.sink) {
            .fixed => |f| f.buf[0..f.len],
            .inner => &.{},
        };
    }

    fn writeChunkToSink(self: *FaultWriter, bytes: []const u8) std.Io.Writer.Error!usize {
        if (bytes.len == 0) return 0;
        switch (self.sink) {
            .fixed => |*f| {
                const space = f.buf.len - f.len;
                if (space == 0) return error.WriteFailed;
                const n = @min(bytes.len, space);
                @memcpy(f.buf[f.len .. f.len + n], bytes[0..n]);
                f.len += n;
                self.bytes_written += n;
                return n;
            },
            .inner => |inner_w| {
                const n = try inner_w.write(bytes);
                self.bytes_written += n;
                return n;
            },
        }
    }

    fn drain(
        w: *std.Io.Writer,
        data: []const []const u8,
        splat: usize,
    ) std.Io.Writer.Error!usize {
        const self: *FaultWriter = @fieldParentPtr("interface", w);
        const outcome = self.env_inst.nextStreamOpOn(self.channel);
        self.last_outcome = outcome;

        var budget: usize = switch (outcome) {
            .rst, .peer_eof => return error.WriteFailed,
            .would_block => return 0,
            .allow => |max_bytes| max_bytes,
        };
        if (budget == 0) return 0;

        if (self.sink == .fixed) {
            const space = self.sink.fixed.buf.len - self.sink.fixed.len;
            if (space > 0) budget = @min(budget, space);
        }

        if (w.end > 0) {
            const to_send = @min(w.end, budget);
            const sent = try self.writeChunkToSink(w.buffer[0..to_send]);
            if (sent < w.end) {
                const rem = w.end - sent;
                std.mem.copyForwards(u8, w.buffer[0..rem], w.buffer[sent..w.end]);
                w.end = rem;
                return 0;
            }
            w.end = 0;
            budget -= sent;
            if (budget == 0) return 0;
        }

        if (data.len == 0) return 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            if (budget == 0) return consumed;
            const take = @min(slice.len, budget);
            const sent = try self.writeChunkToSink(slice[0..take]);
            consumed += sent;
            budget -= sent;
            if (sent < slice.len) return consumed;
        }

        const pattern = data[data.len - 1];
        if (pattern.len > 0) {
            var i: usize = 0;
            while (i < splat and budget > 0) : (i += 1) {
                const take = @min(pattern.len, budget);
                const sent = try self.writeChunkToSink(pattern[0..take]);
                consumed += sent;
                budget -= sent;
                if (sent < pattern.len) return consumed;
            }
        }
        return consumed;
    }

    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const self: *FaultWriter = @fieldParentPtr("interface", w);
        try std.Io.Writer.defaultFlush(w);
        switch (self.sink) {
            .fixed => {},
            .inner => |inner_w| try inner_w.flush(),
        }
    }
};

test "FaultReader and FaultWriter map partial, partial(0), would_block, peer_eof, and rst cleanly" {
    var env = Env.initSeeded(0x3333_4444);

    try env.beginStepWithStreamRules(
        StepFaultPlan.withChannelStreamFault(.read, .partial, 0, 0),
        &.{
            .{ .channel = .read, .kind = .would_block, .target_op = 1 },
            .{ .channel = .read, .kind = .partial, .target_op = 2, .max_bytes = 4 },
            .{ .channel = .read, .kind = .peer_eof, .target_op = 4 },
            .{ .channel = .read, .kind = .rst, .target_op = 5 },
        },
    );

    var fr = FaultReader.initSlice(&env, "hello world", &.{});
    const r = fr.reader();

    var sink_buf: [16]u8 = undefined;
    var sink_w: std.Io.Writer = .fixed(&sink_buf);

    try std.testing.expectEqual(@as(usize, 0), try r.stream(&sink_w, .unlimited));
    try std.testing.expectEqual(@as(usize, 0), try r.stream(&sink_w, .unlimited));
    try std.testing.expectEqual(@as(usize, 4), try r.stream(&sink_w, .unlimited));
    try std.testing.expectEqualStrings("hell", sink_w.buffered());
    try std.testing.expectEqual(@as(usize, 1), try r.stream(&sink_w, .limited(1)));
    try std.testing.expectEqualStrings("hello", sink_w.buffered());
    try std.testing.expectError(error.EndOfStream, r.stream(&sink_w, .unlimited));
    try std.testing.expectError(error.ReadFailed, r.stream(&sink_w, .unlimited));

    try env.beginStepWithStreamRules(
        StepFaultPlan.withChannelStreamFault(.write, .partial, 0, 0),
        &.{
            .{ .channel = .write, .kind = .would_block, .target_op = 1 },
            .{ .channel = .write, .kind = .partial, .target_op = 2, .max_bytes = 3 },
            .{ .channel = .write, .kind = .rst, .target_op = 4 },
        },
    );

    var out_buf: [16]u8 = undefined;
    var fw = FaultWriter.initFixed(&env, &out_buf, &.{});
    const w = fw.writer();

    try std.testing.expectEqual(@as(usize, 0), try w.write("abcdef"));
    try std.testing.expectEqual(@as(usize, 0), try w.write("abcdef"));
    try std.testing.expectEqual(@as(usize, 3), try w.write("abcdef"));
    try std.testing.expectEqualStrings("abc", fw.written());
    try std.testing.expectEqual(@as(usize, 3), try w.write("def"));
    try std.testing.expectEqualStrings("abcdef", fw.written());
    try std.testing.expectError(error.WriteFailed, w.write("z"));
}

test "FaultWriter fixed sink overflow keeps interface buffer synchronized" {
    var env = Env.init(.{ .backing_allocator = std.testing.allocator, .seed = 0xCAFE });
    env.beginStep(.{});

    var sink_buf: [5]u8 = undefined;
    var io_buf: [16]u8 = undefined;
    var fw = FaultWriter.initFixed(&env, &sink_buf, &io_buf);
    const w = fw.writer();

    try w.writeAll("abcdefgh");
    try std.testing.expectError(error.WriteFailed, w.flush());
    try std.testing.expectEqualStrings("abcde", fw.written());
    try std.testing.expectEqual(@as(usize, 5), fw.bytes_written);
    try std.testing.expectEqualStrings("fgh", w.buffered());

    var vec_buf: [5]u8 = undefined;
    var fw_vec = FaultWriter.initFixed(&env, &vec_buf, &.{});
    const wv = fw_vec.writer();
    const parts = [_][]const u8{ "abcde", "f" };
    try std.testing.expectEqual(@as(usize, 5), try wv.writeVec(&parts));
    try std.testing.expectEqualStrings("abcde", fw_vec.written());
    try std.testing.expectError(error.WriteFailed, wv.write("f"));
}
