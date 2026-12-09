const std = @import("std");
const hash = @import("hash.zig");

pub const DetailBuf = struct {
    buf: []u8,
    pos: usize = 0,
    truncated: bool = false,

    pub fn appendSlice(self: *DetailBuf, s: []const u8) void {
        if (self.truncated) return;
        const rem = self.buf.len - self.pos;
        if (s.len <= rem) {
            @memcpy(self.buf[self.pos .. self.pos + s.len], s);
            self.pos += s.len;
        } else {
            if (rem > 0) {
                @memcpy(self.buf[self.pos .. self.pos + rem], s[0..rem]);
                self.pos += rem;
            }
            self.truncated = true;
        }
    }

    pub fn print(self: *DetailBuf, comptime fmt: []const u8, args: anytype) void {
        if (self.truncated) return;
        var w = std.Io.Writer.fixed(self.buf[self.pos..]);
        w.print(fmt, args) catch {
            self.pos += w.end;
            self.truncated = true;
            return;
        };
        self.pos += w.end;
    }

    pub fn finish(self: *DetailBuf) []const u8 {
        if (self.truncated and self.buf.len >= 3) {
            const end = @min(self.pos, self.buf.len - 3);
            @memcpy(self.buf[end .. end + 3], "...");
            return self.buf[0 .. end + 3];
        }
        return self.buf[0..self.pos];
    }
};

fn formatLeafValue(comptime T: type, out: *DetailBuf, value: T) void {
    const info = @typeInfo(T);
    switch (info) {
        .@"struct", .@"enum", .@"union" => {
            if (comptime @hasDecl(T, "canonicalView")) {
                const view = value.canonicalView();
                formatLeafValue(@TypeOf(view), out, view);
                return;
            }
        },
        else => {},
    }

    switch (info) {
        .void => out.appendSlice("void"),
        .bool => out.appendSlice(if (value) "true" else "false"),
        .int => out.print("{d}", .{value}),
        .float => |fl| {
            if (std.math.isNan(value)) {
                const Bits = @Int(.unsigned, fl.bits);
                out.print("nan(0x{x})", .{@as(Bits, @bitCast(value))});
            } else if (value == 0 and std.math.signbit(value)) {
                out.appendSlice("-0.0");
            } else if (fl.bits > 64) {
                out.print("{e}", .{value});
            } else {
                out.print("{d}", .{value});
            }
        },
        .@"enum" => {
            if (std.enums.tagName(T, value)) |name| {
                out.print(".{s}", .{name});
            } else {
                out.print("{d}", .{@backingInt(value)});
            }
        },
        .error_set => out.print("error.{s}", .{@errorName(value)}),
        .optional => |opt| {
            if (value) |v| {
                if (@typeInfo(opt.child) == .optional) {
                    out.appendSlice("some(");
                    formatLeafValue(opt.child, out, v);
                    out.appendSlice(")");
                } else {
                    formatLeafValue(opt.child, out, v);
                }
            } else {
                out.appendSlice("null");
            }
        },
        .error_union => |eu| {
            if (value) |v| {
                formatLeafValue(eu.payload, out, v);
            } else |err| {
                out.print("error.{s}", .{@errorName(err)});
            }
        },
        .@"struct" => |st| {
            out.appendSlice(".{");
            inline for (st.field_names, st.field_types, 0..) |field_name, FieldT, i| {
                if (i > 0) out.appendSlice(",");
                out.appendSlice(" .");
                out.appendSlice(field_name);
                out.appendSlice(" = ");
                formatLeafValue(FieldT, out, @field(value, field_name));
            }
            if (st.field_names.len > 0) out.appendSlice(" ");
            out.appendSlice("}");
        },
        .array => |arr| {
            const max_preview = 8;
            out.appendSlice("{ ");
            const limit = @min(arr.len, max_preview);
            for (0..limit) |i| {
                if (i > 0) out.appendSlice(", ");
                formatLeafValue(arr.child, out, value[i]);
            }
            if (arr.len > max_preview) out.appendSlice(", ...");
            out.appendSlice(" }");
        },
        .pointer => |ptr| {
            if (ptr.size == .slice) {
                const max_preview = 8;
                out.appendSlice("{ ");
                const limit = @min(value.len, max_preview);
                for (0..limit) |i| {
                    if (i > 0) out.appendSlice(", ");
                    formatLeafValue(ptr.child, out, value[i]);
                }
                if (value.len > max_preview) out.appendSlice(", ...");
                out.appendSlice(" }");
            } else {
                out.appendSlice("<ptr>");
            }
        },
        .vector => |vec| {
            const arr_val: [vec.len]vec.child = value;
            const max_preview = 8;
            out.appendSlice("{ ");
            const limit = @min(vec.len, max_preview);
            for (0..limit) |i| {
                if (i > 0) out.appendSlice(", ");
                formatLeafValue(vec.child, out, arr_val[i]);
            }
            if (vec.len > max_preview) out.appendSlice(", ...");
            out.appendSlice(" }");
        },
        .@"union" => |un| {
            if (un.tag_type != null) {
                switch (value) {
                    inline else => |payload, tag| {
                        if (@TypeOf(payload) == void) {
                            out.print(".{s}", .{@tagName(tag)});
                        } else {
                            out.print(".{{ .{s} = ", .{@tagName(tag)});
                            formatLeafValue(@TypeOf(payload), out, payload);
                            out.appendSlice(" }");
                        }
                    },
                }
            } else {
                out.appendSlice("<union>");
            }
        },
        else => out.appendSlice("<value>"),
    }
}

fn emitLeafDiff(comptime T: type, out: *DetailBuf, path: []const u8, expected: T, actual: T) void {
    if (path.len > 0) {
        out.appendSlice(path);
        out.appendSlice(": ");
    }
    out.appendSlice("expected=");
    formatLeafValue(T, out, expected);
    out.appendSlice(" projected=");
    formatLeafValue(T, out, actual);
}

fn appendFieldPath(buf: *[128]u8, prefix: []const u8, field_name: []const u8) []const u8 {
    var d: DetailBuf = .{ .buf = buf };
    if (prefix.len > 0) {
        d.appendSlice(prefix);
        d.appendSlice(".");
    }
    d.appendSlice(field_name);
    return d.finish();
}

fn appendIndexPath(buf: *[128]u8, prefix: []const u8, index: usize) []const u8 {
    var d: DetailBuf = .{ .buf = buf };
    d.appendSlice(prefix);
    d.print("[{d}]", .{index});
    return d.finish();
}

fn findAndFormatMismatchDetail(
    comptime T: type,
    out: *DetailBuf,
    path: []const u8,
    expected: T,
    actual: T,
) bool {
    const info = @typeInfo(T);
    switch (info) {
        .@"struct", .@"enum", .@"union" => {
            if (comptime @hasDecl(T, "canonicalView")) {
                const exp_view = expected.canonicalView();
                const act_view = actual.canonicalView();
                return findAndFormatMismatchDetail(@TypeOf(exp_view), out, path, exp_view, act_view);
            }
        },
        else => {},
    }

    switch (info) {
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types) |field_name, FieldT| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendFieldPath(&next_path_buf, path, field_name);
                if (findAndFormatMismatchDetail(
                    FieldT,
                    out,
                    next_path,
                    @field(expected, field_name),
                    @field(actual, field_name),
                )) {
                    return true;
                }
            }
            return false;
        },
        .array => |arr| {
            if (arr.child == u8) {
                if (std.mem.indexOfDiff(u8, &expected, &actual)) |idx| {
                    var next_path_buf: [128]u8 = undefined;
                    const next_path = appendIndexPath(&next_path_buf, path, idx);
                    emitLeafDiff(u8, out, next_path, expected[idx], actual[idx]);
                    return true;
                }
                return false;
            }
            for (expected, actual, 0..) |exp_elem, act_elem, idx| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendIndexPath(&next_path_buf, path, idx);
                if (findAndFormatMismatchDetail(arr.child, out, next_path, exp_elem, act_elem)) {
                    return true;
                }
            }
            return false;
        },
        .pointer => |ptr| {
            if (ptr.size == .slice) {
                if (expected.len != actual.len) {
                    var next_path_buf: [128]u8 = undefined;
                    const next_path = appendFieldPath(&next_path_buf, path, "len");
                    emitLeafDiff(usize, out, next_path, expected.len, actual.len);
                    return true;
                }
                if (ptr.child == u8) {
                    if (std.mem.indexOfDiff(u8, expected, actual)) |idx| {
                        var next_path_buf: [128]u8 = undefined;
                        const next_path = appendIndexPath(&next_path_buf, path, idx);
                        emitLeafDiff(u8, out, next_path, expected[idx], actual[idx]);
                        return true;
                    }
                    return false;
                }
                for (expected, actual, 0..) |exp_elem, act_elem, idx| {
                    var next_path_buf: [128]u8 = undefined;
                    const next_path = appendIndexPath(&next_path_buf, path, idx);
                    if (findAndFormatMismatchDetail(ptr.child, out, next_path, exp_elem, act_elem)) {
                        return true;
                    }
                }
            }
            return false;
        },
        .vector => |vec| {
            const exp_arr: [vec.len]vec.child = expected;
            const act_arr: [vec.len]vec.child = actual;
            for (0..vec.len) |idx| {
                var next_path_buf: [128]u8 = undefined;
                const next_path = appendIndexPath(&next_path_buf, path, idx);
                if (findAndFormatMismatchDetail(vec.child, out, next_path, exp_arr[idx], act_arr[idx])) {
                    return true;
                }
            }
            return false;
        },
        .error_union => |eu| {
            if (expected) |exp_val| {
                if (actual) |act_val| {
                    return findAndFormatMismatchDetail(eu.payload, out, path, exp_val, act_val);
                } else |_| {
                    emitLeafDiff(T, out, path, expected, actual);
                    return true;
                }
            } else |exp_err| {
                if (actual) |_| {
                    emitLeafDiff(T, out, path, expected, actual);
                    return true;
                } else |act_err| {
                    if (exp_err == act_err) return false;
                    emitLeafDiff(T, out, path, expected, actual);
                    return true;
                }
            }
        },
        .optional => |opt| {
            if (expected == null and actual == null) return false;
            if (expected != null and actual != null) {
                return findAndFormatMismatchDetail(opt.child, out, path, expected.?, actual.?);
            }
            emitLeafDiff(T, out, path, expected, actual);
            return true;
        },
        .@"union" => |un| {
            if (un.tag_type) |TagT| {
                const exp_tag: TagT = expected;
                const act_tag: TagT = actual;
                if (exp_tag == act_tag) {
                    switch (expected) {
                        inline else => |exp_payload, tag| {
                            const field_name = @tagName(tag);
                            const act_payload = @field(actual, field_name);
                            var next_path_buf: [128]u8 = undefined;
                            const next_path = appendFieldPath(&next_path_buf, path, field_name);
                            return findAndFormatMismatchDetail(@TypeOf(exp_payload), out, next_path, exp_payload, act_payload);
                        },
                    }
                }
                emitLeafDiff(T, out, path, expected, actual);
                return true;
            }
            if (hash.canonicalEql(expected, actual)) return false;
            emitLeafDiff(T, out, path, expected, actual);
            return true;
        },
        else => {
            if (hash.canonicalEql(expected, actual)) return false;
            emitLeafDiff(T, out, path, expected, actual);
            return true;
        },
    }
}

pub fn formatProjectionMismatchDetail(
    comptime StateT: type,
    expected: *const StateT,
    actual: *const StateT,
    detail_buf: []u8,
) []const u8 {
    if (detail_buf.len == 0) return "";
    var out: DetailBuf = .{ .buf = detail_buf };
    if (!findAndFormatMismatchDetail(StateT, &out, "", expected.*, actual.*)) {
        emitLeafDiff(StateT, &out, "", expected.*, actual.*);
    }
    return out.finish();
}
