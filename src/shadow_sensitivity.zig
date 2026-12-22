const std = @import("std");
const trace = @import("trace.zig");
const shrink = @import("shrink.zig");
const shadow = @import("shadow.zig");
const hash = @import("hash.zig");

pub const audit_kind = "comparator_coverage";

pub const FieldSensitivityStatus = enum(u8) {
    detected = 0,
    undetected = 1,
    skipped_unperturbable = 2,
    not_run = 3,
};

pub const FieldSensitivity = struct {
    pub const max_detected_id_len: usize = 64;

    name: []const u8,
    status: FieldSensitivityStatus,
    varied: ?bool = null,
    failure_kind: ?shrink.FailureKind = null,
    detected_id_buf: [max_detected_id_len]u8 = @splat(0),
    detected_id_len: usize = 0,

    pub fn detectedId(self: *const FieldSensitivity) []const u8 {
        return self.detected_id_buf[0..self.detected_id_len];
    }

    pub fn setDetectedId(self: *FieldSensitivity, id: []const u8) void {
        const n = @min(id.len, max_detected_id_len);
        @memcpy(self.detected_id_buf[0..n], id[0..n]);
        self.detected_id_len = n;
    }

    pub fn writeSummary(self: FieldSensitivity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{s}={s}", .{ self.name, @tagName(self.status) });
        if (self.failure_kind) |kind| {
            try writer.print("({s}", .{@tagName(kind)});
            if (self.detected_id_len > 0) {
                try writer.print(":{q}", .{self.detected_id_buf[0..self.detected_id_len]});
            }
            try writer.writeByte(')');
        }
        if (self.varied == false) try writer.writeAll(" never_varied");
    }

    pub fn format(self: FieldSensitivity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    pub fn writeJson(self: FieldSensitivity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("{\"name\":");
        try trace.writeJsonString(writer, self.name);
        try writer.writeAll(",\"status\":");
        try trace.writeJsonString(writer, @tagName(self.status));
        try writer.writeAll(",\"failure_kind\":");
        if (self.failure_kind) |kind| {
            try trace.writeJsonString(writer, @tagName(kind));
        } else {
            try writer.writeAll("null");
        }
        try writer.writeAll(",\"detected_id\":");
        try trace.writeJsonString(writer, self.detected_id_buf[0..self.detected_id_len]);
        try writer.writeAll(",\"varied\":");
        if (self.varied) |varied| {
            try writer.print("{any}", .{varied});
        } else {
            try writer.writeAll("null");
        }
        try writer.writeByte('}');
    }
};

pub const SensitivityConfig = struct {
    deep_nested: bool = @import("sinebar_audit_options").audit_profile == .deep,
    max_deep_leaves_per_field: usize = 16,
};

pub fn sensitivityFieldCount(comptime StateT: type) usize {
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| st.field_names.len,
        else => 1,
    };
}

pub fn FieldVariationTracker(comptime StateT: type) type {
    const field_count = comptime sensitivityFieldCount(StateT);
    return struct {
        const Self = @This();

        observed_states: usize = 0,
        first_hashes: [field_count]u64 = @splat(0),
        varied: [field_count]bool = @splat(false),

        fn FieldType(comptime index: usize) type {
            return switch (@typeInfo(StateT)) {
                .@"struct" => |st| st.field_types[index],
                else => StateT,
            };
        }

        pub fn observe(self: *Self, state: *const StateT) void {
            inline for (0..field_count) |i| {
                if (comptime hash.isCanonicalType(FieldType(i))) {
                    const value = switch (@typeInfo(StateT)) {
                        .@"struct" => |st| @field(state.*, st.field_names[i]),
                        else => state.*,
                    };
                    const digest = hash.canonicalHash(value);
                    if (self.observed_states == 0) {
                        self.first_hashes[i] = digest;
                    } else if (digest != self.first_hashes[i]) {
                        self.varied[i] = true;
                    }
                }
            }
            self.observed_states += 1;
        }

        pub fn applyTo(self: Self, report: *SensitivityReport(StateT)) void {
            report.observed_states = self.observed_states;
            report.never_varied_fields = 0;
            inline for (0..field_count) |i| {
                const measurable = comptime hash.isCanonicalType(FieldType(i));
                report.fields[i].varied = if (measurable and self.observed_states > 1) self.varied[i] else null;
                if (report.fields[i].varied == false) report.never_varied_fields += 1;
            }
        }
    };
}

pub fn SensitivityReport(comptime StateT: type) type {
    const field_count = comptime sensitivityFieldCount(StateT);
    return struct {
        const Self = @This();

        baseline_passed: bool,
        baseline_failure: ?shadow.FailureInfo = null,
        incomplete: bool = false,
        rerun_error: ?shadow.FailureInfo = null,
        total_fields: usize = field_count,
        checked_fields: usize = 0,
        detected_fields: usize = 0,
        undetected_fields: usize = 0,
        skipped_fields: usize = 0,
        all_detected: bool = false,
        observed_states: usize = 0,
        never_varied_fields: usize = 0,
        fields: [field_count]FieldSensitivity = undefined,

        pub fn expectAllDetected(self: Self) error{ BaselineFailed, UnobservedProjectionField, AuditIncomplete }!void {
            if (!self.baseline_passed) return error.BaselineFailed;
            if (self.undetected_fields > 0) return error.UnobservedProjectionField;
            if (self.incomplete or self.rerun_error != null or self.checked_fields == 0) return error.AuditIncomplete;
        }

        pub fn writeSummary(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "audit=" ++ audit_kind ++ " baseline_passed={any} all_detected={any} incomplete={any} total_fields={d} checked={d} detected={d} undetected={d} skipped={d}",
                .{
                    self.baseline_passed,
                    self.all_detected,
                    self.incomplete,
                    self.total_fields,
                    self.checked_fields,
                    self.detected_fields,
                    self.undetected_fields,
                    self.skipped_fields,
                },
            );
            if (self.baseline_failure) |f| {
                try writer.print(" baseline_failure=({f})", .{f});
            }
            if (self.rerun_error) |f| {
                try writer.print(" rerun_error=({f})", .{f});
            }
            if (self.undetected_fields > 0) {
                try writer.writeAll(" undetected_fields=[");
                var first = true;
                for (self.fields) |field| {
                    if (field.status != .undetected) continue;
                    if (!first) try writer.writeAll(", ");
                    first = false;
                    try writer.writeAll(field.name);
                }
                try writer.writeByte(']');
            }
            if (self.never_varied_fields > 0) {
                try writer.print(" observed_states={d} never_varied=[", .{self.observed_states});
                try self.writeNeverVariedNames(writer);
                try writer.writeByte(']');
            }
        }

        pub fn writeNeverVariedNames(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            var first = true;
            for (self.fields) |field| {
                if (field.varied != false) continue;
                if (!first) try writer.writeAll(", ");
                first = false;
                try writer.writeAll(field.name);
            }
        }

        pub fn format(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "{{\"audit\":\"" ++ audit_kind ++ "\",\"observed_states\":{d},\"never_varied_fields\":{d},\"baseline_passed\":{any},\"all_detected\":{any},\"incomplete\":{any},\"total_fields\":{d},\"checked_fields\":{d},\"detected_fields\":{d},\"undetected_fields\":{d},\"skipped_fields\":{d},\"baseline_failure\":",
                .{
                    self.observed_states,
                    self.never_varied_fields,
                    self.baseline_passed,
                    self.all_detected,
                    self.incomplete,
                    self.total_fields,
                    self.checked_fields,
                    self.detected_fields,
                    self.undetected_fields,
                    self.skipped_fields,
                },
            );
            if (self.baseline_failure) |f| {
                try f.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"rerun_error\":");
            if (self.rerun_error) |f| {
                try f.writeJson(writer);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"fields\":[");
            for (self.fields, 0..) |field, i| {
                if (i > 0) try writer.writeByte(',');
                try field.writeJson(writer);
            }
            try writer.writeAll("]}");
        }
    };
}

pub const SensitivityTlsState = struct {
    field_target: usize = 0,
    proj_calls: usize = 0,
    perturbed_calls: usize = 0,
    leaf_target: usize = 0,
    deep_all_elements: bool = false,
};

pub threadlocal var sensitivity_tls: SensitivityTlsState = .{};

fn typeHasCustomView(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct", .@"enum", .@"union" => @hasDecl(T, "canonicalView"),
        else => false,
    };
}

fn typeHasCustomPerturbHook(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct", .@"enum", .@"union" => @hasDecl(T, "perturbForSensitivity"),
        else => false,
    };
}

fn typeAllowsRawSensitivityPerturbation(comptime T: type) bool {
    if (!typeHasCustomView(T)) return true;
    return @hasDecl(T, "sensitivity_allow_raw_perturbation") and T.sensitivity_allow_raw_perturbation;
}

pub fn typeIsUnauditedCustomView(comptime T: type) bool {
    return typeHasCustomView(T) and !typeHasCustomPerturbHook(T) and !typeAllowsRawSensitivityPerturbation(T);
}

fn customPerturbLeafCount(comptime T: type) usize {
    return switch (@typeInfo(T)) {
        .@"struct" => |st| comptime blk: {
            if (@hasDecl(T, "sensitivity_leaf_count")) break :blk T.sensitivity_leaf_count;
            var count: usize = 0;
            for (st.field_attrs) |fattr| {
                if (!fattr.@"comptime") count += 1;
            }
            break :blk count;
        },
        .@"enum", .@"union" => if (@hasDecl(T, "sensitivity_leaf_count")) T.sensitivity_leaf_count else 1,
        else => 1,
    };
}

fn mapCustomPerturbSlot(comptime T: type, slot_index: usize) usize {
    return switch (@typeInfo(T)) {
        .@"struct" => |st| blk: {
            if (@hasDecl(T, "sensitivity_leaf_count")) break :blk slot_index;
            comptime var seen: usize = 0;
            inline for (st.field_attrs, 0..) |fattr, fi| {
                if (!fattr.@"comptime") {
                    if (slot_index == seen) break :blk fi;
                    seen += 1;
                }
            }
            unreachable;
        },
        else => slot_index,
    };
}

fn typeContainsUnauditedCustomView(comptime T: type) bool {
    if (typeIsUnauditedCustomView(T)) return true;
    if (typeHasCustomPerturbHook(T)) return false;
    return switch (@typeInfo(T)) {
        .optional => |opt| typeContainsUnauditedCustomView(opt.child),
        .error_union => |eu| typeContainsUnauditedCustomView(eu.payload),
        .array => |arr| arr.len > 0 and typeContainsUnauditedCustomView(arr.child),
        .vector => |vec| vec.len > 0 and typeContainsUnauditedCustomView(vec.child),
        .@"struct" => |st| blk: {
            inline for (st.field_types, st.field_attrs) |FieldT, fattr| {
                if (fattr.@"comptime") continue;
                if (typeContainsUnauditedCustomView(FieldT)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |u| blk: {
            if (u.tag_type == null) break :blk false;
            inline for (u.field_types) |SubT| {
                if (typeContainsUnauditedCustomView(SubT)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn sensitivityDefaultValue(comptime T: type) ?T {
    return switch (@typeInfo(T)) {
        .void => {},
        .bool => false,
        .int => 0,
        .float => 0.0,
        .optional => @as(T, null),
        .error_set => |es| blk: {
            if (es.error_names) |names| {
                if (names.len == 0) break :blk null;
                break :blk @field(T, names[0]);
            }
            break :blk error.SinebarSensitivityProbeA;
        },
        .error_union => |eu| blk: {
            if (sensitivityDefaultValue(eu.payload)) |v| break :blk v;
            if (sensitivityDefaultValue(eu.error_set)) |e| break :blk e;
            break :blk null;
        },
        .@"enum" => |e| blk: {
            if (e.field_names.len == 0) break :blk null;
            break :blk @field(T, e.field_names[0]);
        },
        .array => |arr| blk: {
            if (arr.sentinel_ptr != null) break :blk null;
            if (arr.len == 0) break :blk .{};
            const elem = sensitivityDefaultValue(arr.child) orelse break :blk null;
            break :blk @as(T, @splat(elem));
        },
        .vector => |vec| blk: {
            if (vec.len == 0) break :blk null;
            const elem = sensitivityDefaultValue(vec.child) orelse break :blk null;
            break :blk @as(T, @splat(elem));
        },
        .@"struct" => |st| blk: {
            if (!typeAllowsRawSensitivityPerturbation(T)) break :blk null;
            var out: T = undefined;
            inline for (st.field_names, st.field_types, st.field_attrs) |fname, FieldT, fattr| {
                if (fattr.@"comptime") continue;
                @field(out, fname) = sensitivityDefaultValue(FieldT) orelse break :blk null;
            }
            break :blk out;
        },
        .@"union" => |u| blk: {
            if (!typeAllowsRawSensitivityPerturbation(T)) break :blk null;
            if (u.tag_type == null or u.field_names.len == 0) break :blk null;
            inline for (u.field_names, u.field_types) |fname, FieldT| {
                if (sensitivityDefaultValue(FieldT)) |v| {
                    break :blk @unionInit(T, fname, v);
                }
            }
            break :blk null;
        },
        else => null,
    };
}

fn comptimeLeafCount(comptime T: type, deep_all_elements: bool) usize {
    if (comptime typeIsUnauditedCustomView(T)) return 0;
    if (comptime typeHasCustomPerturbHook(T)) return customPerturbLeafCount(T);
    return switch (@typeInfo(T)) {
        .bool, .float => 1,
        .int => |info| if (info.bits == 0) 0 else 1,
        .error_set => |es| if (es.error_names) |names| (if (names.len >= 2) 1 else 0) else 1,
        .error_union => |eu| blk: {
            const has_err_slot: usize = if (@typeInfo(eu.error_set).error_set.error_names) |names|
                (if (names.len >= 1) 1 else 0)
            else
                1;
            break :blk has_err_slot +| comptimeLeafCount(eu.payload, deep_all_elements);
        },
        .@"enum" => |e| blk: {
            if (e.field_names.len >= 2) break :blk 1;
            if (e.mode != .exhaustive and @typeInfo(e.tag_type).int.bits > 0) break :blk 1;
            break :blk 0;
        },
        .optional => |opt| 1 +| comptimeLeafCount(opt.child, deep_all_elements),
        .array => |arr| blk: {
            if (arr.len == 0) break :blk 0;
            const elem_leaves = comptimeLeafCount(arr.child, deep_all_elements);
            if (deep_all_elements) {
                break :blk std.math.mul(usize, arr.len, elem_leaves) catch std.math.maxInt(usize);
            }
            break :blk elem_leaves;
        },
        .vector => |vec| blk: {
            if (vec.len == 0) break :blk 0;
            const elem_leaves = comptimeLeafCount(vec.child, deep_all_elements);
            if (deep_all_elements) {
                break :blk std.math.mul(usize, vec.len, elem_leaves) catch std.math.maxInt(usize);
            }
            break :blk elem_leaves;
        },
        .@"struct" => |st| blk: {
            var total: usize = 0;
            inline for (st.field_types, st.field_attrs) |FieldT, fattr| {
                if (fattr.@"comptime") continue;
                total +|= comptimeLeafCount(FieldT, deep_all_elements);
            }
            break :blk total;
        },
        .@"union" => |u| blk: {
            if (u.tag_type == null) break :blk 0;
            const tag_slots: usize = if (u.field_names.len >= 2) 1 else 0;
            if (deep_all_elements) {
                var sum_payload: usize = 0;
                inline for (u.field_types) |SubT| {
                    sum_payload +|= comptimeLeafCount(SubT, true);
                }
                break :blk tag_slots +| sum_payload;
            }
            var max_payload: usize = 0;
            inline for (u.field_types) |SubT| {
                const sub_leaves = comptimeLeafCount(SubT, false);
                if (sub_leaves > max_payload) max_payload = sub_leaves;
            }
            break :blk tag_slots +| max_payload;
        },
        else => 0,
    };
}

pub fn topLevelFieldLeafCount(comptime StateT: type, comptime field_index: usize, deep_all_elements: bool) usize {
    if (comptime typeIsUnauditedCustomView(StateT)) return 0;
    if (comptime typeHasCustomPerturbHook(StateT)) return 1;
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| if (st.field_attrs[field_index].@"comptime")
            0
        else
            comptimeLeafCount(st.field_types[field_index], deep_all_elements),
        else => comptimeLeafCount(StateT, deep_all_elements),
    };
}

pub fn topLevelFieldHasUnauditedView(comptime StateT: type, comptime field_index: usize) bool {
    if (comptime typeIsUnauditedCustomView(StateT)) return true;
    if (comptime typeHasCustomPerturbHook(StateT)) return false;
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| if (st.field_attrs[field_index].@"comptime")
            false
        else
            typeContainsUnauditedCustomView(st.field_types[field_index]),
        else => typeContainsUnauditedCustomView(StateT),
    };
}

fn perturbNthLeaf(comptime T: type, ptr: *T, target_leaf: usize, cursor: *usize, deep_all_elements: bool) bool {
    if (cursor.* == std.math.maxInt(usize)) return false;
    if (comptime typeIsUnauditedCustomView(T)) return false;
    if (comptime typeHasCustomPerturbHook(T)) {
        const count = comptime customPerturbLeafCount(T);
        if (count == 0) return false;
        const base = cursor.*;
        const end = base +| count;
        cursor.* = end;
        if (target_leaf >= base and target_leaf < end) {
            const mapped_idx = mapCustomPerturbSlot(T, target_leaf - base);
            return T.perturbForSensitivity(ptr, mapped_idx);
        }
        return false;
    }
    switch (@typeInfo(T)) {
        .bool => {
            const idx = cursor.*;
            cursor.* += 1;
            if (idx == target_leaf) {
                ptr.* = !ptr.*;
                return true;
            }
            return false;
        },
        .int => |info| {
            if (info.bits == 0) return false;
            const idx = cursor.*;
            cursor.* += 1;
            if (idx == target_leaf) {
                if (comptime info.signedness == .signed and info.bits == 1) {
                    ptr.* = if (ptr.* == 0) -1 else 0;
                } else {
                    ptr.* ^= 1;
                }
                return true;
            }
            return false;
        },
        .float => {
            const idx = cursor.*;
            cursor.* += 1;
            if (idx == target_leaf) {
                if (std.math.isNan(ptr.*)) {
                    ptr.* = 0.0;
                } else if (ptr.* == 0.0) {
                    ptr.* = 1.0;
                } else {
                    ptr.* = -ptr.*;
                }
                return true;
            }
            return false;
        },
        .error_set => |es| {
            if (es.error_names) |names| {
                if (names.len < 2) return false;
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    inline for (names) |name| {
                        const cand: T = @field(T, name);
                        if (cand != ptr.*) {
                            ptr.* = cand;
                            return true;
                        }
                    }
                }
                return false;
            } else {
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    ptr.* = if (ptr.* == error.SinebarSensitivityProbeA)
                        error.SinebarSensitivityProbeB
                    else
                        error.SinebarSensitivityProbeA;
                    return true;
                }
                return false;
            }
        },
        .error_union => |eu| {
            const has_err_slot: usize = if (@typeInfo(eu.error_set).error_set.error_names) |names|
                (if (names.len >= 1) 1 else 0)
            else
                1;
            const base = cursor.*;
            const end = base +| has_err_slot +| comptimeLeafCount(eu.payload, deep_all_elements);
            if (has_err_slot == 1 and target_leaf == base) {
                cursor.* = end;
                if (ptr.*) |_| {
                    if (comptime sensitivityDefaultValue(eu.error_set)) |e| {
                        ptr.* = e;
                        return true;
                    }
                    return false;
                } else |cur_err| {
                    if (comptime sensitivityDefaultValue(eu.payload)) |v| {
                        ptr.* = v;
                        return true;
                    }
                    var err_val: eu.error_set = cur_err;
                    var err_cursor: usize = 0;
                    if (perturbNthLeaf(eu.error_set, &err_val, 0, &err_cursor, deep_all_elements)) {
                        ptr.* = err_val;
                        return true;
                    }
                    return false;
                }
            }
            if (target_leaf >= base +| has_err_slot and target_leaf < end) {
                if (ptr.*) |*inner| {
                    var inner_cursor = base +| has_err_slot;
                    const hit = perturbNthLeaf(eu.payload, inner, target_leaf, &inner_cursor, deep_all_elements);
                    cursor.* = end;
                    return hit;
                } else |_| {}
            }
            cursor.* = end;
            return false;
        },
        .@"enum" => |e| {
            if (e.field_names.len >= 2) {
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    inline for (e.field_names) |fname| {
                        const cand: T = @field(T, fname);
                        if (cand != ptr.*) {
                            ptr.* = cand;
                            return true;
                        }
                    }
                }
                return false;
            }
            if (e.mode != .exhaustive) {
                const TagT = e.tag_type;
                const tag_info = @typeInfo(TagT).int;
                if (tag_info.bits == 0) return false;
                const idx = cursor.*;
                cursor.* += 1;
                if (idx == target_leaf) {
                    var raw: TagT = @backingInt(ptr.*);
                    if (comptime tag_info.signedness == .signed and tag_info.bits == 1) {
                        raw = if (raw == 0) -1 else 0;
                    } else {
                        raw ^= 1;
                    }
                    ptr.* = @fromBackingInt(@intCast(raw));
                    return true;
                }
            }
            return false;
        },
        .optional => |opt| {
            const base = cursor.*;
            const end = base +| 1 +| comptimeLeafCount(opt.child, deep_all_elements);
            if (target_leaf == base) {
                cursor.* = end;
                if (ptr.* != null) {
                    ptr.* = null;
                    return true;
                } else if (comptime sensitivityDefaultValue(opt.child)) |v| {
                    ptr.* = v;
                    return true;
                }
                return false;
            }
            if (target_leaf > base and target_leaf < end) {
                if (ptr.*) |*inner| {
                    var inner_cursor = base + 1;
                    const hit = perturbNthLeaf(opt.child, inner, target_leaf, &inner_cursor, deep_all_elements);
                    cursor.* = end;
                    return hit;
                }
            }
            cursor.* = end;
            return false;
        },
        .array => |arr| {
            if (arr.len == 0) return false;
            const elem_leaves = comptimeLeafCount(arr.child, deep_all_elements);
            if (elem_leaves == 0) return false;
            if (!deep_all_elements) {
                return perturbNthLeaf(arr.child, &ptr.*[0], target_leaf, cursor, false);
            }
            const base = cursor.*;
            const total = std.math.mul(usize, arr.len, elem_leaves) catch std.math.maxInt(usize);
            if (target_leaf >= base and target_leaf - base < total) {
                const rel = target_leaf - base;
                const elem_idx = rel / elem_leaves;
                var elem_cursor = base + elem_idx * elem_leaves;
                const hit = perturbNthLeaf(arr.child, &ptr.*[elem_idx], target_leaf, &elem_cursor, true);
                cursor.* = base +| total;
                return hit;
            }
            cursor.* = base +| total;
            return false;
        },
        .vector => |vec| {
            if (vec.len == 0) return false;
            const elem_leaves = comptimeLeafCount(vec.child, deep_all_elements);
            if (elem_leaves == 0) return false;
            var arr_val: [vec.len]vec.child = ptr.*;
            if (!deep_all_elements) {
                if (perturbNthLeaf(vec.child, &arr_val[0], target_leaf, cursor, false)) {
                    ptr.* = arr_val;
                    return true;
                }
                return false;
            }
            const base = cursor.*;
            const total = std.math.mul(usize, vec.len, elem_leaves) catch std.math.maxInt(usize);
            if (target_leaf >= base and target_leaf - base < total) {
                const rel = target_leaf - base;
                const elem_idx = rel / elem_leaves;
                var elem_cursor = base + elem_idx * elem_leaves;
                const hit = perturbNthLeaf(vec.child, &arr_val[elem_idx], target_leaf, &elem_cursor, true);
                if (hit) ptr.* = arr_val;
                cursor.* = base +| total;
                return hit;
            }
            cursor.* = base +| total;
            return false;
        },
        .@"struct" => |st| {
            inline for (st.field_names, st.field_types, st.field_attrs) |fname, FieldT, fattr| {
                if (fattr.@"comptime") continue;
                var val: FieldT = @field(ptr.*, fname);
                if (perturbNthLeaf(FieldT, &val, target_leaf, cursor, deep_all_elements)) {
                    @field(ptr.*, fname) = val;
                    return true;
                }
            }
            return false;
        },
        .@"union" => |u| {
            if (u.tag_type == null) return false;
            const tag_slots: usize = if (u.field_names.len >= 2) 1 else 0;
            const base = cursor.*;
            const end = base +| comptimeLeafCount(T, deep_all_elements);
            if (tag_slots == 1 and target_leaf == base) {
                cursor.* = end;
                const orig_tag = std.meta.activeTag(ptr.*);
                inline for (u.field_names, u.field_types) |fname, SubT| {
                    const cand_tag = @field(u.tag_type.?, fname);
                    if (cand_tag != orig_tag) {
                        if (comptime sensitivityDefaultValue(SubT)) |min_payload| {
                            ptr.* = @unionInit(T, fname, min_payload);
                            return true;
                        }
                    }
                }
                return false;
            }
            if (target_leaf >= base +| tag_slots and target_leaf < end) {
                switch (ptr.*) {
                    inline else => |payload, tag| {
                        const PayloadT = @TypeOf(payload);
                        if (PayloadT != void) {
                            const variant_offset: usize = if (deep_all_elements) blk: {
                                var off: usize = 0;
                                inline for (u.field_names, u.field_types) |fname, SubT| {
                                    if (comptime std.mem.eql(u8, fname, @tagName(tag))) break :blk off;
                                    off +|= comptimeLeafCount(SubT, true);
                                }
                                break :blk off;
                            } else 0;
                            const variant_base = base +| tag_slots +| variant_offset;
                            const variant_end = variant_base +| comptimeLeafCount(PayloadT, deep_all_elements);
                            if (target_leaf >= variant_base and target_leaf < variant_end) {
                                var val: PayloadT = payload;
                                var inner_cursor = variant_base;
                                if (perturbNthLeaf(PayloadT, &val, target_leaf, &inner_cursor, deep_all_elements)) {
                                    ptr.* = @unionInit(T, @tagName(tag), val);
                                    cursor.* = end;
                                    return true;
                                }
                            }
                        }
                    },
                }
            }
            cursor.* = end;
            return false;
        },
        else => return false,
    }
}

pub fn perturbTopLevelField(
    comptime StateT: type,
    state: *StateT,
    field_index: usize,
    target_leaf: usize,
    deep_all_elements: bool,
) bool {
    if (comptime typeIsUnauditedCustomView(StateT)) return false;
    if (comptime typeHasCustomPerturbHook(StateT)) {
        return StateT.perturbForSensitivity(state, field_index);
    }
    var cursor: usize = 0;
    return switch (@typeInfo(StateT)) {
        .@"struct" => |st| blk: {
            inline for (st.field_names, st.field_types, st.field_attrs, 0..) |fname, FieldT, fattr, fi| {
                if (field_index == fi) {
                    if (fattr.@"comptime") break :blk false;
                    var val: FieldT = @field(state.*, fname);
                    if (perturbNthLeaf(FieldT, &val, target_leaf, &cursor, deep_all_elements)) {
                        @field(state.*, fname) = val;
                        break :blk true;
                    }
                    break :blk false;
                }
            }
            break :blk false;
        },
        else => if (field_index == 0)
            perturbNthLeaf(StateT, state, target_leaf, &cursor, deep_all_elements)
        else
            false,
    };
}
