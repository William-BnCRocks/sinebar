const std = @import("std");
const env = @import("env.zig");
const trace = @import("trace.zig");
const bfs = @import("bfs.zig");

pub const ConformanceStatus = enum {
    passed,
    decode_error,
    initial_invariant_violation,
    after_terminal,
    rejected_step,
    step_error,
    invariant_violation,
    transition_violation,
};

pub const StepOrder = enum {
    auto,
    bfs,
    shadow,
};

pub fn ConformanceConfig(comptime State: type) type {
    return struct {
        initial_state: ?State = null,
        initial_mono_ns: u64 = 0,
        initial_wall_ns: i64 = 0,
        reject_after_terminal: bool = true,
        max_steps: ?usize = null,
    };
}

pub fn ConformanceResult(comptime State: type, comptime Action: type) type {
    const Step = trace.TraceStep(Action);
    return struct {
        status: ConformanceStatus,
        steps_validated: usize = 0,
        total_steps: u32 = 0,
        failed_step_index: ?usize = null,
        failed_byte_offset: ?usize = null,
        decode_error: ?trace.TraceError = null,
        expected_schema_hash: ?u64 = null,
        actual_schema_hash: ?u64 = null,
        failed_invariant: ?[]const u8 = null,
        error_name: ?[]const u8 = null,
        failed_step: ?Step = null,
        final_state: ?State = null,

        pub fn passed(self: @This()) bool {
            return self.status == .passed;
        }

        pub fn writeSummary(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("conformance {s}", .{@tagName(self.status)});
            if (self.status == .passed) {
                try writer.print(" (steps={d}", .{self.steps_validated});
                if (self.total_steps > 0 and self.total_steps != self.steps_validated) {
                    try writer.print("/{d}", .{self.total_steps});
                }
                try writer.writeAll(")");
                return;
            }
            if (self.failed_step_index) |idx| {
                try writer.print(" at step={d}", .{idx});
            }
            if (self.failed_byte_offset) |off| {
                try writer.print(" byte_offset={d}", .{off});
            }
            if (self.failed_invariant) |inv| {
                try writer.print(" (invariant={s})", .{inv});
            } else if (self.error_name) |ename| {
                try writer.print(" (error={s})", .{ename});
            } else if (self.decode_error) |derr| {
                try writer.print(" (decode_error={s}", .{@errorName(derr)});
                if (self.expected_schema_hash) |h| try writer.print(" expected_schema_hash=0x{x:0>16}", .{h});
                if (self.actual_schema_hash) |h| try writer.print(" actual_schema_hash=0x{x:0>16}", .{h});
                try writer.writeByte(')');
            }
        }

        pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.writeAll("{\"status\":");
            try trace.writeJsonString(writer, @tagName(self.status));
            try writer.print(",\"steps_validated\":{d},\"total_steps\":{d},\"failed_step_index\":", .{
                self.steps_validated,
                self.total_steps,
            });
            if (self.failed_step_index) |idx| {
                try writer.print("{d}", .{idx});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"failed_byte_offset\":");
            if (self.failed_byte_offset) |off| {
                try writer.print("{d}", .{off});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"decode_error\":");
            if (self.decode_error) |derr| {
                try trace.writeJsonString(writer, @errorName(derr));
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"expected_schema_hash\":");
            try trace.writeOptSchemaHashJson(writer, self.expected_schema_hash);
            try writer.writeAll(",\"actual_schema_hash\":");
            try trace.writeOptSchemaHashJson(writer, self.actual_schema_hash);
            try writer.writeAll(",\"failed_invariant\":");
            if (self.failed_invariant) |inv| {
                try trace.writeJsonString(writer, inv);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"error_name\":");
            if (self.error_name) |ename| {
                try trace.writeJsonString(writer, ename);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeByte('}');
        }
    };
}

const StepApplyOutcome = union(enum) {
    accepted,
    rejected,
    err: []const u8,
};

fn typeContainsMutablePointer(comptime T: type, comptime visited: []const type) bool {
    inline for (visited) |prev| {
        if (prev == T) return false;
    }
    const next_visited = visited ++ .{T};
    return switch (@typeInfo(T)) {
        .pointer => |ptr| !ptr.attrs.@"const" or typeContainsMutablePointer(ptr.child, next_visited),
        .@"struct" => |st| blk: {
            inline for (st.field_types) |FieldT| {
                if (typeContainsMutablePointer(FieldT, next_visited)) break :blk true;
            }
            break :blk false;
        },
        .array => |arr| typeContainsMutablePointer(arr.child, next_visited),
        .vector => |vec| typeContainsMutablePointer(vec.child, next_visited),
        .optional => |opt| typeContainsMutablePointer(opt.child, next_visited),
        .error_union => |eu| typeContainsMutablePointer(eu.payload, next_visited),
        .@"union" => |un| blk: {
            inline for (un.field_types) |FieldT| {
                if (typeContainsMutablePointer(FieldT, next_visited)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn classifyStepReturn(raw: anytype) StepApplyOutcome {
    const RetT = @TypeOf(raw);
    return switch (@typeInfo(RetT)) {
        .void => .accepted,
        .bool => if (raw) .accepted else .rejected,
        .error_union => |eu| blk: {
            const payload = raw catch |e| break :blk .{ .err = @errorName(e) };
            break :blk switch (@typeInfo(eu.payload)) {
                .void => .accepted,
                .bool => if (payload) .accepted else .rejected,
                else => @compileError("conformance: Model.step error-union payload must be void or bool"),
            };
        },
        else => @compileError("conformance: Model.step must return void, bool, !void, or !bool"),
    };
}

fn isClockParamType(comptime opt_t: ?type) bool {
    const T = opt_t orelse return false;
    return T == *const env.VirtualClock or T == env.VirtualClock;
}

fn isFaultParamType(comptime opt_t: ?type) bool {
    const T = opt_t orelse return false;
    return T == env.StepFaultPlan or
        T == *const env.StepFaultPlan or
        T == *env.StepFaultReader or
        T == *env.StepFaultCursor or
        T == *const env.StepFaultCursor or
        T == ?*env.StepFaultCursor or
        T == ?*const env.StepFaultCursor;
}

fn isContextParamType(comptime opt_t: ?type) bool {
    return isClockParamType(opt_t) or isFaultParamType(opt_t);
}

fn resolveContextArg(
    comptime ParamT: type,
    clock_ptr: *const env.VirtualClock,
    fault_plan_ptr: *const env.StepFaultPlan,
    reader_ptr: *env.StepFaultReader,
) ParamT {
    if (ParamT == env.StepFaultPlan) return fault_plan_ptr.*;
    if (ParamT == *const env.StepFaultPlan) return fault_plan_ptr;
    if (ParamT == *const env.VirtualClock) return clock_ptr;
    if (ParamT == env.VirtualClock) return clock_ptr.*;
    if (ParamT == *env.StepFaultReader) return reader_ptr;
    if (ParamT == *env.StepFaultCursor) return &reader_ptr.cursor;
    if (ParamT == *const env.StepFaultCursor) return &reader_ptr.cursor;
    if (ParamT == ?*env.StepFaultCursor) return &reader_ptr.cursor;
    if (ParamT == ?*const env.StepFaultCursor) return &reader_ptr.cursor;
    @compileError("conformance: unsupported Model.step context parameter type: " ++ @typeName(ParamT));
}

fn invokeModelStep(
    comptime Model: type,
    state_ptr: *Model.State,
    action: anytype,
    clock_ptr: *const env.VirtualClock,
    fault_plan: env.StepFaultPlan,
) StepApplyOutcome {
    const ActionT = @TypeOf(action);
    const fn_info = @typeInfo(@TypeOf(Model.step)).@"fn";
    const explicit_order: StepOrder = comptime if (@hasDecl(Model, "conformance_step_order"))
        @as(StepOrder, Model.conformance_step_order)
    else
        .auto;
    var reader = env.StepFaultReader.init(fault_plan);

    if (comptime fn_info.param_types.len == 2) {
        return classifyStepReturn(Model.step(state_ptr, action));
    } else if (comptime fn_info.param_types.len == 3) {
        const raw1 = fn_info.param_types[1];
        const raw2 = fn_info.param_types[2];
        const bfs_ok = comptime (raw1 == null or raw1 == ActionT) and (raw2 == null or isContextParamType(raw2));
        const shadow_ok = comptime (raw1 == null or isContextParamType(raw1)) and (raw2 == null or raw2 == ActionT);
        const use_bfs = comptime switch (explicit_order) {
            .bfs => blk: {
                if (!bfs_ok) @compileError("conformance: Model.conformance_step_order = .bfs does not match 3-arg Model.step signature");
                break :blk true;
            },
            .shadow => blk: {
                if (!shadow_ok) @compileError("conformance: Model.conformance_step_order = .shadow does not match 3-arg Model.step signature");
                break :blk false;
            },
            .auto => blk: {
                if (bfs_ok and shadow_ok) {
                    @compileError("conformance: ambiguous 3-arg Model.step signature (matches both BFS and ShadowRunner order); declare `pub const conformance_step_order = .bfs` or `.shadow` on Model");
                }
                if (!bfs_ok and !shadow_ok) {
                    @compileError("conformance: 3-arg Model.step must accept Action as 2nd or 3rd parameter");
                }
                break :blk bfs_ok;
            },
        };

        if (comptime use_bfs) {
            const CtxT = raw2 orelse env.StepFaultPlan;
            const ctx = resolveContextArg(CtxT, clock_ptr, &fault_plan, &reader);
            return classifyStepReturn(Model.step(state_ptr, action, ctx));
        } else {
            const CtxT = raw1 orelse *const env.VirtualClock;
            const ctx = resolveContextArg(CtxT, clock_ptr, &fault_plan, &reader);
            return classifyStepReturn(Model.step(state_ptr, ctx, action));
        }
    } else if (comptime fn_info.param_types.len == 4) {
        const raw1 = fn_info.param_types[1];
        const raw2 = fn_info.param_types[2];
        const raw3 = fn_info.param_types[3];
        const bfs_ok = comptime (raw1 == null or raw1 == ActionT) and
            (raw2 == null or isClockParamType(raw2)) and
            (raw3 == null or isFaultParamType(raw3));
        const shadow_ok = comptime (raw1 == null or isClockParamType(raw1)) and
            (raw2 == null or isFaultParamType(raw2)) and
            (raw3 == null or raw3 == ActionT);
        const use_bfs = comptime switch (explicit_order) {
            .bfs => blk: {
                if (!bfs_ok) @compileError("conformance: Model.conformance_step_order = .bfs does not match 4-arg Model.step signature");
                break :blk true;
            },
            .shadow => blk: {
                if (!shadow_ok) @compileError("conformance: Model.conformance_step_order = .shadow does not match 4-arg Model.step signature");
                break :blk false;
            },
            .auto => blk: {
                if (bfs_ok and shadow_ok) {
                    @compileError("conformance: ambiguous 4-arg Model.step signature (matches both BFS and ShadowRunner order); declare `pub const conformance_step_order = .bfs` or `.shadow` on Model");
                }
                if (!bfs_ok and !shadow_ok) {
                    @compileError("conformance: 4-arg Model.step must accept Action as 2nd or 4th parameter");
                }
                break :blk bfs_ok;
            },
        };

        if (comptime use_bfs) {
            const C1T = raw2 orelse *const env.VirtualClock;
            const C2T = raw3 orelse *env.StepFaultReader;
            const c1 = resolveContextArg(C1T, clock_ptr, &fault_plan, &reader);
            const c2 = resolveContextArg(C2T, clock_ptr, &fault_plan, &reader);
            return classifyStepReturn(Model.step(state_ptr, action, c1, c2));
        } else {
            const C1T = raw1 orelse *const env.VirtualClock;
            const C2T = raw2 orelse *env.StepFaultCursor;
            const c1 = resolveContextArg(C1T, clock_ptr, &fault_plan, &reader);
            const c2 = resolveContextArg(C2T, clock_ptr, &fault_plan, &reader);
            return classifyStepReturn(Model.step(state_ptr, c1, c2, action));
        }
    } else {
        @compileError("conformance: Model.step must accept 2, 3, or 4 parameters");
    }
}

pub fn TraceConformanceChecker(comptime Model: type, comptime Action: type) type {
    comptime {
        if (!@hasDecl(Model, "State")) {
            @compileError("conformance: Model must declare `pub const State`");
        }
        if (typeContainsMutablePointer(Model.State, &.{})) {
            @compileError("conformance: Model.State must be a pure value type without mutable pointers or slices");
        }
        if (!@hasDecl(Model, "init")) {
            @compileError("conformance: Model must declare `pub fn init() State`");
        }
        if (!@hasDecl(Model, "step")) {
            @compileError("conformance: Model must declare `pub fn step(...)`");
        }
    }

    const State = Model.State;
    const Step = trace.TraceStep(Action);

    return struct {
        pub const Config = ConformanceConfig(State);
        pub const Result = ConformanceResult(State, Action);

        state: State,
        clock: env.VirtualClock,
        reject_after_terminal: bool,
        max_steps: ?usize,
        steps_validated: usize = 0,
        status: ConformanceStatus = .passed,
        failed_step_index: ?usize = null,
        failed_byte_offset: ?usize = null,
        failed_invariant: ?[]const u8 = null,
        error_name: ?[]const u8 = null,
        failed_step: ?Step = null,

        pub fn init(config: Config) @This() {
            const initial: State = config.initial_state orelse Model.init();
            var self: @This() = .{
                .state = initial,
                .clock = .{
                    .mono_ns = config.initial_mono_ns,
                    .wall_ns = config.initial_wall_ns,
                },
                .reject_after_terminal = config.reject_after_terminal,
                .max_steps = config.max_steps,
            };
            if (bfs.checkStateInvariants(Model, &self.state)) |inv_name| {
                self.status = .initial_invariant_violation;
                self.failed_invariant = inv_name;
            }
            return self;
        }

        pub fn stepLimitReached(self: @This()) bool {
            return if (self.max_steps) |limit| self.steps_validated >= limit else false;
        }

        pub fn observeStep(self: *@This(), step: Step) bool {
            return self.observeStepAtOffset(step, null);
        }

        pub fn observeStepAtOffset(self: *@This(), step: Step, byte_offset: ?usize) bool {
            if (self.status != .passed) return false;
            if (self.stepLimitReached()) return false;

            const step_idx = self.steps_validated;
            if (self.reject_after_terminal and bfs.isStateTerminal(Model, &self.state)) {
                self.status = .after_terminal;
                self.failed_step_index = step_idx;
                self.failed_byte_offset = byte_offset;
                self.failed_step = step;
                return false;
            }

            var next_clock = self.clock;
            if (step.fault_plan.mono_delta_ns > 0 or step.fault_plan.wall_delta_ns != 0) {
                next_clock.advance(step.fault_plan.mono_delta_ns, step.fault_plan.wall_delta_ns);
            }

            var next_state = self.state;
            switch (invokeModelStep(Model, &next_state, step.action, &next_clock, step.fault_plan)) {
                .accepted => {},
                .rejected => {
                    self.status = .rejected_step;
                    self.failed_step_index = step_idx;
                    self.failed_byte_offset = byte_offset;
                    self.failed_step = step;
                    return false;
                },
                .err => |ename| {
                    self.status = .step_error;
                    self.failed_step_index = step_idx;
                    self.failed_byte_offset = byte_offset;
                    self.error_name = ename;
                    self.failed_step = step;
                    return false;
                },
            }

            const before_state = self.state;
            self.state = next_state;
            self.clock = next_clock;

            if (bfs.checkStateInvariants(Model, &self.state)) |inv_name| {
                self.status = .invariant_violation;
                self.failed_step_index = step_idx;
                self.failed_byte_offset = byte_offset;
                self.failed_invariant = inv_name;
                self.failed_step = step;
                return false;
            }

            if (bfs.checkStateTransition(Model, &before_state, &self.state, step.action)) |inv_name| {
                self.status = .transition_violation;
                self.failed_step_index = step_idx;
                self.failed_byte_offset = byte_offset;
                self.failed_invariant = inv_name;
                self.failed_step = step;
                return false;
            }

            self.steps_validated += 1;
            return true;
        }

        pub fn result(self: @This(), total_steps: u32) Result {
            return .{
                .status = self.status,
                .steps_validated = self.steps_validated,
                .total_steps = total_steps,
                .failed_step_index = self.failed_step_index,
                .failed_byte_offset = self.failed_byte_offset,
                .failed_invariant = self.failed_invariant,
                .error_name = self.error_name,
                .failed_step = self.failed_step,
                .final_state = self.state,
            };
        }
    };
}

pub fn checkSteps(
    comptime Model: type,
    comptime Action: type,
    steps: []const trace.TraceStep(Action),
    config: ConformanceConfig(Model.State),
) ConformanceResult(Model.State, Action) {
    var checker = TraceConformanceChecker(Model, Action).init(config);
    const total_steps: u32 = std.math.cast(u32, steps.len) orelse std.math.maxInt(u32);
    if (checker.status != .passed) {
        return checker.result(total_steps);
    }

    const limit = if (config.max_steps) |m| @min(m, steps.len) else steps.len;
    for (steps[0..limit]) |step| {
        if (!checker.observeStep(step)) break;
    }
    return checker.result(total_steps);
}

pub fn checkSbtrBytes(
    comptime Model: type,
    comptime Action: type,
    sbtr_bytes: []const u8,
    config: ConformanceConfig(Model.State),
) ConformanceResult(Model.State, Action) {
    var iter = trace.TraceIterator(Action).init(sbtr_bytes) catch |err| {
        const mismatch = trace.schemaMismatch(Action, sbtr_bytes);
        return .{
            .status = .decode_error,
            .failed_byte_offset = 0,
            .decode_error = err,
            .expected_schema_hash = if (mismatch) |m| m.expected else null,
            .actual_schema_hash = if (mismatch) |m| m.actual else null,
        };
    };

    var checker = TraceConformanceChecker(Model, Action).init(config);
    if (checker.status != .passed) {
        return checker.result(iter.header.step_count);
    }

    while (true) {
        if (config.max_steps) |limit| {
            if (checker.steps_validated >= limit and checker.steps_validated < iter.header.step_count) break;
        }
        const record_offset = iter.currentByteOffset();
        const maybe_step = iter.next() catch |err| {
            return .{
                .status = .decode_error,
                .steps_validated = checker.steps_validated,
                .total_steps = iter.header.step_count,
                .failed_step_index = checker.steps_validated,
                .failed_byte_offset = record_offset,
                .decode_error = err,
                .final_state = checker.state,
            };
        };
        const step = maybe_step orelse break;
        if (!checker.observeStepAtOffset(step, record_offset)) break;
    }

    return checker.result(iter.header.step_count);
}

test "conformance: checkSbtrBytes validates production SBTR stream with zero heap allocation and no Model.actions" {
    const Action = union(enum) {
        open: u16,
        commit: u16,
        close: void,
    };

    const SessionModel = struct {
        pub const State = struct {
            opened: bool = false,
            closed: bool = false,
            epoch: u16 = 0,
            commits: u32 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.closed;
        }

        pub fn step(state: *State, action: Action) error{ InvalidEpoch, NotOpen }!bool {
            switch (action) {
                .open => |ep| {
                    if (state.opened) return false;
                    if (ep == 0) {
                        state.epoch = 999;
                        return error.InvalidEpoch;
                    }
                    state.opened = true;
                    state.epoch = ep;
                    return true;
                },
                .commit => |ep| {
                    if (!state.opened) return error.NotOpen;
                    if (ep < state.epoch) {
                        state.epoch = ep;
                        return false;
                    }
                    state.epoch = ep;
                    state.commits += 1;
                    return true;
                },
                .close => {
                    if (!state.opened) return error.NotOpen;
                    state.closed = true;
                    return true;
                },
            }
        }

        pub fn inv_epoch_nonzero_when_open(state: *const State) bool {
            return !state.opened or state.epoch > 0;
        }

        pub fn checkTransition(before: *const State, after: *const State, _: Action) ?[]const u8 {
            if (after.epoch < before.epoch) return "epoch_monotonic";
            if (before.closed and !after.closed) return "closed_irreversible";
            return null;
        }
    };

    const Step = trace.TraceStep(Action);
    const good_steps = [_]Step{
        Step.init(.{ .open = 1 }),
        Step.init(.{ .commit = 1 }),
        Step.init(.{ .commit = 2 }),
        Step.init(.close),
    };

    var buf: [512]u8 = undefined;
    const encoded = try trace.encodeTraceInto(Action, &good_steps, &buf);

    const ok = checkSbtrBytes(SessionModel, Action, encoded, .{});
    try std.testing.expect(ok.passed());
    try std.testing.expectEqual(@as(usize, 4), ok.steps_validated);
    try std.testing.expectEqual(@as(u32, 4), ok.total_steps);
    try std.testing.expectEqual(@as(u32, 2), ok.final_state.?.commits);
    try std.testing.expect(ok.final_state.?.closed);

    var fmt_buf: [128]u8 = undefined;
    const ok_str = try std.fmt.bufPrint(&fmt_buf, "{f}", .{ok});
    try std.testing.expectEqualStrings("conformance passed (steps=4)", ok_str);

    const after_term_steps = [_]Step{
        Step.init(.{ .open = 1 }),
        Step.init(.close),
        Step.init(.{ .commit = 1 }),
    };
    const after_term_bytes = try trace.encodeTraceInto(Action, &after_term_steps, &buf);
    const term_res = checkSbtrBytes(SessionModel, Action, after_term_bytes, .{});
    try std.testing.expectEqual(ConformanceStatus.after_terminal, term_res.status);
    try std.testing.expectEqual(@as(?usize, 2), term_res.failed_step_index);
    try std.testing.expect(term_res.failed_byte_offset != null);
    try std.testing.expectEqual(@as(usize, 2), term_res.steps_validated);

    var rej_checker = TraceConformanceChecker(SessionModel, Action).init(.{
        .initial_mono_ns = 100,
        .initial_wall_ns = 500,
    });
    try std.testing.expect(rej_checker.observeStep(Step.withFault(.{ .open = 2 }, env.StepFaultPlan.withClock(25, 10))));
    try std.testing.expect(!rej_checker.observeStep(Step.withFault(.{ .commit = 1 }, env.StepFaultPlan.withClock(99, -50))));
    const rej_res = rej_checker.result(2);
    try std.testing.expectEqual(ConformanceStatus.rejected_step, rej_res.status);
    try std.testing.expectEqual(@as(?usize, 1), rej_res.failed_step_index);
    try std.testing.expectEqual(@as(u16, 2), rej_res.final_state.?.epoch);
    try std.testing.expectEqual(@as(u64, 125), rej_checker.clock.mono_ns);
    try std.testing.expectEqual(@as(i64, 510), rej_checker.clock.wall_ns);

    var err_checker = TraceConformanceChecker(SessionModel, Action).init(.{
        .initial_mono_ns = 200,
        .initial_wall_ns = 600,
    });
    try std.testing.expect(!err_checker.observeStep(Step.withFault(.{ .open = 0 }, env.StepFaultPlan.withClock(50, 20))));
    const err_res = err_checker.result(1);
    try std.testing.expectEqual(ConformanceStatus.step_error, err_res.status);
    try std.testing.expectEqual(@as(?usize, 0), err_res.failed_step_index);
    try std.testing.expectEqualStrings("InvalidEpoch", err_res.error_name.?);
    try std.testing.expectEqual(@as(u16, 0), err_res.final_state.?.epoch);
    try std.testing.expectEqual(@as(u64, 200), err_checker.clock.mono_ns);
    try std.testing.expectEqual(@as(i64, 600), err_checker.clock.wall_ns);
    const err_str = try std.fmt.bufPrint(&fmt_buf, "{f}", .{err_res});
    try std.testing.expectEqualStrings("conformance step_error at step=0 (error=InvalidEpoch)", err_str);
}

test "conformance: distinguishes initial_invariant_violation, invariant_violation, and transition_violation" {
    const Action = enum(u8) { inc, corrupt_state, regress_counter };

    const CounterModel = struct {
        pub const State = struct {
            count: i32 = 0,
            bad_flag: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .inc => state.count += 1,
                .corrupt_state => state.bad_flag = true,
                .regress_counter => state.count -= 1,
            }
        }

        pub fn inv_not_corrupt(state: *const State) bool {
            return !state.bad_flag;
        }

        pub fn checkTransition(before: *const State, after: *const State, _: Action) ?[]const u8 {
            if (after.count < before.count) return "count_monotonic";
            return null;
        }
    };

    const Step = trace.TraceStep(Action);

    const init_bad = checkSteps(CounterModel, Action, &.{Step.init(.inc)}, .{
        .initial_state = .{ .count = 0, .bad_flag = true },
    });
    try std.testing.expectEqual(ConformanceStatus.initial_invariant_violation, init_bad.status);
    try std.testing.expectEqualStrings("inv_not_corrupt", init_bad.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, null), init_bad.failed_step_index);

    const inv_bad = checkSteps(CounterModel, Action, &.{
        Step.init(.inc),
        Step.init(.corrupt_state),
        Step.init(.inc),
    }, .{});
    try std.testing.expectEqual(ConformanceStatus.invariant_violation, inv_bad.status);
    try std.testing.expectEqual(@as(?usize, 1), inv_bad.failed_step_index);
    try std.testing.expectEqualStrings("inv_not_corrupt", inv_bad.failed_invariant.?);
    try std.testing.expect(inv_bad.final_state.?.bad_flag);

    const trans_bad = checkSteps(CounterModel, Action, &.{
        Step.init(.inc),
        Step.init(.inc),
        Step.init(.regress_counter),
    }, .{});
    try std.testing.expectEqual(ConformanceStatus.transition_violation, trans_bad.status);
    try std.testing.expectEqual(@as(?usize, 2), trans_bad.failed_step_index);
    try std.testing.expectEqualStrings("count_monotonic", trans_bad.failed_invariant.?);
    try std.testing.expectEqual(@as(i32, 1), trans_bad.final_state.?.count);
}

test "conformance: supports 4-arg clock + StepFaultReader Model.step and max_steps prefix" {
    const Action = enum(u8) { tick_and_read };

    const TimedModel = struct {
        pub const State = struct {
            last_mono_ns: u64 = 0,
            last_wall_ns: i64 = 0,
            rst_seen: u32 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn step(state: *State, _: Action, clock: *const env.VirtualClock, faults: *env.StepFaultReader) void {
            state.last_mono_ns = clock.mono_ns;
            state.last_wall_ns = clock.wall_ns;
            if (faults.nextStreamOp() == .rst) {
                state.rst_seen += 1;
            }
        }
    };

    const Step = trace.TraceStep(Action);
    const steps = [_]Step{
        Step.withFault(.tick_and_read, env.StepFaultPlan.withClock(100, -50).andStreamFault(.rst, 0, 0)),
        Step.withFault(.tick_and_read, env.StepFaultPlan.withClock(250, 25)),
    };

    var buf: [256]u8 = undefined;
    const encoded = try trace.encodeTraceInto(Action, &steps, &buf);

    const full = checkSbtrBytes(TimedModel, Action, encoded, .{
        .initial_mono_ns = 1_000,
        .initial_wall_ns = 5_000,
    });
    try std.testing.expect(full.passed());
    try std.testing.expectEqual(@as(u64, 1_350), full.final_state.?.last_mono_ns);
    try std.testing.expectEqual(@as(i64, 4_975), full.final_state.?.last_wall_ns);
    try std.testing.expectEqual(@as(u32, 1), full.final_state.?.rst_seen);

    const prefix = checkSbtrBytes(TimedModel, Action, encoded, .{
        .initial_mono_ns = 1_000,
        .initial_wall_ns = 5_000,
        .max_steps = 1,
    });
    try std.testing.expect(prefix.passed());
    try std.testing.expectEqual(@as(usize, 1), prefix.steps_validated);
    try std.testing.expectEqual(@as(u32, 2), prefix.total_steps);
    try std.testing.expectEqual(@as(u64, 1_100), prefix.final_state.?.last_mono_ns);

    var inc = TraceConformanceChecker(TimedModel, Action).init(.{
        .initial_mono_ns = 1_000,
        .initial_wall_ns = 5_000,
        .max_steps = 1,
    });
    try std.testing.expect(!inc.stepLimitReached());
    try std.testing.expect(inc.observeStep(steps[0]));
    try std.testing.expect(inc.stepLimitReached());
    try std.testing.expect(!inc.observeStep(steps[1]));
    try std.testing.expectEqual(ConformanceStatus.passed, inc.status);
    try std.testing.expectEqual(@as(usize, 1), inc.steps_validated);
    try std.testing.expectEqual(@as(u64, 1_100), inc.state.last_mono_ns);
}

test "conformance: checkSbtrBytes reports exact step index and byte offset on decode errors and exact max_steps EOF" {
    const Action = enum(u8) { a, b };
    const SimpleModel = struct {
        pub const State = struct { n: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, _: Action) void {
            state.n += 1;
        }
    };

    const bad_magic = checkSbtrBytes(SimpleModel, Action, "NOPE0000000000000000", .{});
    try std.testing.expectEqual(ConformanceStatus.decode_error, bad_magic.status);
    try std.testing.expectEqual(@as(?trace.TraceError, error.InvalidTraceMagic), bad_magic.decode_error);
    try std.testing.expectEqual(@as(?usize, 0), bad_magic.failed_byte_offset);
    try std.testing.expectEqual(@as(?SimpleModel.State, null), bad_magic.final_state);
    try std.testing.expectEqual(@as(?u64, null), bad_magic.expected_schema_hash);

    const OtherAction = enum(u8) { a, b, c };
    var other_buf: [64]u8 = undefined;
    const other_trace = try trace.encodeTraceInto(OtherAction, &.{.init(.a)}, &other_buf);
    const mismatch = checkSbtrBytes(SimpleModel, Action, other_trace, .{});
    try std.testing.expectEqual(@as(?trace.TraceError, error.ActionSchemaMismatch), mismatch.decode_error);
    try std.testing.expectEqual(@as(?u64, trace.actionSchemaHash(Action)), mismatch.expected_schema_hash);
    try std.testing.expectEqual(@as(?u64, trace.actionSchemaHash(OtherAction)), mismatch.actual_schema_hash);
    var text_buf: [512]u8 = undefined;
    var hash_buf: [96]u8 = undefined;
    const hashes = try std.fmt.bufPrint(&hash_buf, "expected_schema_hash=0x{x:0>16} actual_schema_hash=0x{x:0>16})", .{
        trace.actionSchemaHash(Action), trace.actionSchemaHash(OtherAction),
    });
    try std.testing.expect(std.mem.endsWith(u8, try std.fmt.bufPrint(&text_buf, "{f}", .{mismatch}), hashes));
    var json_writer: std.Io.Writer = .fixed(&text_buf);
    try mismatch.writeJson(&json_writer);
    try std.testing.expect(std.mem.find(u8, json_writer.buffered(), "\"actual_schema_hash\":\"0x") != null);

    const Step = trace.TraceStep(Action);
    const steps = [_]Step{ Step.init(.a), Step.init(.b) };
    var buf: [256]u8 = undefined;
    const encoded = try trace.encodeTraceInto(Action, &steps, &buf);
    var corrupt_buf: [256]u8 = undefined;
    @memcpy(corrupt_buf[0..encoded.len], encoded);
    const rec1_offset: usize = trace.header_byte_len + 4 + trace.fault_plan_byte_len + 2;
    corrupt_buf[rec1_offset + 4 + 31] = 0xff;

    const bad_rec = checkSbtrBytes(SimpleModel, Action, corrupt_buf[0..encoded.len], .{});
    try std.testing.expectEqual(ConformanceStatus.decode_error, bad_rec.status);
    try std.testing.expectEqual(@as(?trace.TraceError, error.CorruptTraceRecord), bad_rec.decode_error);
    try std.testing.expectEqual(@as(?usize, 1), bad_rec.failed_step_index);
    try std.testing.expectEqual(@as(?usize, rec1_offset), bad_rec.failed_byte_offset);
    try std.testing.expectEqual(@as(usize, 1), bad_rec.steps_validated);
    try std.testing.expectEqual(@as(u32, 1), bad_rec.final_state.?.n);

    var trailing_buf: [260]u8 = undefined;
    @memcpy(trailing_buf[0..encoded.len], encoded);
    trailing_buf[encoded.len] = 0x42;
    const trailing = checkSbtrBytes(SimpleModel, Action, trailing_buf[0 .. encoded.len + 1], .{});
    try std.testing.expectEqual(ConformanceStatus.decode_error, trailing.status);
    try std.testing.expectEqual(@as(?trace.TraceError, error.TrailingTraceBytes), trailing.decode_error);
    try std.testing.expectEqual(@as(?usize, encoded.len), trailing.failed_byte_offset);
    try std.testing.expectEqual(@as(usize, 2), trailing.steps_validated);

    const trailing_exact = checkSbtrBytes(SimpleModel, Action, trailing_buf[0 .. encoded.len + 1], .{ .max_steps = 2 });
    try std.testing.expectEqual(ConformanceStatus.decode_error, trailing_exact.status);
    try std.testing.expectEqual(@as(?trace.TraceError, error.TrailingTraceBytes), trailing_exact.decode_error);
    try std.testing.expectEqual(@as(?usize, encoded.len), trailing_exact.failed_byte_offset);

    const trailing_prefix = checkSbtrBytes(SimpleModel, Action, trailing_buf[0 .. encoded.len + 1], .{ .max_steps = 1 });
    try std.testing.expect(trailing_prefix.passed());
    try std.testing.expectEqual(@as(usize, 1), trailing_prefix.steps_validated);

    const empty_steps = [_]Step{};
    const empty_encoded = try trace.encodeTraceInto(Action, &empty_steps, &buf);
    var empty_trailing: [64]u8 = undefined;
    @memcpy(empty_trailing[0..empty_encoded.len], empty_encoded);
    empty_trailing[empty_encoded.len] = 0x99;
    const empty_bad = checkSbtrBytes(SimpleModel, Action, empty_trailing[0 .. empty_encoded.len + 1], .{ .max_steps = 0 });
    try std.testing.expectEqual(ConformanceStatus.decode_error, empty_bad.status);
    try std.testing.expectEqual(@as(?trace.TraceError, error.TrailingTraceBytes), empty_bad.decode_error);
}

test "conformance: supports ShadowRunner-ordered 3-arg and 4-arg Model.step including optional StepFaultCursor" {
    const Action = enum(u8) { probe };

    const ShadowOrder3Model = struct {
        pub const State = struct { mono_ns: u64 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: *const env.VirtualClock, _: Action) void {
            state.mono_ns = clock.mono_ns;
        }
    };

    const ShadowOrder4CursorModel = struct {
        pub const State = struct {
            mono_ns: u64 = 0,
            saw_rst: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: *const env.VirtualClock, cursor: *const env.StepFaultCursor, _: Action) void {
            state.mono_ns = clock.mono_ns;
            var odom: env.StepOdometer = .{};
            if (cursor.nextStreamOp(&odom) == .rst) {
                state.saw_rst = true;
            }
        }
    };

    const ShadowOrder4OptCursorModel = struct {
        pub const State = struct {
            mono_ns: u64 = 0,
            saw_rst: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: *const env.VirtualClock, opt_cursor: ?*const env.StepFaultCursor, _: Action) void {
            state.mono_ns = clock.mono_ns;
            if (opt_cursor) |cursor| {
                var odom: env.StepOdometer = .{};
                if (cursor.nextStreamOp(&odom) == .rst) {
                    state.saw_rst = true;
                }
            }
        }
    };

    const Step = trace.TraceStep(Action);
    const steps = [_]Step{
        Step.withFault(.probe, env.StepFaultPlan.withClock(75, 0).andStreamFault(.rst, 0, 0)),
    };

    const r3 = checkSteps(ShadowOrder3Model, Action, &steps, .{ .initial_mono_ns = 25 });
    try std.testing.expect(r3.passed());
    try std.testing.expectEqual(@as(u64, 100), r3.final_state.?.mono_ns);

    const r4 = checkSteps(ShadowOrder4CursorModel, Action, &steps, .{ .initial_mono_ns = 25 });
    try std.testing.expect(r4.passed());
    try std.testing.expectEqual(@as(u64, 100), r4.final_state.?.mono_ns);
    try std.testing.expect(r4.final_state.?.saw_rst);

    const r4_opt = checkSteps(ShadowOrder4OptCursorModel, Action, &steps, .{ .initial_mono_ns = 25 });
    try std.testing.expect(r4_opt.passed());
    try std.testing.expectEqual(@as(u64, 100), r4_opt.final_state.?.mono_ns);
    try std.testing.expect(r4_opt.final_state.?.saw_rst);
}

test "conformance: supports generic anytype parameters, overlapping action types, and explicit StepOrder" {
    const Action = enum(u8) { probe };

    const ShadowGenericFaults = struct {
        pub const State = struct { mono_ns: u64 = 0, saw_rst: bool = false };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: *const env.VirtualClock, faults: anytype, _: Action) void {
            state.mono_ns = clock.mono_ns;
            var odom: env.StepOdometer = .{};
            if (faults.nextStreamOp(&odom) == .rst) state.saw_rst = true;
        }
    };

    const ShadowGenericClock = struct {
        pub const State = struct { mono_ns: u64 = 0, saw_rst: bool = false };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: anytype, faults: *env.StepFaultReader, _: Action) void {
            state.mono_ns = clock.mono_ns;
            if (faults.nextStreamOp() == .rst) state.saw_rst = true;
        }
    };

    const ShadowGenericAction3 = struct {
        pub const State = struct { mono_ns: u64 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: *const env.VirtualClock, _: anytype) void {
            state.mono_ns = clock.mono_ns;
        }
    };

    const BfsGenericFaults = struct {
        pub const State = struct { mono_ns: u64 = 0, saw_rst: bool = false };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, _: Action, clock: *const env.VirtualClock, faults: anytype) void {
            state.mono_ns = clock.mono_ns;
            if (faults.nextStreamOp() == .rst) state.saw_rst = true;
        }
    };

    const BfsGenericActionAndFaults = struct {
        pub const State = struct { mono_ns: u64 = 0, saw_rst: bool = false };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, _: anytype, clock: *const env.VirtualClock, faults: anytype) void {
            state.mono_ns = clock.mono_ns;
            if (faults.nextStreamOp() == .rst) state.saw_rst = true;
        }
    };

    const Step = trace.TraceStep(Action);
    const steps = [_]Step{
        Step.withFault(.probe, env.StepFaultPlan.withClock(40, 0).andStreamFault(.rst, 0, 0)),
    };

    const g1 = checkSteps(ShadowGenericFaults, Action, &steps, .{ .initial_mono_ns = 10 });
    try std.testing.expect(g1.passed());
    try std.testing.expectEqual(@as(u64, 50), g1.final_state.?.mono_ns);
    try std.testing.expect(g1.final_state.?.saw_rst);

    const g2 = checkSteps(ShadowGenericClock, Action, &steps, .{ .initial_mono_ns = 10 });
    try std.testing.expect(g2.passed());
    try std.testing.expectEqual(@as(u64, 50), g2.final_state.?.mono_ns);
    try std.testing.expect(g2.final_state.?.saw_rst);

    const g3 = checkSteps(ShadowGenericAction3, Action, &steps, .{ .initial_mono_ns = 10 });
    try std.testing.expect(g3.passed());
    try std.testing.expectEqual(@as(u64, 50), g3.final_state.?.mono_ns);

    const g4 = checkSteps(BfsGenericFaults, Action, &steps, .{ .initial_mono_ns = 10 });
    try std.testing.expect(g4.passed());
    try std.testing.expectEqual(@as(u64, 50), g4.final_state.?.mono_ns);
    try std.testing.expect(g4.final_state.?.saw_rst);

    const g5 = checkSteps(BfsGenericActionAndFaults, Action, &steps, .{ .initial_mono_ns = 10 });
    try std.testing.expect(g5.passed());
    try std.testing.expectEqual(@as(u64, 50), g5.final_state.?.mono_ns);
    try std.testing.expect(g5.final_state.?.saw_rst);

    const ClockActionModel = struct {
        pub const State = struct {
            seen_clock_mono: u64 = 0,
            seen_action_mono: u64 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, clock: env.VirtualClock, _: *env.StepFaultCursor, action: env.VirtualClock) void {
            state.seen_clock_mono = clock.mono_ns;
            state.seen_action_mono = action.mono_ns;
        }
    };
    const clock_steps = [_]trace.TraceStep(env.VirtualClock){
        trace.TraceStep(env.VirtualClock).withFault(
            .{ .mono_ns = 99, .wall_ns = 0 },
            env.StepFaultPlan.withClock(15, 0),
        ),
    };
    const clk_res = checkSteps(ClockActionModel, env.VirtualClock, &clock_steps, .{ .initial_mono_ns = 0 });
    try std.testing.expect(clk_res.passed());
    try std.testing.expectEqual(@as(u64, 15), clk_res.final_state.?.seen_clock_mono);
    try std.testing.expectEqual(@as(u64, 99), clk_res.final_state.?.seen_action_mono);

    const PlanActionBfsModel = struct {
        pub const conformance_step_order = .bfs;
        pub const State = struct {
            action_mono_delta: u64 = 0,
            plan_mono_delta: u64 = 0,
        };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, action: anytype, plan: env.StepFaultPlan) void {
            state.action_mono_delta = action.mono_delta_ns;
            state.plan_mono_delta = plan.mono_delta_ns;
        }
    };
    const plan_steps = [_]trace.TraceStep(env.StepFaultPlan){
        trace.TraceStep(env.StepFaultPlan).withFault(
            env.StepFaultPlan.withClock(77, 0),
            env.StepFaultPlan.withClock(11, 0),
        ),
    };
    const plan_res = checkSteps(PlanActionBfsModel, env.StepFaultPlan, &plan_steps, .{});
    try std.testing.expect(plan_res.passed());
    try std.testing.expectEqual(@as(u64, 77), plan_res.final_state.?.action_mono_delta);
    try std.testing.expectEqual(@as(u64, 11), plan_res.final_state.?.plan_mono_delta);
}

test "conformance: ConformanceResult writeSummary and writeJson produce valid JSON" {
    const Action = enum(u8) { ok, bad };
    const Model = struct {
        pub const State = struct { failed: bool = false };
        pub fn init() State {
            return .{};
        }
        pub fn step(state: *State, a: Action) void {
            if (a == .bad) state.failed = true;
        }
        pub fn inv_ok(state: *const State) bool {
            return !state.failed;
        }
    };
    const Step = trace.TraceStep(Action);
    const res = checkSteps(Model, Action, &.{ Step.init(.ok), Step.init(.bad) }, .{});
    var json_buf: [256]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("invariant_violation", parsed.value.object.get("status").?.string);
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("failed_step_index").?.integer);
    try std.testing.expectEqualStrings("inv_ok", parsed.value.object.get("failed_invariant").?.string);
}

pub fn LinearizabilityChecker(comptime Spec: type) type {
    return struct {
        pub const Operation = struct {
            call: u64,
            response: u64,
            input: Spec.Input,
            output: Spec.Output,
        };

        pub const Frame = struct {
            start: usize,
            end: usize,
            predecessors: u64,
            state: Spec.State,
            done: u64,
            remaining: u64,
            chosen: usize,
        };

        pub const Status = enum {
            linearizable,
            not_linearizable,
            invalid_history,
            partition_too_large,
            insufficient_scratch,
            budget_exhausted,
        };

        fn bit(i: usize) u64 {
            return @as(u64, 1) << @intCast(i);
        }

        fn enter(frame: *Frame, state: Spec.State, done: u64) void {
            frame.state = state;
            frame.done = done;
            frame.remaining = (@as(u64, std.math.maxInt(u64)) >> @as(u6, @intCast(64 - (frame.end - frame.start)))) & ~done;
        }

        pub fn check(initial: Spec.State, history: []const Operation, scratch: []Frame, max_attempts: usize) Status {
            if (history.len == 0) return .linearizable;
            if (scratch.len < history.len) return .insufficient_scratch;
            for (history, 0..) |op, i| {
                if (op.call > op.response or (i > 0 and history[i - 1].call > op.call)) return .invalid_history;
            }
            var start: usize = 0;
            while (start < history.len) {
                var end = start + 1;
                var last = history[start].response;
                while (end < history.len and history[end].call <= last) : (end += 1) {
                    last = @max(last, history[end].response);
                }
                if (end - start > 64) return .partition_too_large;
                for (scratch[start..end], history[start..end]) |*frame, op| {
                    frame.start = start;
                    frame.end = end;
                    frame.predecessors = 0;
                    for (history[start..end], 0..) |other, j| {
                        if (other.response < op.call) frame.predecessors |= bit(j);
                    }
                }
                start = end;
            }
            var depth: usize = 0;
            var attempts: usize = 0;
            enter(&scratch[0], initial, 0);
            while (true) {
                const frame = &scratch[depth];
                if (frame.remaining == 0) {
                    if (depth == 0) return .not_linearizable;
                    depth -= 1;
                    continue;
                }
                const offset = @ctz(frame.remaining);
                const mask = bit(offset);
                frame.remaining &= ~mask;
                const idx = frame.start + offset;
                if (scratch[idx].predecessors & ~frame.done != 0) continue;
                if (attempts == max_attempts) return .budget_exhausted;
                attempts += 1;
                const op = history[idx];
                var next = frame.state;
                if (!Spec.step(&next, op.input, op.output)) continue;
                frame.chosen = idx;
                depth += 1;
                if (depth == history.len) return .linearizable;
                enter(&scratch[depth], next, if (depth == frame.end) 0 else frame.done | mask);
            }
        }
    };
}

test "linearizability preserves real time and backtracks across quiescent boundaries" {
    const Checker = LinearizabilityChecker(struct {
        pub const State = u8;
        pub const Input = ?u8;
        pub const Output = u8;
        pub fn step(s: *State, write: Input, observed: Output) bool {
            if (write) |value| s.* = value;
            return s.* == observed;
        }
    });
    const Op = Checker.Operation;
    var ops = [_]Op{
        .{ .call = 0, .response = 2, .input = 1, .output = 1 },
        .{ .call = 1, .response = 3, .input = 2, .output = 2 },
        .{ .call = 4, .response = 5, .input = null, .output = 1 },
    };
    var frames: [3]Checker.Frame = undefined;
    try std.testing.expectEqual(Checker.Status.linearizable, Checker.check(0, &ops, &frames, 10));
    try std.testing.expectEqual(@as(usize, 1), frames[0].chosen);
    try std.testing.expectEqual(Checker.Status.budget_exhausted, Checker.check(0, &ops, &frames, 2));
    try std.testing.expectEqual(Checker.Status.insufficient_scratch, Checker.check(0, &ops, frames[0..2], 10));
    ops[0].response = 0;
    try std.testing.expectEqual(Checker.Status.not_linearizable, Checker.check(0, &ops, &frames, 10));
    ops[0].response = 1;
    try std.testing.expectEqual(Checker.Status.linearizable, Checker.check(0, &ops, &frames, 10));
    ops[2].response = 3;
    try std.testing.expectEqual(Checker.Status.invalid_history, Checker.check(0, &ops, &frames, 10));
}

test "linearizability uses all 64 bits and resets the mask between partitions" {
    const Checker = LinearizabilityChecker(struct {
        pub const State = u8;
        pub const Input = void;
        pub const Output = void;
        pub fn step(_: *State, _: Input, _: Output) bool {
            return true;
        }
    });
    var ops: [65]Checker.Operation = @splat(.{ .call = 0, .response = 1, .input = {}, .output = {} });
    var frames: [65]Checker.Frame = undefined;
    try std.testing.expectEqual(Checker.Status.partition_too_large, Checker.check(0, &ops, &frames, 65));
    ops[64].call = 2;
    ops[64].response = 2;
    try std.testing.expectEqual(Checker.Status.linearizable, Checker.check(0, &ops, &frames, 65));
    try std.testing.expectEqual(Checker.Status.linearizable, Checker.check(0, &.{}, &.{}, 0));
}

test "a bridging operation cannot erase precedence within a partition" {
    const Checker = LinearizabilityChecker(struct {
        pub const State = u8;
        pub const Input = ?u8;
        pub const Output = u8;
        pub fn step(s: *State, write: Input, observed: Output) bool {
            if (write) |v| s.* = v;
            return s.* == observed;
        }
    });
    var frames: [3]Checker.Frame = undefined;
    var ops = [_]Checker.Operation{
        .{ .call = 0, .response = 9, .input = null, .output = 0 },
        .{ .call = 1, .response = 2, .input = 1, .output = 1 },
        .{ .call = 3, .response = 4, .input = null, .output = 0 },
    };
    try std.testing.expectEqual(Checker.Status.not_linearizable, Checker.check(0, &ops, &frames, 24));
    ops[2].call = 0;
    try std.testing.expectEqual(Checker.Status.invalid_history, Checker.check(0, &ops, &frames, 24));
}
