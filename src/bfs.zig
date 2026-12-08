const std = @import("std");
const env = @import("env.zig");
const hash_mod = @import("hash.zig");
const trace = @import("trace.zig");

pub const BfsStatus = enum {
    completed,
    budget_exhausted,
    safety_violation,
    deadlock,
    livelock,
    rejected_step,
    insufficient_coverage,
    unsatisfied_property,
};

pub fn BfsConfig(comptime State: type) type {
    return struct {
        initial_state: ?State = null,
        max_states: usize = 4096,
        max_depth: u32 = 32,
        /// Minimum exploration depth required when `check` terminates via
        /// `.budget_exhausted`. If `min_depth_reached > 0` and budget runs out
        /// before reaching `min_depth_reached`, `check` returns
        /// `.insufficient_coverage` instead of `.budget_exhausted`.
        /// Ignored when the full reachable graph finishes (`.completed`).
        min_depth_reached: u32 = 0,
        /// When > 0 and `Model` declares `pub fn progressMetric(state: *const State) u64`,
        /// flags `.livelock` when a path executes `max_stutter_steps` consecutive steps
        /// without changing `progressMetric(&state)` or closes a non-progressing cycle.
        max_stutter_steps: u32 = 0,
        /// When `true` (default), records the shortest concrete `TraceStep(Action)` witness
        /// trace for each satisfied `sometimes_*` / `reachable_*` property declared on `Model`.
        record_property_witnesses: bool = true,
        /// When `true`, synthesizes a shortest-path `witness_corpus` on `BfsResult`
        /// covering reached `sometimes_*` / `reachable_*` properties, reachable
        /// `(ActionTag, accepted)` and `(ActionTag, rejected)` transitions, the first
        /// terminal state, and optional `Model.witnessBucket(&state) ?u32` buckets.
        record_witness_corpus: bool = false,
        /// Maximum distinct `Model.witnessBucket` values captured in `witness_corpus`.
        max_witness_buckets: usize = 64,
    };
}

fn actionTagType(comptime Action: type) ?type {
    return switch (@typeInfo(Action)) {
        .@"enum" => |en| if (en.mode == .exhaustive and en.field_names.len > 0 and en.field_names.len <= 64) Action else null,
        .@"union" => |un| blk: {
            const Tag = un.tag_type orelse break :blk null;
            const en = @typeInfo(Tag).@"enum";
            if (en.mode == .exhaustive and en.field_names.len > 0 and en.field_names.len <= 64) break :blk Tag;
            break :blk null;
        },
        else => null,
    };
}

fn writeActionLabel(comptime Action: type, writer: *std.Io.Writer, action: Action) std.Io.Writer.Error!void {
    switch (@typeInfo(Action)) {
        .@"enum" => try writer.writeAll(@tagName(action)),
        .@"union" => |un| {
            if (un.tag_type != null) {
                try writer.writeAll(@tagName(std.meta.activeTag(action)));
            } else {
                try writer.writeAll(@typeName(Action));
            }
        },
        .int => try writer.print("{d}", .{action}),
        else => try writer.writeAll(@typeName(Action)),
    }
}

fn writeActionJsonLabel(comptime Action: type, writer: *std.Io.Writer, action: Action) std.Io.Writer.Error!void {
    switch (@typeInfo(Action)) {
        .@"enum" => try trace.writeJsonString(writer, @tagName(action)),
        .@"union" => |un| {
            if (un.tag_type != null) {
                try trace.writeJsonString(writer, @tagName(std.meta.activeTag(action)));
            } else {
                try trace.writeJsonString(writer, @typeName(Action));
            }
        },
        .int => {
            var num_buf: [64]u8 = undefined;
            const num_str = std.fmt.bufPrint(&num_buf, "{d}", .{action}) catch unreachable;
            try trace.writeJsonString(writer, num_str);
        },
        else => try trace.writeJsonString(writer, @typeName(Action)),
    }
}

/// Fixed-capacity, zero-allocation per-action transition coverage counters for
/// exhaustive enum and tagged-union `Action` types (up to 64 variants).
pub fn ActionCoverage(comptime Action: type) type {
    const MaybeTag = actionTagType(Action);
    if (MaybeTag) |TagT| {
        const names = @typeInfo(TagT).@"enum".field_names;
        return struct {
            pub const has_tags = true;
            pub const Tag = TagT;

            counts: [names.len]usize = @splat(0),

            fn tagIndex(tag: TagT) usize {
                inline for (names, 0..) |name, idx| {
                    if (tag == @field(TagT, name)) return idx;
                }
                unreachable;
            }

            pub fn record(self: *@This(), action: Action) void {
                const tag: TagT = switch (@typeInfo(Action)) {
                    .@"enum" => action,
                    .@"union" => std.meta.activeTag(action),
                    else => unreachable,
                };
                self.counts[tagIndex(tag)] += 1;
            }

            pub fn countOf(self: @This(), tag: TagT) usize {
                return self.counts[tagIndex(tag)];
            }

            const all_names_valid_utf8: bool = blk: {
                for (names) |name| {
                    if (!std.unicode.utf8ValidateSlice(name)) break :blk false;
                }
                break :blk true;
            };

            pub fn writeJson(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
                try writer.writeByte('{');
                inline for (names, 0..) |name, idx| {
                    if (idx > 0) try writer.writeByte(',');
                    if (comptime all_names_valid_utf8) {
                        try trace.writeJsonString(writer, name);
                    } else {
                        try writer.print("\"tag_{d}\"", .{@backingInt(@field(TagT, name))});
                    }
                    try writer.print(":{d}", .{self.counts[idx]});
                }
                try writer.writeByte('}');
            }
        };
    } else {
        return struct {
            pub const has_tags = false;

            pub fn record(_: *@This(), _: Action) void {}

            pub fn writeJson(_: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
                try writer.writeAll("{}");
            }
        };
    }
}

/// Shortest concrete witness trace and reachability stats for a declared
/// `sometimes_*` or `reachable_*` milestone property on `Model`.
pub fn PropertyWitness(comptime Action: type) type {
    const Step = trace.TraceStep(Action);
    return struct {
        /// Declaration name on `Model` (e.g. `"sometimes_committed"` or `"reachable_expired"`).
        name: []const u8,
        /// `true` iff the property evaluated to `true` on at least one valid explored state.
        reached: bool = false,
        /// Number of valid state evaluations where the property evaluated to `true`.
        hit_count: usize = 0,
        /// Shortest BFS depth at which the property was first satisfied (`null` if never reached).
        witness_depth: ?u32 = null,
        /// Shortest concrete `TraceStep(Action)` witness from `init` to the first satisfying state.
        /// Owned by the enclosing `BfsResult` and freed by `BfsResult.deinit`.
        /// Empty when unreached, when satisfied at `init` (`witness_depth == 0`), or when
        /// `config.record_property_witnesses == false`.
        steps: []const Step = &.{},
    };
}

/// Category of a BFS-synthesized concrete witness trace in `BfsResult.witness_corpus`.
pub const WitnessKind = enum(u8) {
    property,
    action_accepted,
    action_rejected,
    terminal,
    bucket,
};

/// A shortest concrete `TraceStep(Action)` witness synthesized during BFS exploration,
/// suitable for direct replay and OOM sweeping in `ShadowRunner.runCorpus`.
pub fn WitnessEntry(comptime Action: type) type {
    const Step = trace.TraceStep(Action);
    return struct {
        kind: WitnessKind,
        /// Static label: property declaration name, action tag name, `"terminal"`, or `"bucket"`.
        label: []const u8,
        /// Populated for `.bucket` entries with the value returned by `Model.witnessBucket`.
        bucket_id: ?u32 = null,
        /// `true` when synthesized from a non-null `BfsConfig.initial_state` rather than `Model.init()`.
        from_custom_initial_state: bool = false,
        /// Shortest concrete `TraceStep(Action)` witness from the BFS start state.
        /// Owned by the enclosing `BfsResult` and freed by `BfsResult.deinit`.
        steps: []const Step = &.{},
    };
}

pub fn BfsResult(comptime State: type, comptime Action: type) type {
    const Step = trace.TraceStep(Action);
    const Witness = PropertyWitness(Action);
    const CorpusEntry = WitnessEntry(Action);
    return struct {
        status: BfsStatus,
        explored_states: usize,
        explored_transitions: usize,
        max_depth_reached: u32,
        invariants_checked: usize = 0,
        transitions_rejected: usize = 0,
        action_coverage: ActionCoverage(Action) = .{},
        failed_invariant: ?[]const u8 = null,
        failing_state: ?State = null,
        counterexample: []Step = &.{},
        properties_total: usize = 0,
        properties_reached: usize = 0,
        unreached_property: ?[]const u8 = null,
        property_witnesses: []Witness = &.{},
        witness_corpus: []CorpusEntry = &.{},

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            if (self.counterexample.len > 0) {
                allocator.free(self.counterexample);
                self.counterexample = &.{};
            }
            if (self.property_witnesses.len > 0) {
                for (self.property_witnesses) |*w| {
                    if (w.steps.len > 0) {
                        allocator.free(w.steps);
                        w.steps = &.{};
                    }
                }
                allocator.free(self.property_witnesses);
                self.property_witnesses = &.{};
            }
            if (self.witness_corpus.len > 0) {
                for (self.witness_corpus) |*e| {
                    if (e.steps.len > 0) {
                        allocator.free(e.steps);
                        e.steps = &.{};
                    }
                }
                allocator.free(self.witness_corpus);
                self.witness_corpus = &.{};
            }
        }

        /// Returns a borrowed pointer to the `PropertyWitness` entry matching `name`,
        /// or `null` if no such `sometimes_*` / `reachable_*` property was declared on `Model`.
        /// The returned witness and its `steps` slice remain owned by this `BfsResult`.
        pub fn propertyWitness(self: *const @This(), name: []const u8) ?*const Witness {
            for (self.property_witnesses) |*w| {
                if (std.mem.eql(u8, w.name, name)) return w;
            }
            return null;
        }

        /// Asserts that every declared `sometimes_*` / `reachable_*` property was reached.
        pub fn expectAllPropertiesReached(self: @This()) error{UnsatisfiedProperty}!void {
            if (self.status == .unsatisfied_property or self.properties_reached < self.properties_total) {
                return error.UnsatisfiedProperty;
            }
        }

        /// Asserts that exploration did not fail with `.insufficient_coverage`
        /// and reached at least `min_states` states and `min_depth` depth.
        pub fn expectExploredAtLeast(
            self: @This(),
            min_states: usize,
            min_depth: u32,
        ) error{InsufficientCoverage}!void {
            if (self.status == .insufficient_coverage or
                self.explored_states < min_states or
                self.max_depth_reached < min_depth)
            {
                return error.InsufficientCoverage;
            }
        }

        /// Writes a concise, zero-allocation human-readable summary of this BFS run.
        pub fn writeSummary(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print(
                "bfs status={s} explored_states={d} explored_transitions={d} max_depth={d}",
                .{
                    @tagName(self.status),
                    self.explored_states,
                    self.explored_transitions,
                    self.max_depth_reached,
                },
            );
            if (self.properties_total > 0) {
                try writer.print(" properties={d}/{d}", .{ self.properties_reached, self.properties_total });
            }
            if (self.unreached_property) |prop| {
                try writer.print(" unreached_property={q}", .{prop});
            }
            if (self.failed_invariant) |inv| {
                try writer.print(" failed_invariant={q}", .{inv});
            }
            if (self.counterexample.len > 0) {
                try writer.print(" counterexample_len={d} actions=[", .{self.counterexample.len});
                const shown = @min(self.counterexample.len, 16);
                for (self.counterexample[0..shown], 0..) |step, i| {
                    if (i > 0) try writer.writeAll(", ");
                    try writeActionLabel(Action, writer, step.action);
                }
                if (self.counterexample.len > shown) {
                    try writer.print(", ... (+{d})", .{self.counterexample.len - shown});
                }
                try writer.writeByte(']');
            }
        }

        pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        /// Writes this BFS result as a compact JSON object with zero heap allocation.
        pub fn writeJson(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.writeAll("{\"status\":");
            try trace.writeJsonString(writer, @tagName(self.status));
            try writer.print(
                ",\"explored_states\":{d},\"explored_transitions\":{d},\"transitions_rejected\":{d},\"invariants_checked\":{d},\"max_depth_reached\":{d},\"failed_invariant\":",
                .{
                    self.explored_states,
                    self.explored_transitions,
                    self.transitions_rejected,
                    self.invariants_checked,
                    self.max_depth_reached,
                },
            );
            if (self.failed_invariant) |inv| {
                try trace.writeJsonString(writer, inv);
            } else {
                try writer.writeAll("null");
            }
            try writer.print(",\"counterexample_len\":{d},\"counterexample_actions\":[", .{self.counterexample.len});
            for (self.counterexample, 0..) |step, i| {
                if (i > 0) try writer.writeByte(',');
                try writeActionJsonLabel(Action, writer, step.action);
            }
            try writer.print(
                "],\"properties_reached\":{d},\"properties_total\":{d},\"unreached_property\":",
                .{ self.properties_reached, self.properties_total },
            );
            if (self.unreached_property) |prop| {
                try trace.writeJsonString(writer, prop);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"property_witnesses\":[");
            for (self.property_witnesses, 0..) |w, i| {
                if (i > 0) try writer.writeByte(',');
                try writer.writeAll("{\"name\":");
                try trace.writeJsonString(writer, w.name);
                try writer.print(",\"reached\":{},\"hit_count\":{d},\"witness_depth\":", .{ w.reached, w.hit_count });
                if (w.witness_depth) |d| {
                    try writer.print("{d}", .{d});
                } else {
                    try writer.writeAll("null");
                }
                try writer.print(",\"witness_len\":{d}}}", .{w.steps.len});
            }
            try writer.print("],\"witness_corpus_len\":{d},\"action_coverage\":", .{self.witness_corpus.len});
            try self.action_coverage.writeJson(writer);
            try writer.writeByte('}');
        }
    };
}

pub fn ReplayResult(comptime State: type) type {
    return struct {
        status: BfsStatus,
        failed_invariant: ?[]const u8 = null,
        /// `null` for initial-state invariant violations (before step 0);
        /// `0..steps.len - 1` for step failures; `steps.len` for post-trace deadlock.
        failed_step_index: ?usize = null,
        final_state: State,

        pub fn writeSummary(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("replay status={s}", .{@tagName(self.status)});
            if (self.failed_step_index) |idx| {
                try writer.print(" failed_step={d}", .{idx});
            }
            if (self.failed_invariant) |inv| {
                try writer.print(" failed_invariant={q}", .{inv});
            }
        }

        pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            return self.writeSummary(writer);
        }

        pub fn writeJson(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.writeAll("{\"status\":");
            try trace.writeJsonString(writer, @tagName(self.status));
            try writer.writeAll(",\"failed_step_index\":");
            if (self.failed_step_index) |idx| {
                try writer.print("{d}", .{idx});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"failed_invariant\":");
            if (self.failed_invariant) |inv| {
                try trace.writeJsonString(writer, inv);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeByte('}');
        }
    };
}

fn BfsStateContext(comptime Model: type) type {
    const State = Model.State;
    return struct {
        pub fn hash(self: @This(), key: State) u32 {
            _ = self;
            if (@hasDecl(Model, "hashOverride")) {
                return callModelStateFn(u32, Model, "hashOverride", &key);
            }
            const h64 = hash_mod.canonicalHash(key);
            return @truncate(h64 ^ (h64 >> 32));
        }

        pub fn eql(self: @This(), a: State, b: State, b_index: usize) bool {
            _ = self;
            _ = b_index;
            return hash_mod.canonicalEql(a, b);
        }
    };
}

fn callModelStateFn(
    comptime ReturnT: type,
    comptime Model: type,
    comptime decl_name: []const u8,
    state_ptr: *const Model.State,
) ReturnT {
    const func = @field(Model, decl_name);
    const fn_info = @typeInfo(@TypeOf(func)).@"fn";
    comptime {
        if (fn_info.param_types.len != 1) {
            @compileError("bfs: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must accept 1 state parameter");
        }
    }
    const ParamT = fn_info.param_types[0] orelse return func(state_ptr);
    if (ParamT == *const Model.State) {
        return func(state_ptr);
    }
    if (ParamT == Model.State) {
        return func(state_ptr.*);
    }
    @compileError("bfs: " ++ @typeName(Model) ++ "." ++ decl_name ++ " parameter must be *const State or State");
}

/// Checks all `pub fn inv_*(state) bool` predicates and optional `checkInvariants(state) ?[]const u8`
/// on `Model`. Returns the name of the first violated invariant, or `null` if all hold.
pub fn checkStateInvariants(comptime Model: type, state_ptr: *const Model.State) ?[]const u8 {
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") {
        @compileError("bfs: Model must be a struct container: " ++ @typeName(Model));
    }
    inline for (model_info.@"struct".decl_names) |decl_name| {
        if (comptime std.mem.startsWith(u8, decl_name, "inv_")) {
            const ok = callModelStateFn(bool, Model, decl_name, state_ptr);
            if (!ok) return decl_name;
        }
    }
    if (@hasDecl(Model, "checkInvariants")) {
        return callModelStateFn(?[]const u8, Model, "checkInvariants", state_ptr);
    }
    return null;
}

fn hasStateInvariants(comptime Model: type) bool {
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") return false;
    inline for (model_info.@"struct".decl_names) |decl_name| {
        if (comptime std.mem.startsWith(u8, decl_name, "inv_")) return true;
    }
    return @hasDecl(Model, "checkInvariants");
}

fn hasTransitionInvariant(comptime Model: type) bool {
    return @hasDecl(Model, "checkTransition");
}

fn isPropertyDeclName(comptime decl_name: []const u8) bool {
    return (decl_name.len >= "sometimes_".len and std.mem.eql(u8, decl_name[0.."sometimes_".len], "sometimes_")) or
        (decl_name.len >= "reachable_".len and std.mem.eql(u8, decl_name[0.."reachable_".len], "reachable_"));
}

pub fn propertyDeclCount(comptime Model: type) usize {
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") return 0;
    @setEvalBranchQuota(model_info.@"struct".decl_names.len * 32 + 1000);
    var count: usize = 0;
    for (model_info.@"struct".decl_names) |decl_name| {
        if (isPropertyDeclName(decl_name)) count += 1;
    }
    return count;
}

pub fn propertyDeclNames(comptime Model: type) [propertyDeclCount(Model)][]const u8 {
    const count = propertyDeclCount(Model);
    var out: [count][]const u8 = undefined;
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") return out;
    @setEvalBranchQuota(model_info.@"struct".decl_names.len * 32 + 1000);
    var idx: usize = 0;
    for (model_info.@"struct".decl_names) |decl_name| {
        if (isPropertyDeclName(decl_name)) {
            out[idx] = decl_name;
            idx += 1;
        }
    }
    return out;
}

pub fn validatePropertyDecls(comptime Model: type) void {
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") return;
    @setEvalBranchQuota(model_info.@"struct".decl_names.len * 32 + 1000);
    for (model_info.@"struct".decl_names) |decl_name| {
        if (!isPropertyDeclName(decl_name)) continue;
        const func = @field(Model, decl_name);
        const fn_info = @typeInfo(@TypeOf(func));
        if (fn_info != .@"fn") {
            @compileError("bfs: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must be a function fn(*const State) bool or fn(State) bool");
        }
        if (fn_info.@"fn".param_types.len != 1) {
            @compileError("bfs: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must accept 1 state parameter");
        }
        if (fn_info.@"fn".param_types[0]) |ParamT| {
            if (ParamT != *const Model.State and ParamT != Model.State) {
                @compileError("bfs: " ++ @typeName(Model) ++ "." ++ decl_name ++ " parameter must be *const State or State");
            }
        }
        if (fn_info.@"fn".return_type != bool) {
            @compileError("bfs: " ++ @typeName(Model) ++ "." ++ decl_name ++ " must return bool");
        }
    }
}

pub fn evalModelProperty(
    comptime Model: type,
    comptime decl_name: []const u8,
    state_ptr: *const Model.State,
) bool {
    return callModelStateFn(bool, Model, decl_name, state_ptr);
}

fn hasWitnessBucket(comptime Model: type) bool {
    return @hasDecl(Model, "witnessBucket");
}

fn validateBucketIntType(comptime T: type) void {
    switch (@typeInfo(T)) {
        .int => |info| {
            if (info.signedness != .unsigned or info.bits > 32) {
                @compileError("bfs: Model.witnessBucket must return an unsigned integer of at most 32 bits (e.g. u32 or ?u32)");
            }
        },
        else => @compileError("bfs: Model.witnessBucket must return an unsigned integer of at most 32 bits (e.g. u32 or ?u32)"),
    }
}

fn evalWitnessBucket(comptime Model: type, state_ptr: *const Model.State) ?u32 {
    if (comptime !hasWitnessBucket(Model)) return null;
    const func = Model.witnessBucket;
    const fn_info = @typeInfo(@TypeOf(func)).@"fn";
    const RetT = fn_info.return_type.?;
    comptime switch (@typeInfo(RetT)) {
        .optional => |opt| validateBucketIntType(opt.child),
        .int => validateBucketIntType(RetT),
        else => @compileError("bfs: Model.witnessBucket must return an unsigned integer of at most 32 bits (e.g. u32 or ?u32)"),
    };
    const raw = callModelStateFn(RetT, Model, "witnessBucket", state_ptr);
    return switch (@typeInfo(RetT)) {
        .optional => if (raw) |v| @as(u32, v) else null,
        .int => @as(u32, raw),
        else => unreachable,
    };
}

fn validateActionsSlice(comptime Action: type, actions: []const Action, buf: []const Action) void {
    if (@sizeOf(Action) == 0 or actions.len == 0 or buf.len == 0) return;
    const buf_start = @intFromPtr(buf.ptr);
    const buf_end = buf_start + buf.len * @sizeOf(Action);
    const ptr = @intFromPtr(actions.ptr);
    if (ptr >= buf_start and ptr < buf_end) {
        const rem_elems = (buf_end - ptr) / @sizeOf(Action);
        if (actions.len > rem_elems) {
            std.debug.panic(
                "bfs: Model.actions returned {d} actions from scratch buffer with {d} remaining slots (Model.max_actions = {d}); increase `pub const max_actions` on Model",
                .{ actions.len, rem_elems, buf.len },
            );
        }
    }
}

pub fn isStateTerminal(comptime Model: type, state_ptr: *const Model.State) bool {
    if (@hasDecl(Model, "isTerminal")) {
        return callModelStateFn(bool, Model, "isTerminal", state_ptr);
    }
    return false;
}

fn hasProgressMetric(comptime Model: type) bool {
    return @hasDecl(Model, "progressMetric");
}

fn evalProgressMetric(comptime Model: type, state_ptr: *const Model.State) u64 {
    if (comptime hasProgressMetric(Model)) {
        return callModelStateFn(u64, Model, "progressMetric", state_ptr);
    }
    return 0;
}

fn faultPlanForAction(comptime Model: type, action: anytype) env.StepFaultPlan {
    if (@hasDecl(Model, "traceFaultPlan")) {
        return Model.traceFaultPlan(action);
    }
    return .none;
}

/// Checks optional two-state transition invariant `Model.checkTransition(before, after, action) ?[]const u8`.
/// Returns the violated invariant name, or `null` if `Model` does not declare `checkTransition` or it holds.
pub fn checkStateTransition(
    comptime Model: type,
    before_ptr: *const Model.State,
    after_ptr: *const Model.State,
    action: anytype,
) ?[]const u8 {
    if (!@hasDecl(Model, "checkTransition")) return null;
    const func = Model.checkTransition;
    const fn_info = @typeInfo(@TypeOf(func)).@"fn";
    comptime {
        if (fn_info.param_types.len != 3) {
            @compileError("bfs: " ++ @typeName(Model) ++ ".checkTransition must accept 3 parameters (before, after, action)");
        }
    }
    const BeforeT = fn_info.param_types[0] orelse *const Model.State;
    const AfterT = fn_info.param_types[1] orelse *const Model.State;
    const before_arg = if (BeforeT == *const Model.State)
        before_ptr
    else if (BeforeT == Model.State)
        before_ptr.*
    else
        @compileError("bfs: " ++ @typeName(Model) ++ ".checkTransition `before` parameter must be *const State or State");
    const after_arg = if (AfterT == *const Model.State)
        after_ptr
    else if (AfterT == Model.State)
        after_ptr.*
    else
        @compileError("bfs: " ++ @typeName(Model) ++ ".checkTransition `after` parameter must be *const State or State");
    return func(before_arg, after_arg, action);
}

fn applyModelStep(
    comptime Model: type,
    state_ptr: *Model.State,
    action: anytype,
    fault_plan: env.StepFaultPlan,
) bool {
    const fn_info = @typeInfo(@TypeOf(Model.step)).@"fn";
    const RetT = fn_info.return_type.?;
    if (comptime fn_info.param_types.len == 2) {
        return switch (@typeInfo(RetT)) {
            .void => {
                Model.step(state_ptr, action);
                return true;
            },
            .bool => Model.step(state_ptr, action),
            .error_union => {
                Model.step(state_ptr, action) catch return false;
                return true;
            },
            else => @compileError("bfs: Model.step must return void, bool, or !void"),
        };
    } else if (comptime fn_info.param_types.len == 3) {
        const PlanT = fn_info.param_types[2] orelse env.StepFaultPlan;
        const plan_arg = if (PlanT == env.StepFaultPlan)
            fault_plan
        else if (PlanT == *const env.StepFaultPlan)
            &fault_plan
        else
            @compileError("bfs: Model.step 3rd parameter must be env.StepFaultPlan or *const env.StepFaultPlan");
        return switch (@typeInfo(RetT)) {
            .void => {
                Model.step(state_ptr, action, plan_arg);
                return true;
            },
            .bool => Model.step(state_ptr, action, plan_arg),
            .error_union => {
                Model.step(state_ptr, action, plan_arg) catch return false;
                return true;
            },
            else => @compileError("bfs: Model.step must return void, bool, or !void"),
        };
    } else {
        @compileError("bfs: Model.step must accept 2 (state, action) or 3 (state, action, fault_plan) parameters");
    }
}

fn hasCanonicalize(comptime Model: type) bool {
    return @hasDecl(Model, "canonicalize");
}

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

fn validateCanonicalize(comptime Model: type) void {
    if (comptime !hasCanonicalize(Model)) return;
    if (typeContainsMutablePointer(Model.State, &.{})) {
        @compileError("bfs: Model.State cannot contain mutable pointers or slices when Model.canonicalize is declared");
    }
    const func = Model.canonicalize;
    const fn_info = @typeInfo(@TypeOf(func));
    if (fn_info != .@"fn") {
        @compileError("bfs: Model.canonicalize must be a function fn(*State) void");
    }
    if (fn_info.@"fn".param_types.len != 1) {
        @compileError("bfs: Model.canonicalize must take exactly 1 parameter (*State)");
    }
    const ParamT = fn_info.@"fn".param_types[0] orelse {
        @compileError("bfs: Model.canonicalize parameter must be *" ++ @typeName(Model.State));
    };
    if (ParamT != *Model.State) {
        @compileError("bfs: Model.canonicalize parameter must be *" ++ @typeName(Model.State));
    }
    if (fn_info.@"fn".return_type != void) {
        @compileError("bfs: Model.canonicalize must return void");
    }
}

fn canonicalizeState(comptime Model: type, state: Model.State) Model.State {
    if (comptime !hasCanonicalize(Model)) return state;
    var copy = state;
    Model.canonicalize(&copy);
    return copy;
}

fn checkPropertyCanonicalInvariance(
    comptime Model: type,
    concrete_ptr: *const Model.State,
    canon_ptr: *const Model.State,
) ?[]const u8 {
    if (comptime !hasCanonicalize(Model)) return null;
    const count = comptime propertyDeclCount(Model);
    if (comptime count == 0) return null;
    const names = comptime propertyDeclNames(Model);
    inline for (names) |decl_name| {
        if (callModelStateFn(bool, Model, decl_name, concrete_ptr) !=
            callModelStateFn(bool, Model, decl_name, canon_ptr))
        {
            return decl_name;
        }
    }
    return null;
}

/// Exhaustive small-scope Breadth-First Search model checker storing full canonical
/// value states with exact equality on hash collision, `inv_*` safety checking,
/// declared terminal states (`isTerminal`), livelock stutter-step and non-progressing
/// cycle detection (`progressMetric` + `max_stutter_steps`), and unambiguous
/// `.completed` vs. `.budget_exhausted` reporting.
///
/// Terminal states are always kept distinct from non-terminal states during visited
/// deduplication (even if a custom `canonicalView()` projects them to the same value)
/// and never participate in same-progress livelock cycles.
///
/// Optional `Model.canonicalize(*State) void` hook: must only permute or renumber
/// interchangeable identifiers, must preserve `progressMetric`, `isTerminal`,
/// `sometimes_*` / `reachable_*` property predicates, and the transition relation
/// (canonically equal states must agree on all predicates/progress and have
/// equivalent successors), and requires `Model.State` to own its mutable data by
/// value (no mutable pointers or slices). Any state where a `sometimes_*` or
/// `reachable_*` predicate disagrees with its canonicalized representative fails
/// loudly with `.safety_violation` naming that property.
pub fn BfsModelChecker(comptime Model: type, comptime Action: type) type {
    comptime {
        if (!@hasDecl(Model, "State")) {
            @compileError("bfs: Model must declare pub const State");
        }
        if (!hash_mod.isCanonicalType(Model.State)) {
            @compileError("bfs: Model.State must satisfy canonicalHash (no raw pointers or unnormalized slices without canonicalView)");
        }
        validateCanonicalize(Model);
        validatePropertyDecls(Model);
        _ = trace.TraceStep(Action);
    }

    const State = Model.State;
    const Step = trace.TraceStep(Action);
    const Witness = PropertyWitness(Action);
    const CorpusEntry = WitnessEntry(Action);
    const ActionTag = actionTagType(Action);
    const action_tag_count: usize = if (ActionTag) |T| @typeInfo(T).@"enum".field_names.len else 0;
    const property_count = propertyDeclCount(Model);
    const property_names = propertyDeclNames(Model);
    const has_canonicalize = hasCanonicalize(Model);
    const StateContext = BfsStateContext(Model);
    const max_actions_per_state: usize = if (@hasDecl(Model, "max_actions")) Model.max_actions else 64;
    const no_parent: u32 = std.math.maxInt(u32);
    const no_edge: u32 = std.math.maxInt(u32);

    const VisitedKey = struct {
        state: State,
        stutter_run: u32,
        progress: u64,
        is_terminal: bool,
    };

    const VisitedKeyContext = struct {
        pub fn hash(self: @This(), key: VisitedKey) u32 {
            _ = self;
            const base_h = StateContext.hash(.{}, key.state);
            if (key.stutter_run == 0 and key.progress == 0 and !key.is_terminal) return base_h;
            const prog_mix: u32 = @truncate(key.progress ^ (key.progress >> 32));
            const term_mix: u32 = if (key.is_terminal) 0x85eb_ca6b else 0;
            return base_h ^ (key.stutter_run *% 0x9e37_79b1) ^ (prog_mix *% 0xc2b2_ae35) ^ term_mix;
        }

        pub fn eql(self: @This(), a: VisitedKey, b: VisitedKey, b_index: usize) bool {
            _ = self;
            if (a.is_terminal != b.is_terminal or a.stutter_run != b.stutter_run or a.progress != b.progress) return false;
            return StateContext.eql(.{}, a.state, b.state, b_index);
        }
    };

    const ProgressStateKey = struct {
        state: State,
        progress: u64,
    };

    const ProgressStateContext = struct {
        pub fn hash(self: @This(), key: ProgressStateKey) u32 {
            _ = self;
            const base_h = StateContext.hash(.{}, key.state);
            const prog_mix: u32 = @truncate(key.progress ^ (key.progress >> 32));
            return base_h ^ (prog_mix *% 0xc2b2_ae35);
        }

        pub fn eql(self: @This(), a: ProgressStateKey, b: ProgressStateKey, b_index: usize) bool {
            _ = self;
            if (a.progress != b.progress) return false;
            return StateContext.eql(.{}, a.state, b.state, b_index);
        }
    };

    const StateNode = struct {
        parent_idx: u32 = no_parent,
        depth: u32 = 0,
        stutter_run: u32 = 0,
        progress: u64 = 0,
        state_id: u32 = 0,
        via_action: ?Action = null,
        concrete_state: if (has_canonicalize) State else void = if (has_canonicalize) undefined else {},
    };

    const ConcreteStateAccess = struct {
        fn get(visited_keys: []const VisitedKey, nodes: []const StateNode, idx: usize) State {
            if (comptime has_canonicalize) return nodes[idx].concrete_state;
            return visited_keys[idx].state;
        }
    };

    const SameProgressEdge = struct {
        to: u32,
        action: Action,
        next_edge: u32,
    };

    const VisitedMap = std.ArrayHashMapUnmanaged(VisitedKey, StateNode, VisitedKeyContext, true);
    const StateIndexMap = std.ArrayHashMapUnmanaged(ProgressStateKey, u32, ProgressStateContext, true);

    return struct {
        pub const Config = BfsConfig(State);
        pub const Result = BfsResult(State, Action);

        fn buildPathTo(
            allocator: std.mem.Allocator,
            nodes: []const StateNode,
            target_idx: u32,
            trailing_action: ?Action,
        ) error{OutOfMemory}![]Step {
            const base_len: usize = if (target_idx == no_parent) 0 else @intCast(nodes[target_idx].depth);
            const total_len = base_len + @as(usize, if (trailing_action != null) 1 else 0);
            if (total_len == 0) return &.{};

            const out = try allocator.alloc(Step, total_len);
            if (trailing_action) |act| {
                out[total_len - 1] = .{
                    .fault_plan = faultPlanForAction(Model, act),
                    .action = act,
                };
            }

            var cursor_idx: u32 = target_idx;
            var pos: usize = base_len;
            while (pos > 0) {
                pos -= 1;
                const node = nodes[cursor_idx];
                const act = node.via_action.?;
                out[pos] = .{
                    .fault_plan = faultPlanForAction(Model, act),
                    .action = act,
                };
                cursor_idx = node.parent_idx;
            }
            return out;
        }

        fn appendUniqueSameProgressEdge(
            edges: *std.ArrayList(SameProgressEdge),
            first_out_edge: *std.ArrayList(u32),
            edge_seen: *std.AutoHashMapUnmanaged(u64, void),
            allocator: std.mem.Allocator,
            from: u32,
            to: u32,
            action: Action,
        ) error{OutOfMemory}!void {
            const pair_key: u64 = (@as(u64, from) << 32) | @as(u64, to);
            const gop = try edge_seen.getOrPut(allocator, pair_key);
            if (gop.found_existing) return;
            const new_edge_idx: u32 = @intCast(edges.items.len);
            const prev_head = first_out_edge.items[from];
            try edges.append(allocator, .{
                .to = to,
                .action = action,
                .next_edge = prev_head,
            });
            first_out_edge.items[from] = new_edge_idx;
        }

        const CycleTrace = struct {
            steps: []Step,
            final_state: State,
        };

        const CycleOutcome = union(enum) {
            livelock: CycleTrace,
            property_invariance_violation: struct {
                property: []const u8,
                steps: []Step,
                final_state: State,
            },
        };

        /// Searches the same-progress state subgraph for a directed path `start_state_id -> ... -> goal_state_id`.
        /// If found and verified as concrete non-progressing replay, returns an unrolled livelock
        /// counterexample starting at `init`, reaching `start_state_id`, and repeating the cycle
        /// until `max_stutter_steps` consecutive non-progressing steps occur.
        fn findAndUnrollSameProgressCycle(
            allocator: std.mem.Allocator,
            visited_keys: []const VisitedKey,
            states: []const ProgressStateKey,
            state_first_nodes: []const u32,
            nodes: []const StateNode,
            edges: []const SameProgressEdge,
            first_out_edge: []const u32,
            start_state_id: u32,
            goal_state_id: u32,
            closing_action: Action,
            max_stutter_steps: u32,
        ) error{OutOfMemory}!?CycleOutcome {
            const state_count = states.len;
            const prev_state = try allocator.alloc(u32, state_count);
            defer allocator.free(prev_state);
            @memset(prev_state, no_parent);

            const prev_action = try allocator.alloc(?Action, state_count);
            defer allocator.free(prev_action);
            @memset(prev_action, null);

            const seen = try allocator.alloc(bool, state_count);
            defer allocator.free(seen);
            @memset(seen, false);

            var queue: std.ArrayList(u32) = .empty;
            defer queue.deinit(allocator);

            seen[start_state_id] = true;
            try queue.append(allocator, start_state_id);

            var q_head: usize = 0;
            var found = (start_state_id == goal_state_id);
            while (!found and q_head < queue.items.len) : (q_head += 1) {
                const u = queue.items[q_head];
                var edge_idx = first_out_edge[u];
                while (edge_idx != no_edge) : (edge_idx = edges[edge_idx].next_edge) {
                    const e = edges[edge_idx];
                    if (seen[e.to]) continue;
                    seen[e.to] = true;
                    prev_state[e.to] = u;
                    prev_action[e.to] = e.action;
                    if (e.to == goal_state_id) {
                        found = true;
                        break;
                    }
                    try queue.append(allocator, e.to);
                }
            }

            if (!found) return null;

            // Reconstruct cycle actions and target state IDs: start_state_id -> ... -> goal_state_id -> start_state_id
            var cycle_rev: std.ArrayList(Action) = .empty;
            defer cycle_rev.deinit(allocator);
            var cycle_targets_rev: std.ArrayList(u32) = .empty;
            defer cycle_targets_rev.deinit(allocator);

            try cycle_rev.append(allocator, closing_action);
            try cycle_targets_rev.append(allocator, start_state_id);
            var walk: u32 = goal_state_id;
            while (walk != start_state_id) {
                try cycle_rev.append(allocator, prev_action[walk].?);
                try cycle_targets_rev.append(allocator, walk);
                walk = prev_state[walk];
            }

            const cycle_len = cycle_rev.items.len;
            const cycle_steps = try allocator.alloc(Step, cycle_len);
            defer allocator.free(cycle_steps);
            const cycle_target_ids = try allocator.alloc(u32, cycle_len);
            defer allocator.free(cycle_target_ids);
            for (0..cycle_len) |i| {
                const act = cycle_rev.items[cycle_len - 1 - i];
                cycle_steps[i] = .{
                    .fault_plan = faultPlanForAction(Model, act),
                    .action = act,
                };
                cycle_target_ids[i] = cycle_targets_rev.items[cycle_len - 1 - i];
            }

            const start_node_idx = state_first_nodes[start_state_id];
            const prefix = try buildPathTo(allocator, nodes, start_node_idx, null);
            defer if (prefix.len > 0) allocator.free(prefix);

            const existing_stutter: usize = @intCast(nodes[start_node_idx].stutter_run);
            const needed_stutter: usize = @intCast(max_stutter_steps);
            const repeat_steps: usize = if (existing_stutter >= needed_stutter)
                1
            else
                needed_stutter - existing_stutter;

            const total_len = std.math.add(usize, prefix.len, repeat_steps) catch return error.OutOfMemory;
            const out = try allocator.alloc(Step, total_len);
            errdefer allocator.free(out);
            if (prefix.len > 0) {
                @memcpy(out[0..prefix.len], prefix);
            }

            var final_state = ConcreteStateAccess.get(visited_keys, nodes, start_node_idx);
            const expected_progress = states[start_state_id].progress;
            var i: usize = 0;
            while (i < repeat_steps) : (i += 1) {
                if (isStateTerminal(Model, &final_state)) {
                    allocator.free(out);
                    return null;
                }
                const step_entry = cycle_steps[i % cycle_len];
                const target_canon = states[cycle_target_ids[i % cycle_len]].state;
                const before_state = final_state;

                var direct_next = before_state;
                const direct_step_ok = applyModelStep(Model, &direct_next, step_entry.action, step_entry.fault_plan) and
                    checkStateInvariants(Model, &direct_next) == null and
                    checkStateTransition(Model, &before_state, &direct_next, step_entry.action) == null;
                if (direct_step_ok) {
                    const direct_canon = canonicalizeState(Model, direct_next);
                    if (evalProgressMetric(Model, &direct_next) == expected_progress and
                        (!has_canonicalize or StateContext.eql(.{}, direct_canon, target_canon, 0)))
                    {
                        if (checkPropertyCanonicalInvariance(Model, &direct_next, &direct_canon)) |prop_name| {
                            const viol_len = prefix.len + i + 1;
                            const viol_steps = try allocator.alloc(Step, viol_len);
                            @memcpy(viol_steps[0 .. viol_len - 1], out[0 .. viol_len - 1]);
                            viol_steps[viol_len - 1] = step_entry;
                            allocator.free(out);
                            return .{
                                .property_invariance_violation = .{
                                    .property = prop_name,
                                    .steps = viol_steps,
                                    .final_state = direct_next,
                                },
                            };
                        }
                        out[prefix.len + i] = step_entry;
                        final_state = direct_next;
                        continue;
                    }
                }

                if (comptime has_canonicalize) {
                    var actions_buf: [max_actions_per_state]Action = undefined;
                    const candidates = Model.actions(&before_state, &actions_buf);
                    validateActionsSlice(Action, candidates, &actions_buf);
                    var lifted = false;
                    for (candidates) |cand_act| {
                        const cand_plan = faultPlanForAction(Model, cand_act);
                        var cand_next = before_state;
                        if (!applyModelStep(Model, &cand_next, cand_act, cand_plan)) continue;
                        if (checkStateInvariants(Model, &cand_next) != null) continue;
                        if (checkStateTransition(Model, &before_state, &cand_next, cand_act) != null) continue;
                        const cand_canon = canonicalizeState(Model, cand_next);
                        if (evalProgressMetric(Model, &cand_next) != expected_progress) continue;
                        if (!StateContext.eql(.{}, cand_canon, target_canon, 0)) continue;
                        if (checkPropertyCanonicalInvariance(Model, &cand_next, &cand_canon)) |prop_name| {
                            const viol_len = prefix.len + i + 1;
                            const viol_steps = try allocator.alloc(Step, viol_len);
                            @memcpy(viol_steps[0 .. viol_len - 1], out[0 .. viol_len - 1]);
                            viol_steps[viol_len - 1] = .{
                                .fault_plan = cand_plan,
                                .action = cand_act,
                            };
                            allocator.free(out);
                            return .{
                                .property_invariance_violation = .{
                                    .property = prop_name,
                                    .steps = viol_steps,
                                    .final_state = cand_next,
                                },
                            };
                        }
                        out[prefix.len + i] = .{
                            .fault_plan = cand_plan,
                            .action = cand_act,
                        };
                        final_state = cand_next;
                        lifted = true;
                        break;
                    }
                    if (lifted) continue;
                }

                allocator.free(out);
                return null;
            }

            return .{
                .livelock = .{
                    .steps = out,
                    .final_state = final_state,
                },
            };
        }

        fn initWitnesses(allocator: std.mem.Allocator) error{OutOfMemory}![]Witness {
            if (comptime property_count == 0) return &.{};
            const out = try allocator.alloc(Witness, property_count);
            inline for (property_names, 0..) |name, idx| {
                out[idx] = .{ .name = name };
            }
            return out;
        }

        fn freeWitnesses(allocator: std.mem.Allocator, witnesses: []Witness) void {
            if (witnesses.len == 0) return;
            for (witnesses) |*w| {
                if (w.steps.len > 0) {
                    allocator.free(w.steps);
                    w.steps = &.{};
                }
            }
            allocator.free(witnesses);
        }

        fn freeCorpusList(allocator: std.mem.Allocator, corpus: *std.ArrayList(CorpusEntry)) void {
            for (corpus.items) |*e| {
                if (e.steps.len > 0) {
                    allocator.free(e.steps);
                    e.steps = &.{};
                }
            }
            corpus.deinit(allocator);
        }

        fn actionTagIndexAndName(action: Action) struct { idx: usize, name: []const u8 } {
            const TagT = ActionTag.?;
            const names = @typeInfo(TagT).@"enum".field_names;
            const tag: TagT = switch (@typeInfo(Action)) {
                .@"enum" => action,
                .@"union" => std.meta.activeTag(action),
                else => unreachable,
            };
            inline for (names, 0..) |name, idx| {
                if (tag == @field(TagT, name)) return .{ .idx = idx, .name = name };
            }
            unreachable;
        }

        fn appendCorpusWitness(
            allocator: std.mem.Allocator,
            corpus: *std.ArrayList(CorpusEntry),
            kind: WitnessKind,
            label: []const u8,
            bucket_id: ?u32,
            nodes: []const StateNode,
            parent_idx: u32,
            via_action: ?Action,
        ) error{OutOfMemory}!void {
            const steps = try buildPathTo(allocator, nodes, parent_idx, via_action);
            errdefer if (steps.len > 0) allocator.free(steps);
            try corpus.append(allocator, .{
                .kind = kind,
                .label = label,
                .bucket_id = bucket_id,
                .steps = steps,
            });
        }

        fn finalizeCorpus(
            allocator: std.mem.Allocator,
            corpus: *std.ArrayList(CorpusEntry),
            enabled: bool,
            custom_initial_state: bool,
        ) error{OutOfMemory}![]CorpusEntry {
            if (!enabled) return &.{};
            if (custom_initial_state) {
                for (corpus.items) |*entry| {
                    entry.from_custom_initial_state = true;
                }
            }
            return try corpus.toOwnedSlice(allocator);
        }

        fn firstUnreachedProperty(witnesses: []const Witness) ?[]const u8 {
            for (witnesses) |w| {
                if (!w.reached) return w.name;
            }
            return null;
        }

        fn evaluateProperties(
            allocator: std.mem.Allocator,
            witnesses: []Witness,
            properties_reached: *usize,
            corpus: *std.ArrayList(CorpusEntry),
            nodes: []const StateNode,
            state_ptr: *const State,
            depth: u32,
            parent_idx: u32,
            via_action: ?Action,
            record_witnesses: bool,
            record_corpus: bool,
        ) error{OutOfMemory}!void {
            if (comptime property_count == 0) return;
            inline for (property_names, 0..) |decl_name, idx| {
                if (callModelStateFn(bool, Model, decl_name, state_ptr)) {
                    if (!witnesses[idx].reached) {
                        const steps: []Step = if (record_witnesses and depth > 0)
                            try buildPathTo(allocator, nodes, parent_idx, via_action)
                        else
                            &.{};
                        errdefer if (steps.len > 0) allocator.free(steps);
                        if (record_corpus) {
                            const corpus_steps: []Step = if (depth == 0)
                                &.{}
                            else if (steps.len > 0)
                                try allocator.dupe(Step, steps)
                            else
                                try buildPathTo(allocator, nodes, parent_idx, via_action);
                            errdefer if (corpus_steps.len > 0) allocator.free(corpus_steps);
                            try corpus.append(allocator, .{
                                .kind = .property,
                                .label = decl_name,
                                .steps = corpus_steps,
                            });
                        }
                        witnesses[idx].reached = true;
                        witnesses[idx].witness_depth = depth;
                        witnesses[idx].steps = steps;
                        properties_reached.* += 1;
                    }
                    witnesses[idx].hit_count += 1;
                }
            }
        }

        pub fn check(allocator: std.mem.Allocator, config: Config) error{OutOfMemory}!Result {
            const witnesses = try initWitnesses(allocator);
            errdefer freeWitnesses(allocator, witnesses);
            var properties_reached: usize = 0;

            if (config.max_states == 0) {
                const zero_unreached = firstUnreachedProperty(witnesses);
                const zero_status: BfsStatus = if (config.min_depth_reached > 0)
                    .insufficient_coverage
                else if (zero_unreached != null)
                    .unsatisfied_property
                else
                    .budget_exhausted;
                return .{
                    .status = zero_status,
                    .explored_states = 0,
                    .explored_transitions = 0,
                    .max_depth_reached = 0,
                    .properties_total = property_count,
                    .properties_reached = 0,
                    .unreached_property = zero_unreached,
                    .property_witnesses = witnesses,
                };
            }

            const init_state: State = config.initial_state orelse Model.init();
            var invariants_checked: usize = if (comptime hasStateInvariants(Model)) 1 else 0;
            if (checkStateInvariants(Model, &init_state)) |inv_name| {
                return .{
                    .status = .safety_violation,
                    .explored_states = 1,
                    .explored_transitions = 0,
                    .max_depth_reached = 0,
                    .invariants_checked = invariants_checked,
                    .failed_invariant = inv_name,
                    .failing_state = init_state,
                    .counterexample = &.{},
                    .properties_total = property_count,
                    .properties_reached = 0,
                    .unreached_property = firstUnreachedProperty(witnesses),
                    .property_witnesses = witnesses,
                };
            }

            const init_canon = canonicalizeState(Model, init_state);
            if (checkPropertyCanonicalInvariance(Model, &init_state, &init_canon)) |prop_name| {
                return .{
                    .status = .safety_violation,
                    .explored_states = 1,
                    .explored_transitions = 0,
                    .max_depth_reached = 0,
                    .invariants_checked = invariants_checked,
                    .failed_invariant = prop_name,
                    .failing_state = init_state,
                    .counterexample = &.{},
                    .properties_total = property_count,
                    .properties_reached = 0,
                    .unreached_property = firstUnreachedProperty(witnesses),
                    .property_witnesses = witnesses,
                };
            }

            var corpus: std.ArrayList(CorpusEntry) = .empty;
            defer freeCorpusList(allocator, &corpus);

            try evaluateProperties(
                allocator,
                witnesses,
                &properties_reached,
                &corpus,
                &.{},
                &init_state,
                0,
                no_parent,
                null,
                config.record_property_witnesses,
                config.record_witness_corpus,
            );

            const stutter_enabled = (comptime hasProgressMetric(Model)) and (config.max_stutter_steps > 0);

            var visited: VisitedMap = .empty;
            defer visited.deinit(allocator);

            var state_first_node: StateIndexMap = .empty;
            defer state_first_node.deinit(allocator);

            var same_progress_edges: std.ArrayList(SameProgressEdge) = .empty;
            defer same_progress_edges.deinit(allocator);

            var first_out_edge: std.ArrayList(u32) = .empty;
            defer first_out_edge.deinit(allocator);

            var same_progress_edge_seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
            defer same_progress_edge_seen.deinit(allocator);

            var seen_accept: [action_tag_count]bool = @splat(false);
            var seen_reject: [action_tag_count]bool = @splat(false);
            var seen_terminal: bool = false;
            var seen_buckets: std.AutoHashMapUnmanaged(u32, void) = .empty;
            defer seen_buckets.deinit(allocator);

            const init_is_terminal = isStateTerminal(Model, &init_state);
            if (config.record_witness_corpus) {
                if (init_is_terminal and !seen_terminal) {
                    seen_terminal = true;
                    try corpus.append(allocator, .{ .kind = .terminal, .label = "terminal", .steps = &.{} });
                }
                if (evalWitnessBucket(Model, &init_state)) |bid| {
                    if (seen_buckets.count() < config.max_witness_buckets) {
                        const gop = try seen_buckets.getOrPut(allocator, bid);
                        if (!gop.found_existing) {
                            try corpus.append(allocator, .{ .kind = .bucket, .label = "bucket", .bucket_id = bid, .steps = &.{} });
                        }
                    }
                }
            }
            const init_progress = evalProgressMetric(Model, &init_state);
            try visited.putContext(
                allocator,
                .{
                    .state = init_canon,
                    .stutter_run = 0,
                    .progress = if (stutter_enabled) init_progress else 0,
                    .is_terminal = init_is_terminal,
                },
                .{
                    .parent_idx = no_parent,
                    .depth = 0,
                    .stutter_run = 0,
                    .progress = init_progress,
                    .state_id = 0,
                    .via_action = null,
                    .concrete_state = if (comptime has_canonicalize) init_state else {},
                },
                .{},
            );
            if (stutter_enabled and !init_is_terminal) {
                try state_first_node.putContext(allocator, .{ .state = init_canon, .progress = init_progress }, 0, .{});
                try first_out_edge.append(allocator, no_edge);
            }

            var queue_head: usize = 0;
            var explored_transitions: usize = 0;
            var transitions_rejected: usize = 0;
            var action_coverage: ActionCoverage(Action) = .{};
            var max_depth_reached: u32 = 0;
            var had_unexplored_successor = false;

            while (queue_head < visited.count()) : (queue_head += 1) {
                const curr_idx: u32 = @intCast(queue_head);
                const curr_state = ConcreteStateAccess.get(visited.keys(), visited.values(), queue_head);
                const curr_meta = visited.values()[queue_head];

                if (curr_meta.depth > max_depth_reached) {
                    max_depth_reached = curr_meta.depth;
                }

                if (isStateTerminal(Model, &curr_state)) {
                    continue;
                }

                var actions_buf: [max_actions_per_state]Action = undefined;
                const candidate_actions = Model.actions(&curr_state, &actions_buf);
                validateActionsSlice(Action, candidate_actions, &actions_buf);

                var accepted_for_state: usize = 0;
                for (candidate_actions) |action| {
                    var next_state = curr_state;
                    if (!applyModelStep(Model, &next_state, action, faultPlanForAction(Model, action))) {
                        transitions_rejected += 1;
                        if (comptime ActionTag != null) {
                            if (config.record_witness_corpus) {
                                const info = actionTagIndexAndName(action);
                                if (!seen_reject[info.idx]) {
                                    seen_reject[info.idx] = true;
                                    try appendCorpusWitness(
                                        allocator,
                                        &corpus,
                                        .action_rejected,
                                        info.name,
                                        null,
                                        visited.values(),
                                        curr_idx,
                                        action,
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    accepted_for_state += 1;
                    explored_transitions += 1;
                    action_coverage.record(action);
                    if (comptime hasStateInvariants(Model) or hasTransitionInvariant(Model)) invariants_checked += 1;

                    const violated_inv = checkStateInvariants(Model, &next_state) orelse
                        checkStateTransition(Model, &curr_state, &next_state, action);
                    if (violated_inv) |inv_name| {
                        const trace_steps = try buildPathTo(allocator, visited.values(), curr_idx, action);
                        errdefer if (trace_steps.len > 0) allocator.free(trace_steps);
                        const owned_corpus = try finalizeCorpus(allocator, &corpus, config.record_witness_corpus, config.initial_state != null);
                        return .{
                            .status = .safety_violation,
                            .explored_states = visited.count(),
                            .explored_transitions = explored_transitions,
                            .max_depth_reached = max_depth_reached,
                            .invariants_checked = invariants_checked,
                            .transitions_rejected = transitions_rejected,
                            .action_coverage = action_coverage,
                            .failed_invariant = inv_name,
                            .failing_state = next_state,
                            .counterexample = trace_steps,
                            .properties_total = property_count,
                            .properties_reached = properties_reached,
                            .unreached_property = firstUnreachedProperty(witnesses),
                            .property_witnesses = witnesses,
                            .witness_corpus = owned_corpus,
                        };
                    }

                    const next_canon = canonicalizeState(Model, next_state);
                    if (checkPropertyCanonicalInvariance(Model, &next_state, &next_canon)) |prop_name| {
                        const trace_steps = try buildPathTo(allocator, visited.values(), curr_idx, action);
                        errdefer if (trace_steps.len > 0) allocator.free(trace_steps);
                        const owned_corpus = try finalizeCorpus(allocator, &corpus, config.record_witness_corpus, config.initial_state != null);
                        return .{
                            .status = .safety_violation,
                            .explored_states = visited.count(),
                            .explored_transitions = explored_transitions,
                            .max_depth_reached = max_depth_reached,
                            .invariants_checked = invariants_checked,
                            .transitions_rejected = transitions_rejected,
                            .action_coverage = action_coverage,
                            .failed_invariant = prop_name,
                            .failing_state = next_state,
                            .counterexample = trace_steps,
                            .properties_total = property_count,
                            .properties_reached = properties_reached,
                            .unreached_property = firstUnreachedProperty(witnesses),
                            .property_witnesses = witnesses,
                            .witness_corpus = owned_corpus,
                        };
                    }

                    if (comptime ActionTag != null) {
                        if (config.record_witness_corpus) {
                            const info = actionTagIndexAndName(action);
                            if (!seen_accept[info.idx]) {
                                seen_accept[info.idx] = true;
                                try appendCorpusWitness(
                                    allocator,
                                    &corpus,
                                    .action_accepted,
                                    info.name,
                                    null,
                                    visited.values(),
                                    curr_idx,
                                    action,
                                );
                            }
                        }
                    }

                    const next_progress = evalProgressMetric(Model, &next_state);
                    const same_progress = (comptime hasProgressMetric(Model)) and (next_progress == curr_meta.progress);
                    const next_stutter: u32 = if (same_progress) curr_meta.stutter_run +| 1 else 0;

                    if (stutter_enabled and next_stutter >= config.max_stutter_steps) {
                        const trace_steps = try buildPathTo(allocator, visited.values(), curr_idx, action);
                        errdefer if (trace_steps.len > 0) allocator.free(trace_steps);
                        const owned_corpus = try finalizeCorpus(allocator, &corpus, config.record_witness_corpus, config.initial_state != null);
                        return .{
                            .status = .livelock,
                            .explored_states = visited.count(),
                            .explored_transitions = explored_transitions,
                            .max_depth_reached = max_depth_reached,
                            .invariants_checked = invariants_checked,
                            .transitions_rejected = transitions_rejected,
                            .action_coverage = action_coverage,
                            .failing_state = next_state,
                            .counterexample = trace_steps,
                            .properties_total = property_count,
                            .properties_reached = properties_reached,
                            .unreached_property = firstUnreachedProperty(witnesses),
                            .property_witnesses = witnesses,
                            .witness_corpus = owned_corpus,
                        };
                    }

                    const next_is_terminal = isStateTerminal(Model, &next_state);
                    const next_progress_key = ProgressStateKey{
                        .state = next_canon,
                        .progress = next_progress,
                    };
                    if (stutter_enabled and same_progress and !next_is_terminal) {
                        if (state_first_node.getIndexContext(next_progress_key, .{})) |existing_state_idx| {
                            const target_state_id: u32 = @intCast(existing_state_idx);
                            if (try findAndUnrollSameProgressCycle(
                                allocator,
                                visited.keys(),
                                state_first_node.keys(),
                                state_first_node.values(),
                                visited.values(),
                                same_progress_edges.items,
                                first_out_edge.items,
                                target_state_id,
                                curr_meta.state_id,
                                action,
                                config.max_stutter_steps,
                            )) |outcome| {
                                switch (outcome) {
                                    .livelock => |cycle| {
                                        errdefer if (cycle.steps.len > 0) allocator.free(cycle.steps);
                                        const owned_corpus = try finalizeCorpus(allocator, &corpus, config.record_witness_corpus, config.initial_state != null);
                                        return .{
                                            .status = .livelock,
                                            .explored_states = visited.count(),
                                            .explored_transitions = explored_transitions,
                                            .max_depth_reached = max_depth_reached,
                                            .invariants_checked = invariants_checked,
                                            .transitions_rejected = transitions_rejected,
                                            .action_coverage = action_coverage,
                                            .failing_state = cycle.final_state,
                                            .counterexample = cycle.steps,
                                            .properties_total = property_count,
                                            .properties_reached = properties_reached,
                                            .unreached_property = firstUnreachedProperty(witnesses),
                                            .property_witnesses = witnesses,
                                            .witness_corpus = owned_corpus,
                                        };
                                    },
                                    .property_invariance_violation => |viol| {
                                        errdefer if (viol.steps.len > 0) allocator.free(viol.steps);
                                        const owned_corpus = try finalizeCorpus(allocator, &corpus, config.record_witness_corpus, config.initial_state != null);
                                        return .{
                                            .status = .safety_violation,
                                            .explored_states = visited.count(),
                                            .explored_transitions = explored_transitions,
                                            .max_depth_reached = max_depth_reached,
                                            .invariants_checked = invariants_checked,
                                            .transitions_rejected = transitions_rejected,
                                            .action_coverage = action_coverage,
                                            .failed_invariant = viol.property,
                                            .failing_state = viol.final_state,
                                            .counterexample = viol.steps,
                                            .properties_total = property_count,
                                            .properties_reached = properties_reached,
                                            .unreached_property = firstUnreachedProperty(witnesses),
                                            .property_witnesses = witnesses,
                                            .witness_corpus = owned_corpus,
                                        };
                                    },
                                }
                            }
                            try appendUniqueSameProgressEdge(
                                &same_progress_edges,
                                &first_out_edge,
                                &same_progress_edge_seen,
                                allocator,
                                curr_meta.state_id,
                                target_state_id,
                                action,
                            );
                        }
                    }

                    const next_key = VisitedKey{
                        .state = next_canon,
                        .stutter_run = if (stutter_enabled and !next_is_terminal) next_stutter else 0,
                        .progress = if (stutter_enabled and !next_is_terminal) next_progress else 0,
                        .is_terminal = next_is_terminal,
                    };

                    const already_visited = visited.getIndexContext(next_key, .{}) != null;
                    if (config.record_witness_corpus and
                        curr_meta.depth < config.max_depth and
                        (already_visited or visited.count() < config.max_states))
                    {
                        if (evalWitnessBucket(Model, &next_state)) |bid| {
                            if (seen_buckets.count() < config.max_witness_buckets) {
                                const gop = try seen_buckets.getOrPut(allocator, bid);
                                if (!gop.found_existing) {
                                    try appendCorpusWitness(
                                        allocator,
                                        &corpus,
                                        .bucket,
                                        "bucket",
                                        bid,
                                        visited.values(),
                                        curr_idx,
                                        action,
                                    );
                                }
                            }
                        }
                    }

                    if (already_visited) {
                        continue;
                    }

                    if (curr_meta.depth >= config.max_depth or visited.count() >= config.max_states) {
                        had_unexplored_successor = true;
                        continue;
                    }

                    const next_depth = curr_meta.depth + 1;
                    if (next_depth > max_depth_reached) {
                        max_depth_reached = next_depth;
                    }

                    try evaluateProperties(
                        allocator,
                        witnesses,
                        &properties_reached,
                        &corpus,
                        visited.values(),
                        &next_state,
                        next_depth,
                        curr_idx,
                        action,
                        config.record_property_witnesses,
                        config.record_witness_corpus,
                    );
                    if (config.record_witness_corpus) {
                        if (next_is_terminal and !seen_terminal) {
                            seen_terminal = true;
                            try appendCorpusWitness(
                                allocator,
                                &corpus,
                                .terminal,
                                "terminal",
                                null,
                                visited.values(),
                                curr_idx,
                                action,
                            );
                        }
                    }

                    const new_idx: u32 = @intCast(visited.count());
                    var next_state_id: u32 = 0;
                    if (stutter_enabled and !next_is_terminal) {
                        const gop = try state_first_node.getOrPutContext(allocator, next_progress_key, .{});
                        if (!gop.found_existing) {
                            gop.value_ptr.* = new_idx;
                            try first_out_edge.append(allocator, no_edge);
                        }
                        next_state_id = @intCast(gop.index);
                        if (same_progress and !gop.found_existing) {
                            try appendUniqueSameProgressEdge(
                                &same_progress_edges,
                                &first_out_edge,
                                &same_progress_edge_seen,
                                allocator,
                                curr_meta.state_id,
                                next_state_id,
                                action,
                            );
                        }
                    }

                    try visited.putNoClobberContext(
                        allocator,
                        next_key,
                        .{
                            .parent_idx = curr_idx,
                            .depth = next_depth,
                            .stutter_run = next_stutter,
                            .progress = next_progress,
                            .state_id = next_state_id,
                            .via_action = action,
                            .concrete_state = if (comptime has_canonicalize) next_state else {},
                        },
                        .{},
                    );
                }

                if (accepted_for_state == 0 and !isStateTerminal(Model, &curr_state)) {
                    const trace_steps = try buildPathTo(allocator, visited.values(), curr_idx, null);
                    errdefer if (trace_steps.len > 0) allocator.free(trace_steps);
                    const owned_corpus = try finalizeCorpus(allocator, &corpus, config.record_witness_corpus, config.initial_state != null);
                    return .{
                        .status = .deadlock,
                        .explored_states = visited.count(),
                        .explored_transitions = explored_transitions,
                        .max_depth_reached = max_depth_reached,
                        .invariants_checked = invariants_checked,
                        .transitions_rejected = transitions_rejected,
                        .action_coverage = action_coverage,
                        .failing_state = curr_state,
                        .counterexample = trace_steps,
                        .properties_total = property_count,
                        .properties_reached = properties_reached,
                        .unreached_property = firstUnreachedProperty(witnesses),
                        .property_witnesses = witnesses,
                        .witness_corpus = owned_corpus,
                    };
                }
            }

            const unreached = firstUnreachedProperty(witnesses);
            const final_status: BfsStatus = if (had_unexplored_successor and max_depth_reached < config.min_depth_reached)
                .insufficient_coverage
            else if (unreached != null)
                .unsatisfied_property
            else if (had_unexplored_successor)
                .budget_exhausted
            else
                .completed;

            const owned_corpus = try finalizeCorpus(
                allocator,
                &corpus,
                config.record_witness_corpus,
                config.initial_state != null,
            );

            return .{
                .status = final_status,
                .explored_states = visited.count(),
                .explored_transitions = explored_transitions,
                .max_depth_reached = max_depth_reached,
                .invariants_checked = invariants_checked,
                .transitions_rejected = transitions_rejected,
                .action_coverage = action_coverage,
                .properties_total = property_count,
                .properties_reached = properties_reached,
                .unreached_property = unreached,
                .property_witnesses = witnesses,
                .witness_corpus = owned_corpus,
            };
        }
    };
}

/// Convenience wrapper around `BfsModelChecker(Model, Model.Action)` for models
/// that declare `pub const Action`.
pub fn BfsModelCheckerFor(comptime Model: type) type {
    if (!@hasDecl(Model, "Action")) {
        @compileError("bfs: BfsModelCheckerFor requires Model to declare `pub const Action`");
    }
    return BfsModelChecker(Model, Model.Action);
}

fn modelActionType(comptime Model: type) type {
    if (!@hasDecl(Model, "Action")) {
        @compileError("bfs: Model must declare `pub const Action`");
    }
    return Model.Action;
}

/// Convenience wrapper around `replayTrace(Model, Model.Action, ...)` for models
/// that declare `pub const Action`.
pub fn replayTraceFor(
    comptime Model: type,
    steps: []const trace.TraceStep(modelActionType(Model)),
    config: BfsConfig(Model.State),
) ReplayResult(Model.State) {
    return replayTrace(Model, modelActionType(Model), steps, config);
}

/// Replays a sequence of `TraceStep(Action)` steps against `Model` from its initial state,
/// verifying accepted transitions, terminal boundaries, safety invariants (`inv_*`),
/// livelock stutter bounds (`max_stutter_steps`), and post-trace deadlock status.
pub fn replayTrace(
    comptime Model: type,
    comptime Action: type,
    steps: []const trace.TraceStep(Action),
    config: BfsConfig(Model.State),
) ReplayResult(Model.State) {
    const State = Model.State;
    const max_actions_per_state: usize = if (@hasDecl(Model, "max_actions")) Model.max_actions else 64;

    var state: State = config.initial_state orelse Model.init();
    if (checkStateInvariants(Model, &state)) |inv_name| {
        return .{
            .status = .safety_violation,
            .failed_invariant = inv_name,
            .failed_step_index = null,
            .final_state = state,
        };
    }
    const init_canon = canonicalizeState(Model, state);
    if (checkPropertyCanonicalInvariance(Model, &state, &init_canon)) |prop_name| {
        return .{
            .status = .safety_violation,
            .failed_invariant = prop_name,
            .failed_step_index = null,
            .final_state = state,
        };
    }

    var curr_progress = evalProgressMetric(Model, &state);
    var stutter_run: u32 = 0;

    for (steps, 0..) |step, idx| {
        if (isStateTerminal(Model, &state)) {
            return .{
                .status = .rejected_step,
                .failed_step_index = idx,
                .final_state = state,
            };
        }
        var next_state = state;
        if (!applyModelStep(Model, &next_state, step.action, step.fault_plan)) {
            return .{
                .status = .rejected_step,
                .failed_step_index = idx,
                .final_state = state,
            };
        }

        const violated_inv = checkStateInvariants(Model, &next_state) orelse
            checkStateTransition(Model, &state, &next_state, step.action);
        state = next_state;

        if (violated_inv) |inv_name| {
            return .{
                .status = .safety_violation,
                .failed_invariant = inv_name,
                .failed_step_index = idx,
                .final_state = state,
            };
        }
        const next_canon = canonicalizeState(Model, state);
        if (checkPropertyCanonicalInvariance(Model, &state, &next_canon)) |prop_name| {
            return .{
                .status = .safety_violation,
                .failed_invariant = prop_name,
                .failed_step_index = idx,
                .final_state = state,
            };
        }

        if (comptime hasProgressMetric(Model)) {
            const next_progress = evalProgressMetric(Model, &state);
            if (next_progress == curr_progress) {
                stutter_run +|= 1;
            } else {
                stutter_run = 0;
                curr_progress = next_progress;
            }
            if (config.max_stutter_steps > 0 and stutter_run >= config.max_stutter_steps) {
                return .{
                    .status = .livelock,
                    .failed_step_index = idx,
                    .final_state = state,
                };
            }
        }
    }

    if (!isStateTerminal(Model, &state)) {
        var actions_buf: [max_actions_per_state]Action = undefined;
        const candidate_actions = Model.actions(&state, &actions_buf);
        validateActionsSlice(Action, candidate_actions, &actions_buf);
        var enabled_count: usize = 0;
        for (candidate_actions) |act| {
            var probe = state;
            if (applyModelStep(Model, &probe, act, faultPlanForAction(Model, act))) {
                enabled_count += 1;
            }
        }
        if (enabled_count == 0) {
            return .{
                .status = .deadlock,
                .failed_step_index = steps.len,
                .final_state = state,
            };
        }
    }

    return .{
        .status = .completed,
        .final_state = state,
    };
}

test "BfsModelChecker Exit Gate 1: forced hash collision verifies exact state equality prevents silent skips" {
    const Action = enum(u8) { choose_left = 0, choose_right = 1, trigger_right_bug = 2 };

    const ForcedCollisionModel = struct {
        pub const State = struct {
            branch: u8 = 0, // 0 = root, 1 = left, 2 = right (collides with left), 3 = bug
        };

        // Force every state to return the exact same 32-bit hash bucket.
        pub fn hashOverride(_: *const State) u32 {
            return 0x0bad_c0de;
        }

        pub fn init() State {
            return .{ .branch = 0 };
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.branch) {
                0 => {
                    out[0] = .choose_left;
                    out[1] = .choose_right;
                    return out[0..2];
                },
                1 => {
                    out[0] = .choose_left;
                    return out[0..1];
                },
                2 => {
                    out[0] = .trigger_right_bug;
                    return out[0..1];
                },
                else => return out[0..0],
            }
        }

        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .choose_left => state.branch = 1,
                .choose_right => state.branch = 2,
                .trigger_right_bug => if (state.branch == 2) {
                    state.branch = 3;
                },
            }
        }

        pub fn inv_no_right_bug(state: *const State) bool {
            return state.branch != 3;
        }
    };

    const Checker = BfsModelChecker(ForcedCollisionModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 64,
        .max_depth = 8,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.safety_violation, res.status);
    try std.testing.expectEqualStrings("inv_no_right_bug", res.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 2), res.counterexample.len);
    try std.testing.expectEqual(Action.choose_right, res.counterexample[0].action);
    try std.testing.expectEqual(Action.trigger_right_bug, res.counterexample[1].action);
}

test "BfsModelChecker Exit Gate 2: depth and state cutoffs with unexplored successor report budget_exhausted" {
    const Action = enum(u8) { inc = 0 };

    const ChainModel = struct {
        pub const State = struct {
            count: u32 = 0,
        };

        pub fn init() State {
            return .{ .count = 0 };
        }

        pub fn isTerminal(state: *const State) bool {
            return state.count >= 5;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.count >= 5) return out[0..0];
            out[0] = .inc;
            return out[0..1];
        }

        pub fn step(state: *State, action: Action) void {
            switch (action) {
                .inc => state.count += 1,
            }
        }
    };

    const Checker = BfsModelChecker(ChainModel, Action);

    var depth_cut = try Checker.check(std.testing.allocator, .{
        .max_states = 64,
        .max_depth = 3,
    });
    defer depth_cut.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, depth_cut.status);
    try std.testing.expectEqual(@as(usize, 4), depth_cut.explored_states);
    try std.testing.expectEqual(@as(u32, 3), depth_cut.max_depth_reached);

    var state_cut = try Checker.check(std.testing.allocator, .{
        .max_states = 3,
        .max_depth = 16,
    });
    defer state_cut.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, state_cut.status);
    try std.testing.expectEqual(@as(usize, 3), state_cut.explored_states);

    var full = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 5,
    });
    defer full.deinit(std.testing.allocator);
    try std.testing.expectEqual(BfsStatus.completed, full.status);
    try std.testing.expectEqual(@as(usize, 6), full.explored_states);

    // Replay of 5 steps completes at count=5; a 6th step past terminal must be rejected at index 5
    const five_steps: [5]trace.TraceStep(Action) = @splat(.{ .action = .inc });
    const replay_five = replayTrace(ChainModel, Action, &five_steps, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay_five.status);
    try std.testing.expectEqual(@as(u32, 5), replay_five.final_state.count);

    const six_steps: [6]trace.TraceStep(Action) = @splat(.{ .action = .inc });
    const replay_six = replayTrace(ChainModel, Action, &six_steps, .{});
    try std.testing.expectEqual(BfsStatus.rejected_step, replay_six.status);
    try std.testing.expectEqual(@as(?usize, 5), replay_six.failed_step_index);
    try std.testing.expectEqual(@as(u32, 5), replay_six.final_state.count);
}

test "BfsModelChecker Exit Gate 3: valid terminal state does not trigger false deadlock" {
    const Action = enum(u8) { start = 0, finish = 1 };

    const TerminalWorkflowModel = struct {
        pub const State = enum(u8) {
            idle = 0,
            running = 1,
            done = 2,
        };

        pub fn init() State {
            return .idle;
        }

        pub fn isTerminal(state: *const State) bool {
            return state.* == .done;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.*) {
                .idle => {
                    out[0] = .start;
                    return out[0..1];
                },
                .running => {
                    out[0] = .finish;
                    return out[0..1];
                },
                .done => return out[0..0],
            }
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .start => {
                    if (state.* != .idle) return false;
                    state.* = .running;
                    return true;
                },
                .finish => {
                    if (state.* != .running) return false;
                    state.* = .done;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(TerminalWorkflowModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expectEqual(@as(usize, 3), res.explored_states);

    // Rejected action in replayTrace must report .rejected_step rather than continuing silently.
    const bad_steps = [_]trace.TraceStep(Action){
        .{ .action = .finish },
    };
    const bad_replay = replayTrace(TerminalWorkflowModel, Action, &bad_steps, .{});
    try std.testing.expectEqual(BfsStatus.rejected_step, bad_replay.status);
    try std.testing.expectEqual(@as(?usize, 0), bad_replay.failed_step_index);
}

test "BfsModelChecker detects cross-branch non-progressing livelock cycle and matches replay final_state" {
    const Action = enum(u8) { go_a = 0, go_b = 1, bounce_to_b = 2, bounce_to_a = 3 };

    const SiblingCycleModel = struct {
        pub const State = enum(u8) {
            start = 0,
            branch_a = 1,
            branch_b = 2,
        };

        pub fn init() State {
            return .start;
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.* == .start) 0 else 1;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.*) {
                .start => {
                    out[0] = .go_a;
                    out[1] = .go_b;
                    return out[0..2];
                },
                .branch_a => {
                    out[0] = .bounce_to_b;
                    return out[0..1];
                },
                .branch_b => {
                    out[0] = .bounce_to_a;
                    return out[0..1];
                },
            }
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .go_a => {
                    if (state.* != .start) return false;
                    state.* = .branch_a;
                    return true;
                },
                .go_b => {
                    if (state.* != .start) return false;
                    state.* = .branch_b;
                    return true;
                },
                .bounce_to_b => {
                    if (state.* != .branch_a) return false;
                    state.* = .branch_b;
                    return true;
                },
                .bounce_to_a => {
                    if (state.* != .branch_b) return false;
                    state.* = .branch_a;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(SiblingCycleModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expect(res.counterexample.len >= 4);

    const replay = replayTrace(SiblingCycleModel, Action, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expectEqual(res.failing_state.?, replay.final_state);
}

test "BfsModelChecker preserves alternate stutter contexts on DAG revisits" {
    const Action = enum(u8) { to_b = 0, to_a = 1, to_c = 2, to_t = 3 };

    // Graph: R->B, R->A, B->C, A->B, C->T (R lists B before A).
    // Progress is 0 on R/A/B/C and 1 on terminal T.
    // With max_stutter_steps=3, R->B->C only stutters 2 times, but R->A->B->C stutters 3 times.
    const DagStutterModel = struct {
        pub const State = enum(u8) { r = 0, a = 1, b = 2, c = 3, t = 4 };

        pub fn init() State {
            return .r;
        }

        pub fn isTerminal(state: *const State) bool {
            return state.* == .t;
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.* == .t) 1 else 0;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            switch (state.*) {
                .r => {
                    out[0] = .to_b;
                    out[1] = .to_a;
                    return out[0..2];
                },
                .a => {
                    out[0] = .to_b;
                    return out[0..1];
                },
                .b => {
                    out[0] = .to_c;
                    return out[0..1];
                },
                .c => {
                    out[0] = .to_t;
                    return out[0..1];
                },
                .t => return out[0..0],
            }
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .to_b => {
                    if (state.* != .r and state.* != .a) return false;
                    state.* = .b;
                    return true;
                },
                .to_a => {
                    if (state.* != .r) return false;
                    state.* = .a;
                    return true;
                },
                .to_c => {
                    if (state.* != .b) return false;
                    state.* = .c;
                    return true;
                },
                .to_t => {
                    if (state.* != .c) return false;
                    state.* = .t;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(DagStutterModel, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 32,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expectEqual(@as(usize, 3), res.counterexample.len);
    try std.testing.expectEqual(Action.to_a, res.counterexample[0].action);
    try std.testing.expectEqual(Action.to_b, res.counterexample[1].action);
    try std.testing.expectEqual(Action.to_c, res.counterexample[2].action);

    const replay = replayTrace(DagStutterModel, Action, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expectEqual(res.failing_state.?, replay.final_state);
}

test "BfsModelChecker and replayTrace enforce two-state checkTransition invariants" {
    const Action = enum(u8) { advance = 0, regress = 1, finish = 2 };

    const MonotonicAttemptModel = struct {
        pub const State = struct {
            attempt: u8 = 0,
            done: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.done) return out[0..0];
            out[0] = .advance;
            out[1] = .regress;
            out[2] = .finish;
            return out[0..3];
        }

        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .advance => {
                    if (state.attempt >= 3) return false;
                    state.attempt += 1;
                    return true;
                },
                .regress => {
                    if (state.attempt < 2) return false;
                    state.attempt -= 1;
                    return true;
                },
                .finish => {
                    state.done = true;
                    return true;
                },
            }
        }

        pub fn inv_attempt_in_range(state: *const State) bool {
            return state.attempt <= 3;
        }

        pub fn checkTransition(before: *const State, after: *const State, action: Action) ?[]const u8 {
            _ = action;
            if (after.attempt < before.attempt) return "trans_attempt_monotonic";
            return null;
        }
    };

    const alloc = std.testing.allocator;
    const Checker = BfsModelChecker(MonotonicAttemptModel, Action);
    var res = try Checker.check(alloc, .{ .max_states = 64, .max_depth = 8 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.safety_violation, res.status);
    try std.testing.expectEqualStrings("trans_attempt_monotonic", res.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 3), res.counterexample.len);
    try std.testing.expectEqual(Action.advance, res.counterexample[0].action);
    try std.testing.expectEqual(Action.advance, res.counterexample[1].action);
    try std.testing.expectEqual(Action.regress, res.counterexample[2].action);
    try std.testing.expectEqual(@as(u8, 1), res.failing_state.?.attempt);

    // replayTrace reproduces the exact same transition violation at step index 2.
    const replay = replayTrace(MonotonicAttemptModel, Action, res.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings("trans_attempt_monotonic", replay.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 2), replay.failed_step_index);
    try std.testing.expectEqual(@as(u8, 1), replay.final_state.attempt);
}

test "BfsModelChecker min_depth_reached prevents false-pass on budget_exhausted and supports expectExploredAtLeast" {
    const Action = enum(u8) { inc = 0 };

    const ChainModel = struct {
        pub const State = struct { n: u8 = 0 };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.n >= 5;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.n >= 5) return out[0..0];
            out[0] = .inc;
            return out[0..1];
        }

        pub fn step(state: *State, _: Action) bool {
            if (state.n >= 5) return false;
            state.n += 1;
            return true;
        }
    };

    const alloc = std.testing.allocator;
    const Checker = BfsModelChecker(ChainModel, Action);

    // Zero state budget with min_depth_reached > 0 reports .insufficient_coverage.
    var zero_cut = try Checker.check(alloc, .{ .max_states = 0, .min_depth_reached = 1 });
    defer zero_cut.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.insufficient_coverage, zero_cut.status);
    try std.testing.expectError(error.InsufficientCoverage, zero_cut.expectExploredAtLeast(1, 1));

    // Budget cut at depth 2 when min_depth_reached = 4 reports .insufficient_coverage.
    var shallow_cut = try Checker.check(alloc, .{ .max_states = 3, .max_depth = 10, .min_depth_reached = 4 });
    defer shallow_cut.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.insufficient_coverage, shallow_cut.status);
    try std.testing.expectEqual(@as(u32, 2), shallow_cut.max_depth_reached);
    try std.testing.expectError(error.InsufficientCoverage, shallow_cut.expectExploredAtLeast(1, 1));

    // Budget cut at depth 3 when min_depth_reached = 3 reports .budget_exhausted.
    var enough_cut = try Checker.check(alloc, .{ .max_states = 4, .max_depth = 10, .min_depth_reached = 3 });
    defer enough_cut.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, enough_cut.status);
    try std.testing.expectEqual(@as(u32, 3), enough_cut.max_depth_reached);
    try enough_cut.expectExploredAtLeast(4, 3);
    try std.testing.expectError(error.InsufficientCoverage, enough_cut.expectExploredAtLeast(5, 3));

    // Completed finite graph stays .completed even if min_depth_reached > graph diameter.
    var full = try Checker.check(alloc, .{ .max_states = 16, .max_depth = 10, .min_depth_reached = 99 });
    defer full.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, full.status);
    try full.expectExploredAtLeast(6, 5);
    try std.testing.expectError(error.InsufficientCoverage, full.expectExploredAtLeast(6, 6));
}

test "bfs.replayTrace passes decoded StepFaultPlan to 3-arg Model.step" {
    const Action = enum(u8) { tick = 0, finish = 1 };

    const FaultAwareModel = struct {
        pub const State = struct {
            clock_ns: u64 = 0,
            saw_oom: bool = false,
            done: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.done) return out[0..0];
            out[0] = .tick;
            out[1] = .finish;
            return out[0..2];
        }

        pub fn traceFaultPlan(action: Action) env.StepFaultPlan {
            return switch (action) {
                .tick => .{ .mono_delta_ns = 100 },
                .finish => .none,
            };
        }

        pub fn step(state: *State, action: Action, fault_plan: env.StepFaultPlan) bool {
            state.clock_ns +|= fault_plan.mono_delta_ns;
            if (fault_plan.oomIndex() != null) {
                state.saw_oom = true;
            }
            switch (action) {
                .tick => return state.clock_ns <= 1000,
                .finish => {
                    state.done = true;
                    return true;
                },
            }
        }

        pub fn inv_clock_within_limit(state: *const State) bool {
            return !(state.saw_oom and state.clock_ns >= 500);
        }
    };

    const alloc = std.testing.allocator;
    const Checker = BfsModelChecker(FaultAwareModel, Action);
    var bfs_res = try Checker.check(alloc, .{ .max_states = 64, .max_depth = 16 });
    defer bfs_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, bfs_res.status);

    // Replay with an explicit recorded StepFaultPlan (mono_delta_ns = 500 + OOM at alloc 0)
    // must deliver the decoded fault_plan directly to FaultAwareModel.step.
    const steps = [_]trace.TraceStep(Action){
        .{
            .fault_plan = .{ .mono_delta_ns = 500, .oom_on_nth_alloc = 0 },
            .action = .tick,
        },
        .{
            .fault_plan = .none,
            .action = .finish,
        },
    };
    const replay = replayTrace(FaultAwareModel, Action, &steps, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings("inv_clock_within_limit", replay.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 0), replay.failed_step_index);
    try std.testing.expectEqual(@as(u64, 500), replay.final_state.clock_ns);
    try std.testing.expect(replay.final_state.saw_oom);
}

test "BfsModelChecker Model.canonicalize collapses N! slot permutations and preserves counterexample replay" {
    const alloc = std.testing.allocator;

    const SlotAction = union(enum) {
        acquire: u8,
        bump: u8,
        release: u8,
    };

    const PoolState = struct {
        slots: [4]u8 = .{ 0, 0, 0, 0 },
    };

    const UnreducedModel = struct {
        pub const State = PoolState;

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(_: *const State) bool {
            return false;
        }

        pub fn actions(_: *const State, out: []SlotAction) []const SlotAction {
            var n: usize = 0;
            for (0..4) |i| {
                out[n] = .{ .acquire = @intCast(i) };
                n += 1;
                out[n] = .{ .bump = @intCast(i) };
                n += 1;
                out[n] = .{ .release = @intCast(i) };
                n += 1;
            }
            return out[0..n];
        }

        pub fn step(state: *State, action: SlotAction) bool {
            switch (action) {
                .acquire => |idx| {
                    if (state.slots[idx] != 0) return false;
                    state.slots[idx] = 1;
                    return true;
                },
                .bump => |idx| {
                    if (state.slots[idx] == 0 or state.slots[idx] >= 2) return false;
                    state.slots[idx] += 1;
                    return true;
                },
                .release => |idx| {
                    if (state.slots[idx] == 0) return false;
                    state.slots[idx] = 0;
                    return true;
                },
            }
        }
    };

    const ReducedModel = struct {
        pub const State = PoolState;
        pub const init = UnreducedModel.init;
        pub const isTerminal = UnreducedModel.isTerminal;
        pub const actions = UnreducedModel.actions;
        pub const step = UnreducedModel.step;

        pub fn canonicalize(state: *State) void {
            hash_mod.sortCanonicalPool(u8, &state.slots);
        }
    };

    var full_res = try BfsModelChecker(UnreducedModel, SlotAction).check(alloc, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer full_res.deinit(alloc);

    var reduced_res = try BfsModelChecker(ReducedModel, SlotAction).check(alloc, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer reduced_res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, full_res.status);
    try std.testing.expectEqual(BfsStatus.completed, reduced_res.status);
    // 3^4 = 81 concrete states collapse to C(4+3-1, 2) = 15 unordered multisets.
    try std.testing.expectEqual(@as(usize, 81), full_res.explored_states);
    try std.testing.expectEqual(@as(usize, 15), reduced_res.explored_states);

    // Seed a safety violation that depends on reaching two slots at level 2
    // starting from a non-zero initial slot index, and verify concrete replay
    // reproduces the exact violation without any canonicalization in replayTrace.
    const BuggyReducedModel = struct {
        pub const State = PoolState;
        pub const isTerminal = UnreducedModel.isTerminal;
        pub const actions = UnreducedModel.actions;
        pub const step = UnreducedModel.step;
        pub const canonicalize = ReducedModel.canonicalize;

        pub fn init() State {
            return .{ .slots = .{ 0, 0, 1, 0 } };
        }

        pub fn inv_at_most_one_high(state: *const State) bool {
            var count: usize = 0;
            for (state.slots) |v| {
                if (v == 2) count += 1;
            }
            return count <= 1;
        }
    };

    var buggy_res = try BfsModelChecker(BuggyReducedModel, SlotAction).check(alloc, .{
        .max_states = 256,
        .max_depth = 8,
    });
    defer buggy_res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.safety_violation, buggy_res.status);
    try std.testing.expectEqualStrings("inv_at_most_one_high", buggy_res.failed_invariant.?);
    try std.testing.expect(buggy_res.counterexample.len > 0);

    const replay = replayTrace(BuggyReducedModel, SlotAction, buggy_res.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay.status);
    try std.testing.expectEqualStrings("inv_at_most_one_high", replay.failed_invariant.?);
    try std.testing.expect(hash_mod.canonicalEql(buggy_res.failing_state.?, replay.final_state));
}

test "BfsModelChecker SymId canonicalization collapses peer permutations" {
    const alloc = std.testing.allocator;
    const PeerId = hash_mod.SymId(.peer);

    const PeerAction = union(enum) {
        elect: u16,
        join: u16,
    };

    const PeerState = struct {
        leader: ?PeerId = null,
        follower: ?PeerId = null,
    };

    const PeerModelBase = struct {
        pub const State = PeerState;

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.leader != null and state.follower != null;
        }

        pub fn actions(_: *const State, out: []PeerAction) []const PeerAction {
            out[0] = .{ .elect = 1 };
            out[1] = .{ .elect = 2 };
            out[2] = .{ .elect = 3 };
            out[3] = .{ .join = 1 };
            out[4] = .{ .join = 2 };
            out[5] = .{ .join = 3 };
            return out[0..6];
        }

        pub fn step(state: *State, action: PeerAction) bool {
            switch (action) {
                .elect => |id| {
                    if (state.leader != null) return false;
                    state.leader = PeerId.init(id);
                    return true;
                },
                .join => |id| {
                    if (state.follower != null) return false;
                    state.follower = PeerId.init(id);
                    return true;
                },
            }
        }
    };

    const PeerModelSym = struct {
        pub const State = PeerState;
        pub const init = PeerModelBase.init;
        pub const isTerminal = PeerModelBase.isTerminal;
        pub const actions = PeerModelBase.actions;
        pub const step = PeerModelBase.step;

        pub fn canonicalize(state: *State) void {
            hash_mod.canonicalizeSymIds(PeerId, 4, state);
        }
    };

    var base_res = try BfsModelChecker(PeerModelBase, PeerAction).check(alloc, .{
        .max_states = 64,
        .max_depth = 4,
    });
    defer base_res.deinit(alloc);

    var sym_res = try BfsModelChecker(PeerModelSym, PeerAction).check(alloc, .{
        .max_states = 64,
        .max_depth = 4,
    });
    defer sym_res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, base_res.status);
    try std.testing.expectEqual(BfsStatus.completed, sym_res.status);
    // Concrete: 1 empty + 3 leader-only + 3 follower-only + 9 pairs = 16 states.
    // Canonical: 1 empty + 1 leader-only + 1 follower-only + 2 pairs (same vs distinct) = 5 states.
    try std.testing.expectEqual(@as(usize, 16), base_res.explored_states);
    try std.testing.expectEqual(@as(usize, 5), sym_res.explored_states);
}

test "BfsModelChecker detects concretely replayable livelock cycles under Model.canonicalize" {
    const alloc = std.testing.allocator;

    const SpinAction = union(enum) {
        spin: u8,
    };

    const SpinModel = struct {
        pub const State = struct {
            slots: [2]u8 = .{ 1, 0 },
            progress: u64 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(_: *const State) bool {
            return false;
        }

        pub fn progressMetric(state: *const State) u64 {
            return state.progress;
        }

        pub fn canonicalize(state: *State) void {
            hash_mod.sortCanonicalPool(u8, &state.slots);
        }

        pub fn actions(_: *const State, out: []SpinAction) []const SpinAction {
            out[0] = .{ .spin = 0 };
            return out[0..1];
        }

        pub fn step(state: *State, action: SpinAction) bool {
            switch (action) {
                .spin => |idx| {
                    if (state.slots[idx] == 0) return false;
                    // Concrete self-loop with unchanged progress.
                    return true;
                },
            }
        }
    };

    var res = try BfsModelChecker(SpinModel, SpinAction).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expect(res.counterexample.len >= 3);

    const replay = replayTrace(SpinModel, SpinAction, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
}

test "BfsModelChecker detects two-sibling symmetric livelock at max_depth = 1 under Model.canonicalize" {
    const alloc = std.testing.allocator;

    const SwapAction = enum(u8) { enter_a = 0, enter_b = 1, move_to_1 = 2, move_to_0 = 3 };

    const SiblingSwapModel = struct {
        pub const State = struct {
            slots: [2]u8 = .{ 0, 0 },
        };

        pub fn init() State {
            return .{};
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.slots[0] == 0 and state.slots[1] == 0) 0 else 1;
        }

        pub fn canonicalize(state: *State) void {
            hash_mod.sortCanonicalPool(u8, &state.slots);
        }

        pub fn actions(state: *const State, out: []SwapAction) []const SwapAction {
            if (state.slots[0] == 0 and state.slots[1] == 0) {
                out[0] = .enter_a;
                out[1] = .enter_b;
                return out[0..2];
            }
            if (state.slots[0] == 1) {
                out[0] = .move_to_1;
                return out[0..1];
            }
            out[0] = .move_to_0;
            return out[0..1];
        }

        pub fn step(state: *State, action: SwapAction) bool {
            switch (action) {
                .enter_a => {
                    if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                    state.slots = .{ 1, 0 };
                    return true;
                },
                .enter_b => {
                    if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                    state.slots = .{ 0, 1 };
                    return true;
                },
                .move_to_1 => {
                    if (state.slots[0] != 1 or state.slots[1] != 0) return false;
                    state.slots = .{ 0, 1 };
                    return true;
                },
                .move_to_0 => {
                    if (state.slots[0] != 0 or state.slots[1] != 1) return false;
                    state.slots = .{ 1, 0 };
                    return true;
                },
            }
        }
    };

    var res = try BfsModelChecker(SiblingSwapModel, SwapAction).check(alloc, .{
        .max_states = 32,
        .max_depth = 1,
        .max_stutter_steps = 3,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expectEqual(@as(usize, 4), res.counterexample.len);

    const replay = replayTrace(SiblingSwapModel, SwapAction, res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expect(hash_mod.canonicalEql(res.failing_state.?, replay.final_state));
}

test "BfsModelChecker detects multi-step symmetric permutation livelock at max_depth = 2" {
    const alloc = std.testing.allocator;
    const NodeId = hash_mod.SymId(.node);

    const PhaseAction = enum(u8) { start_0 = 0, start_1 = 1, to_b = 2, to_a = 3 };

    const TwoStepSymModel = struct {
        pub const State = struct {
            phase: enum(u8) { init = 0, a = 1, b = 2 } = .init,
            holder: ?NodeId = null,
        };

        pub fn init() State {
            return .{};
        }

        pub fn progressMetric(state: *const State) u64 {
            return if (state.phase == .init) 0 else 1;
        }

        pub fn canonicalize(state: *State) void {
            hash_mod.canonicalizeSymIds(NodeId, 2, state);
        }

        pub fn actions(state: *const State, out: []PhaseAction) []const PhaseAction {
            switch (state.phase) {
                .init => {
                    out[0] = .start_0;
                    out[1] = .start_1;
                    return out[0..2];
                },
                .a => {
                    out[0] = .to_b;
                    return out[0..1];
                },
                .b => {
                    out[0] = .to_a;
                    return out[0..1];
                },
            }
        }

        pub fn step(state: *State, action: PhaseAction) bool {
            switch (action) {
                .start_0 => {
                    if (state.phase != .init) return false;
                    state.phase = .a;
                    state.holder = NodeId.init(0);
                    return true;
                },
                .start_1 => {
                    if (state.phase != .init) return false;
                    state.phase = .a;
                    state.holder = NodeId.init(1);
                    return true;
                },
                .to_b => {
                    if (state.phase != .a) return false;
                    state.phase = .b;
                    // Flip holder 0 <-> 1 so concrete cycle has length 4 while canonical cycle has length 2.
                    state.holder = NodeId.init(1 - state.holder.?.raw);
                    return true;
                },
                .to_a => {
                    if (state.phase != .b) return false;
                    state.phase = .a;
                    return true;
                },
            }
        }
    };

    var res = try BfsModelChecker(TwoStepSymModel, PhaseAction).check(alloc, .{
        .max_states = 32,
        .max_depth = 2,
        .max_stutter_steps = 4,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expectEqual(@as(usize, 5), res.counterexample.len);

    const replay = replayTrace(TwoStepSymModel, PhaseAction, res.counterexample, .{
        .max_stutter_steps = 4,
    });
    try std.testing.expectEqual(BfsStatus.livelock, replay.status);
    try std.testing.expect(hash_mod.canonicalEql(res.failing_state.?, replay.final_state));
}

test "bfs: BfsResult and ReplayResult writeSummary, writeJson, action coverage, and Model.Action inference" {
    const Model = struct {
        pub const Action = enum(u8) { inc, dec, finish };
        pub const State = struct {
            val: i8 = 0,
            done: bool = false,
        };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }

        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            out[1] = .dec;
            out[2] = .finish;
            return out[0..3];
        }

        pub fn step(state: *State, action: Action) bool {
            if (state.done) return false;
            switch (action) {
                .inc => {
                    if (state.val >= 2) return false;
                    state.val += 1;
                    return true;
                },
                .dec => {
                    if (state.val <= 0) return false;
                    state.val -= 1;
                    return true;
                },
                .finish => {
                    state.done = true;
                    return true;
                },
            }
        }

        pub fn inv_bounded(state: *const State) bool {
            return state.val >= 0 and state.val <= 2;
        }
    };

    const Checker = BfsModelCheckerFor(Model);
    var res = try Checker.check(std.testing.allocator, .{ .max_states = 64, .max_depth = 8 });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expect(res.invariants_checked >= res.explored_transitions + 1);
    try std.testing.expect(res.transitions_rejected > 0);
    try std.testing.expect(res.action_coverage.countOf(.inc) > 0);
    try std.testing.expect(res.action_coverage.countOf(.dec) > 0);
    try std.testing.expect(res.action_coverage.countOf(.finish) > 0);

    var sum_buf: [256]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.startsWith(u8, sw.buffered(), "bfs status=completed "));

    var json_buf: [512]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("completed", parsed.value.object.get("status").?.string);
    const cov_obj = parsed.value.object.get("action_coverage").?.object;
    try std.testing.expect(cov_obj.get("inc").?.integer > 0);
    try std.testing.expect(cov_obj.get("finish").?.integer > 0);

    const Step = trace.TraceStep(Model.Action);
    const replay = replayTraceFor(Model, &.{ Step.init(.inc), Step.init(.finish) }, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay.status);
    var rjson_buf: [256]u8 = undefined;
    var rjw = std.Io.Writer.fixed(&rjson_buf);
    try replay.writeJson(&rjw);
    const rparsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, rjw.buffered(), .{});
    defer rparsed.deinit();
    try std.testing.expectEqualStrings("completed", rparsed.value.object.get("status").?.string);
}

test "bfs: static action slices > max_actions, max_actions=0 deadlock, zero invariants_checked, and non-UTF-8 enum coverage JSON" {
    const alloc = std.testing.allocator;

    // 1. Static action slice larger than default max_actions (64) succeeds in BFS and replayTrace.
    const StaticSliceModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub const Action = u8;
        const static_actions = blk: {
            var arr: [65]u8 = undefined;
            for (&arr, 0..) |*slot, i| slot.* = @intCast(i);
            break :blk arr;
        };

        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, _: []Action) []const Action {
            return &static_actions;
        }
        pub fn step(s: *State, a: Action) bool {
            if (a == 64 and s.v == 0) {
                s.v = 1;
                return true;
            }
            return false;
        }
        pub fn isTerminal(s: *const State) bool {
            return s.v == 1;
        }
    };

    var static_res = try BfsModelCheckerFor(StaticSliceModel).check(alloc, .{});
    defer static_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, static_res.status);
    try std.testing.expectEqual(@as(usize, 2), static_res.explored_states);
    try std.testing.expectEqual(@as(usize, 1), static_res.explored_transitions);
    // Model declares no invariants, so invariants_checked must remain 0.
    try std.testing.expectEqual(@as(usize, 0), static_res.invariants_checked);

    const replay_static = replayTraceFor(StaticSliceModel, &.{}, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay_static.status);

    // 2. Model with max_actions = 0 compiles and reports .deadlock cleanly.
    const ZeroActionModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub const Action = enum(u8) { a };
        pub const max_actions: usize = 0;

        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            return out[0..0];
        }
        pub fn step(_: *State, _: Action) bool {
            return false;
        }
    };

    var zero_res = try BfsModelCheckerFor(ZeroActionModel).check(alloc, .{});
    defer zero_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.deadlock, zero_res.status);
    try std.testing.expectEqual(@as(usize, 0), zero_res.invariants_checked);

    const zero_replay = replayTraceFor(ZeroActionModel, &.{}, .{});
    try std.testing.expectEqual(BfsStatus.deadlock, zero_replay.status);

    // 3. ActionCoverage.writeJson with non-UTF-8 enum names emits unique, parseable JSON keys.
    const RawEnum = enum(u8) { @"\xff" = 1, @"\xfe" = 2 };
    var cov: ActionCoverage(RawEnum) = .{};
    cov.record(.@"\xff");
    var json_buf: [128]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try cov.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("tag_1").?.integer);
    try std.testing.expectEqual(@as(i64, 0), parsed.value.object.get("tag_2").?.integer);
}

test "bfs: sometimes_* and reachable_* properties record shortest witnesses, replay cleanly, and format summary/JSON" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { slow_a = 0, slow_b = 1, fast_commit = 2, finish = 3 };

    const MilestoneModel = struct {
        pub const State = struct {
            stage: u8 = 0, // 0=init, 1=prep_a, 2=prep_b, 3=committed, 4=done
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            return switch (state.stage) {
                0 => {
                    out[0] = .slow_a;
                    out[1] = .fast_commit;
                    return out[0..2];
                },
                1 => {
                    out[0] = .slow_b;
                    return out[0..1];
                },
                2 => {
                    out[0] = .fast_commit;
                    return out[0..1];
                },
                3 => {
                    out[0] = .finish;
                    return out[0..1];
                },
                else => out[0..0],
            };
        }
        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .slow_a => if (state.stage == 0) {
                    state.stage = 1;
                    return true;
                },
                .slow_b => if (state.stage == 1) {
                    state.stage = 2;
                    return true;
                },
                .fast_commit => if (state.stage == 0 or state.stage == 2) {
                    state.stage = 3;
                    return true;
                },
                .finish => if (state.stage == 3) {
                    state.stage = 4;
                    return true;
                },
            }
            return false;
        }
        pub fn isTerminal(state: *const State) bool {
            return state.stage == 4;
        }
        pub fn sometimes_initial(state: *const State) bool {
            return state.stage == 0;
        }
        pub fn sometimes_committed(state: *const State) bool {
            return state.stage == 3;
        }
        pub fn reachable_done(state: State) bool {
            return state.stage == 4;
        }
    };

    const Checker = BfsModelChecker(MilestoneModel, Action);
    var res = try Checker.check(alloc, .{ .max_states = 32, .max_depth = 8 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try res.expectAllPropertiesReached();
    try std.testing.expectEqual(@as(usize, 3), res.properties_total);
    try std.testing.expectEqual(@as(usize, 3), res.properties_reached);
    try std.testing.expectEqual(@as(?[]const u8, null), res.unreached_property);

    // 1. Property satisfied at init_state has depth 0 and zero-length witness.
    const w_init = res.propertyWitness("sometimes_initial").?;
    try std.testing.expect(w_init.reached);
    try std.testing.expectEqual(@as(usize, 1), w_init.hit_count);
    try std.testing.expectEqual(@as(?u32, 0), w_init.witness_depth);
    try std.testing.expectEqual(@as(usize, 0), w_init.steps.len);

    // 2. Shortest path to stage=3 is 1 step (fast_commit), not 3 steps (slow_a -> slow_b -> fast_commit).
    const w_commit = res.propertyWitness("sometimes_committed").?;
    try std.testing.expect(w_commit.reached);
    try std.testing.expectEqual(@as(?u32, 1), w_commit.witness_depth);
    try std.testing.expectEqual(@as(usize, 1), w_commit.steps.len);
    try std.testing.expectEqual(Action.fast_commit, w_commit.steps[0].action);

    const commit_replay = replayTrace(MilestoneModel, Action, w_commit.steps, .{});
    try std.testing.expectEqual(BfsStatus.completed, commit_replay.status);
    try std.testing.expect(MilestoneModel.sometimes_committed(&commit_replay.final_state));

    // 3. Shortest path to terminal stage=4 is 2 steps (fast_commit -> finish) and round-trips via SBTR.
    const w_done = res.propertyWitness("reachable_done").?;
    try std.testing.expect(w_done.reached);
    try std.testing.expectEqual(@as(?u32, 2), w_done.witness_depth);
    try std.testing.expectEqual(@as(usize, 2), w_done.steps.len);
    try std.testing.expectEqual(Action.fast_commit, w_done.steps[0].action);
    try std.testing.expectEqual(Action.finish, w_done.steps[1].action);

    const sbtr_bytes = try trace.encodeTrace(Action, alloc, w_done.steps);
    defer alloc.free(sbtr_bytes);
    const decoded = try trace.decodeTrace(Action, alloc, sbtr_bytes);
    defer alloc.free(decoded);
    const done_replay = replayTrace(MilestoneModel, Action, decoded, .{});
    try std.testing.expectEqual(BfsStatus.completed, done_replay.status);
    try std.testing.expect(MilestoneModel.reachable_done(done_replay.final_state));

    // 4. record_property_witnesses = false still tracks reachability/depth without allocating steps.
    var no_wit = try Checker.check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_property_witnesses = false,
    });
    defer no_wit.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, no_wit.status);
    const nw_done = no_wit.propertyWitness("reachable_done").?;
    try std.testing.expect(nw_done.reached);
    try std.testing.expectEqual(@as(?u32, 2), nw_done.witness_depth);
    try std.testing.expectEqual(@as(usize, 0), nw_done.steps.len);

    // 5. writeSummary and writeJson include property telemetry.
    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try res.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "properties=3/3") != null);

    var json_buf: [1024]u8 = undefined;
    var jw = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, jw.buffered(), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("properties_reached").?.integer);
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("properties_total").?.integer);
    try std.testing.expect(parsed.value.object.get("unreached_property").? == .null);
    try std.testing.expectEqual(@as(usize, 3), parsed.value.object.get("property_witnesses").?.array.items.len);
}

test "bfs: unsatisfied sometimes_* / reachable_* properties fail closed on unreachable, under-budgeted, zero-budget, and invalid-init runs" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { inc = 0 };

    const LinearModel = struct {
        pub const State = struct { n: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            return out[0..1];
        }
        pub fn step(state: *State, _: Action) bool {
            if (state.n >= 4) return false;
            state.n += 1;
            return true;
        }
        pub fn isTerminal(state: *const State) bool {
            return state.n >= 4;
        }
        pub fn sometimes_reaches_two(state: *const State) bool {
            return state.n == 2;
        }
        pub fn reachable_impossible(state: *const State) bool {
            return state.n == 99;
        }
    };

    const Checker = BfsModelChecker(LinearModel, Action);

    // 1. Exhaustive exploration where reachable_impossible is never hit -> .unsatisfied_property.
    var unreach = try Checker.check(alloc, .{ .max_states = 32, .max_depth = 8 });
    defer unreach.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, unreach.status);
    try std.testing.expectEqual(@as(usize, 2), unreach.properties_total);
    try std.testing.expectEqual(@as(usize, 1), unreach.properties_reached);
    try std.testing.expectEqualStrings("reachable_impossible", unreach.unreached_property.?);
    try std.testing.expectError(error.UnsatisfiedProperty, unreach.expectAllPropertiesReached());
    try std.testing.expect(unreach.propertyWitness("sometimes_reaches_two").?.reached);
    try std.testing.expect(!unreach.propertyWitness("reachable_impossible").?.reached);

    var sum_buf: [512]u8 = undefined;
    var sw = std.Io.Writer.fixed(&sum_buf);
    try unreach.writeSummary(&sw);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "status=unsatisfied_property") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "properties=1/2") != null);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "unreached_property=\"reachable_impossible\"") != null);

    // 2. Zero-budget run returns .unsatisfied_property (or .insufficient_coverage if min_depth_reached > 0).
    var zero = try Checker.check(alloc, .{ .max_states = 0 });
    defer zero.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, zero.status);
    try std.testing.expectEqual(@as(usize, 0), zero.properties_reached);
    try std.testing.expectEqualStrings("sometimes_reaches_two", zero.unreached_property.?);

    var zero_cov = try Checker.check(alloc, .{ .max_states = 0, .min_depth_reached = 1 });
    defer zero_cov.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.insufficient_coverage, zero_cov.status);

    // 3. Under-budgeted run fails with .unsatisfied_property; reaching property with budget left returns .budget_exhausted.
    const ReachTwoModel = struct {
        pub const State = struct { n: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .inc;
            return out[0..1];
        }
        pub fn step(state: *State, _: Action) bool {
            if (state.n >= 10) return false;
            state.n += 1;
            return true;
        }
        pub fn isTerminal(state: *const State) bool {
            return state.n >= 10;
        }
        pub fn sometimes_reaches_two(state: *const State) bool {
            return state.n == 2;
        }
    };
    const ReachTwoChecker = BfsModelChecker(ReachTwoModel, Action);

    var too_shallow = try ReachTwoChecker.check(alloc, .{ .max_states = 32, .max_depth = 1 });
    defer too_shallow.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, too_shallow.status);
    try std.testing.expectEqualStrings("sometimes_reaches_two", too_shallow.unreached_property.?);
    try std.testing.expect(!too_shallow.propertyWitness("sometimes_reaches_two").?.reached);

    var too_few_states = try ReachTwoChecker.check(alloc, .{ .max_states = 2, .max_depth = 8 });
    defer too_few_states.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.unsatisfied_property, too_few_states.status);
    try std.testing.expect(!too_few_states.propertyWitness("sometimes_reaches_two").?.reached);

    var reached_bounded = try ReachTwoChecker.check(alloc, .{ .max_states = 32, .max_depth = 2 });
    defer reached_bounded.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.budget_exhausted, reached_bounded.status);
    try reached_bounded.expectAllPropertiesReached();
    try std.testing.expectEqual(@as(?u32, 2), reached_bounded.propertyWitness("sometimes_reaches_two").?.witness_depth);

    // 4. Invalid init_state fails safety_violation without falsely marking sometimes_* as reached.
    const BadInitModel = struct {
        pub const State = struct { bad: bool = true };
        pub fn init() State {
            return .{};
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            return out[0..0];
        }
        pub fn step(_: *State, _: Action) bool {
            return false;
        }
        pub fn inv_not_bad(state: *const State) bool {
            return !state.bad;
        }
        pub fn sometimes_bad(state: *const State) bool {
            return state.bad;
        }
    };
    const BadInitChecker = BfsModelChecker(BadInitModel, Action);
    var bad_init = try BadInitChecker.check(alloc, .{ .max_states = 8 });
    defer bad_init.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, bad_init.status);
    try std.testing.expectEqual(@as(usize, 0), bad_init.properties_reached);
    try std.testing.expect(!bad_init.propertyWitness("sometimes_bad").?.reached);
}

test "bfs: reachable_* witness trace replays concretely under Model.canonicalize symmetry reduction" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { set_a = 0, set_b = 1, done = 2 };

    const SymPropModel = struct {
        pub const State = struct {
            slots: [2]u8 = .{ 0, 0 },
            finished: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn canonicalize(state: *State) void {
            if (state.slots[0] > state.slots[1]) {
                std.mem.swap(u8, &state.slots[0], &state.slots[1]);
            }
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.finished) return out[0..0];
            out[0] = .set_a;
            out[1] = .set_b;
            out[2] = .done;
            return out[0..3];
        }
        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .set_a => {
                    if (state.slots[0] == 1) return false;
                    state.slots[0] = 1;
                    return true;
                },
                .set_b => {
                    if (state.slots[1] == 1) return false;
                    state.slots[1] = 1;
                    return true;
                },
                .done => {
                    if (state.slots[0] != 1 or state.slots[1] != 1) return false;
                    state.finished = true;
                    return true;
                },
            }
        }
        pub fn isTerminal(state: *const State) bool {
            return state.finished;
        }
        pub fn reachable_both_and_done(state: *const State) bool {
            return state.finished and state.slots[0] == 1 and state.slots[1] == 1;
        }
    };

    const Checker = BfsModelChecker(SymPropModel, Action);
    var res = try Checker.check(alloc, .{ .max_states = 32, .max_depth = 8 });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try res.expectAllPropertiesReached();
    const w = res.propertyWitness("reachable_both_and_done").?;
    try std.testing.expect(w.reached);
    try std.testing.expectEqual(@as(?u32, 3), w.witness_depth);
    try std.testing.expectEqual(@as(usize, 3), w.steps.len);

    const replay = replayTrace(SymPropModel, Action, w.steps, .{});
    try std.testing.expectEqual(BfsStatus.completed, replay.status);
    try std.testing.expect(SymPropModel.reachable_both_and_done(&replay.final_state));
}

test "bfs: asymmetric sometimes_* predicate under Model.canonicalize fails closed regardless of action order" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { set_a = 0, set_b = 1 };

    const MakeAsymModel = struct {
        fn build(comptime a_first: bool) type {
            return struct {
                pub const State = struct {
                    slots: [2]u8 = .{ 0, 0 },
                };
                pub fn init() State {
                    return .{};
                }
                pub fn canonicalize(state: *State) void {
                    if (state.slots[0] > state.slots[1]) {
                        std.mem.swap(u8, &state.slots[0], &state.slots[1]);
                    }
                }
                pub fn actions(_: *const State, out: []Action) []const Action {
                    if (comptime a_first) {
                        out[0] = .set_a;
                        out[1] = .set_b;
                    } else {
                        out[0] = .set_b;
                        out[1] = .set_a;
                    }
                    return out[0..2];
                }
                pub fn step(state: *State, action: Action) bool {
                    switch (action) {
                        .set_a => {
                            if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                            state.slots[0] = 1;
                            return true;
                        },
                        .set_b => {
                            if (state.slots[0] != 0 or state.slots[1] != 0) return false;
                            state.slots[1] = 1;
                            return true;
                        },
                    }
                }
                pub fn isTerminal(state: *const State) bool {
                    return state.slots[0] != 0 or state.slots[1] != 0;
                }
                // Deliberately asymmetric: distinguishes {1,0} from its canonical form {0,1}.
                pub fn sometimes_right_only(state: *const State) bool {
                    return state.slots[0] == 0 and state.slots[1] == 1;
                }
            };
        }
    };

    var res_a_first = try BfsModelChecker(MakeAsymModel.build(true), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 4,
    });
    defer res_a_first.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, res_a_first.status);
    try std.testing.expectEqualStrings("sometimes_right_only", res_a_first.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 1), res_a_first.counterexample.len);
    try std.testing.expectEqual(Action.set_a, res_a_first.counterexample[0].action);

    var res_b_first = try BfsModelChecker(MakeAsymModel.build(false), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 4,
    });
    defer res_b_first.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, res_b_first.status);
    try std.testing.expectEqualStrings("sometimes_right_only", res_b_first.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 1), res_b_first.counterexample.len);
    try std.testing.expectEqual(Action.set_a, res_b_first.counterexample[0].action);

    const replay_a = replayTrace(MakeAsymModel.build(true), Action, res_a_first.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay_a.status);
    try std.testing.expectEqualStrings("sometimes_right_only", replay_a.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 0), replay_a.failed_step_index);

    const replay_b = replayTrace(MakeAsymModel.build(false), Action, res_b_first.counterexample, .{});
    try std.testing.expectEqual(BfsStatus.safety_violation, replay_b.status);
    try std.testing.expectEqualStrings("sometimes_right_only", replay_b.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 0), replay_b.failed_step_index);

    // Confirm PropertyWitness is a borrowed view without a public deinit hook.
    try std.testing.expect(!@hasDecl(PropertyWitness(Action), "deinit"));
}

test "bfs: synthesized symmetric cycle checks property canonical invariance and matches replayTrace" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { rotate = 0 };

    const MakeRotModel = struct {
        fn build(comptime asymmetric: bool) type {
            return struct {
                pub const State = struct {
                    slots: [3]u8 = .{ 1, 0, 0 },
                };
                pub fn init() State {
                    return .{};
                }
                pub fn progressMetric(_: *const State) u64 {
                    return 0;
                }
                pub fn canonicalize(state: *State) void {
                    hash_mod.sortCanonicalPool(u8, &state.slots);
                }
                pub fn actions(_: *const State, out: []Action) []const Action {
                    out[0] = .rotate;
                    return out[0..1];
                }
                pub fn step(state: *State, _: Action) bool {
                    const a = state.slots[0];
                    const b = state.slots[1];
                    const c = state.slots[2];
                    state.slots = .{ b, c, a };
                    return true;
                }
                pub fn sometimes_check(state: *const State) bool {
                    if (comptime asymmetric) {
                        // True on {1,0,0} and {0,0,1} (canonical), false on {0,1,0} (step 1).
                        return state.slots[1] == 0;
                    }
                    // Symmetric: sum is invariant across rotations.
                    return state.slots[0] + state.slots[1] + state.slots[2] == 1;
                }
            };
        }
    };

    var asym_res = try BfsModelChecker(MakeRotModel.build(true), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer asym_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.safety_violation, asym_res.status);
    try std.testing.expectEqualStrings("sometimes_check", asym_res.failed_invariant.?);
    try std.testing.expectEqual(@as(usize, 2), asym_res.counterexample.len);

    const asym_replay = replayTrace(MakeRotModel.build(true), Action, asym_res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.safety_violation, asym_replay.status);
    try std.testing.expectEqualStrings("sometimes_check", asym_replay.failed_invariant.?);
    try std.testing.expectEqual(@as(?usize, 1), asym_replay.failed_step_index);

    var sym_res = try BfsModelChecker(MakeRotModel.build(false), Action).check(alloc, .{
        .max_states = 16,
        .max_depth = 8,
        .max_stutter_steps = 3,
    });
    defer sym_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.livelock, sym_res.status);
    const sym_replay = replayTrace(MakeRotModel.build(false), Action, sym_res.counterexample, .{
        .max_stutter_steps = 3,
    });
    try std.testing.expectEqual(BfsStatus.livelock, sym_replay.status);
}

test "bfs: record_witness_corpus synthesizes shortest action, rejection, terminal, bucket, and property witnesses" {
    const alloc = std.testing.allocator;
    const Action = enum(u8) { inc = 0, finish = 1 };

    const CorpusModel = struct {
        pub const State = struct {
            count: u8 = 0,
            done: bool = false,
        };
        pub fn init() State {
            return .{};
        }
        pub fn actions(state: *const State, out: []Action) []const Action {
            if (state.done) return out[0..0];
            out[0] = .inc;
            out[1] = .finish;
            return out[0..2];
        }
        pub fn step(state: *State, action: Action) bool {
            switch (action) {
                .inc => {
                    if (state.count >= 2) return false;
                    state.count += 1;
                    return true;
                },
                .finish => {
                    if (state.count < 2) return false;
                    state.done = true;
                    return true;
                },
            }
        }
        pub fn isTerminal(state: *const State) bool {
            return state.done;
        }
        pub fn witnessBucket(state: *const State) ?u32 {
            return state.count;
        }
        pub fn sometimes_full(state: *const State) bool {
            return state.count == 2;
        }
    };

    var res = try BfsModelChecker(CorpusModel, Action).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_witness_corpus = true,
    });
    defer res.deinit(alloc);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    var saw_accept_inc = false;
    var saw_accept_finish = false;
    var saw_reject_inc = false;
    var saw_reject_finish = false;
    var saw_terminal = false;
    var saw_prop = false;
    var bucket_count: usize = 0;

    for (res.witness_corpus) |entry| {
        switch (entry.kind) {
            .action_accepted => {
                if (std.mem.eql(u8, entry.label, "inc")) saw_accept_inc = true;
                if (std.mem.eql(u8, entry.label, "finish")) saw_accept_finish = true;
            },
            .action_rejected => {
                if (std.mem.eql(u8, entry.label, "inc")) saw_reject_inc = true;
                if (std.mem.eql(u8, entry.label, "finish")) saw_reject_finish = true;
            },
            .terminal => {
                saw_terminal = true;
                try std.testing.expectEqual(@as(usize, 3), entry.steps.len);
            },
            .property => {
                if (std.mem.eql(u8, entry.label, "sometimes_full")) {
                    saw_prop = true;
                    try std.testing.expectEqual(@as(usize, 2), entry.steps.len);
                }
            },
            .bucket => {
                bucket_count += 1;
            },
        }
    }

    try std.testing.expect(saw_accept_inc);
    try std.testing.expect(saw_accept_finish);
    try std.testing.expect(saw_reject_inc);
    try std.testing.expect(saw_reject_finish);
    try std.testing.expect(saw_terminal);
    try std.testing.expect(saw_prop);
    try std.testing.expectEqual(@as(usize, 3), bucket_count); // counts 0, 1, 2

    // record_witness_corpus=true with record_property_witnesses=false still records full .property traces in corpus.
    var corpus_only = try BfsModelChecker(CorpusModel, Action).check(alloc, .{
        .max_states = 32,
        .max_depth = 8,
        .record_property_witnesses = false,
        .record_witness_corpus = true,
    });
    defer corpus_only.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), corpus_only.propertyWitness("sometimes_full").?.steps.len);
    var found_prop_trace = false;
    for (corpus_only.witness_corpus) |entry| {
        if (entry.kind == .property and std.mem.eql(u8, entry.label, "sometimes_full")) {
            try std.testing.expectEqual(@as(usize, 2), entry.steps.len);
            found_prop_trace = true;
        }
    }
    try std.testing.expect(found_prop_trace);

    // Non-enum Action (u8) compiles and runs cleanly with record_witness_corpus=true.
    const IntActionModel = struct {
        pub const State = struct { v: u8 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn actions(s: *const State, out: []u8) []const u8 {
            if (s.v >= 1) return out[0..0];
            out[0] = 1;
            return out[0..1];
        }
        pub fn step(s: *State, a: u8) bool {
            if (s.v >= 1 or a != 1) return false;
            s.v = 1;
            return true;
        }
        pub fn isTerminal(s: *const State) bool {
            return s.v >= 1;
        }
        pub fn sometimes_one(s: *const State) bool {
            return s.v == 1;
        }
    };
    var int_res = try BfsModelChecker(IntActionModel, u8).check(alloc, .{
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer int_res.deinit(alloc);
    try std.testing.expectEqual(BfsStatus.completed, int_res.status);
    try std.testing.expect(int_res.witness_corpus.len >= 2);
}

test "bfs: concrete witnessBucket records distinct buckets before canonical deduplication" {
    const Action = union(enum) {
        set: u1,
    };
    const Model = struct {
        pub const State = struct {
            slots: [2]u8,
        };
        pub fn init() State {
            return .{ .slots = .{ 0, 0 } };
        }
        pub fn canonicalize(s: *State) void {
            if (s.slots[0] > s.slots[1]) {
                const tmp = s.slots[0];
                s.slots[0] = s.slots[1];
                s.slots[1] = tmp;
            }
        }
        pub fn isTerminal(s: *const State) bool {
            return s.slots[0] != 0 or s.slots[1] != 0;
        }
        pub fn witnessBucket(s: *const State) ?u32 {
            if (s.slots[0] == 1 and s.slots[1] == 0) return 10;
            if (s.slots[0] == 0 and s.slots[1] == 1) return 20;
            return null;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            if (isTerminal(s)) return out[0..0];
            out[0] = .{ .set = 0 };
            out[1] = .{ .set = 1 };
            return out[0..2];
        }
        pub fn step(s: *State, a: Action) bool {
            switch (a) {
                .set => |idx| {
                    if (s.slots[idx] != 0) return false;
                    s.slots[idx] = 1;
                    return true;
                },
            }
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    var saw_10 = false;
    var saw_20 = false;
    for (res.witness_corpus) |entry| {
        if (entry.kind == .bucket and entry.bucket_id == 10) saw_10 = true;
        if (entry.kind == .bucket and entry.bucket_id == 20) saw_20 = true;
    }
    try std.testing.expect(saw_10);
    try std.testing.expect(saw_20);
}

test "bfs: early deadlock return preserves accumulated witness_corpus" {
    const Action = enum { blocked };
    const Model = struct {
        pub const State = struct { v: u8 };
        pub fn init() State {
            return .{ .v = 0 };
        }
        pub fn actions(_: *const State, out: []Action) []const Action {
            out[0] = .blocked;
            return out[0..1];
        }
        pub fn step(_: *State, _: Action) bool {
            return false;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.deadlock, res.status);
    try std.testing.expect(res.witness_corpus.len >= 1);
    try std.testing.expectEqual(WitnessKind.action_rejected, res.witness_corpus[0].kind);
    try std.testing.expectEqualStrings("blocked", res.witness_corpus[0].label);
}

test "bfs: cycle lifting ignores mismatched direct action before checking property invariance" {
    const Action = enum { step_owner0, step_owner1 };
    const Model = struct {
        pub const State = struct {
            owner: u1,
            phase: u1,
            poison: bool = false,
        };
        pub fn init() State {
            return .{ .owner = 0, .phase = 0, .poison = false };
        }
        pub fn canonicalize(s: *State) void {
            // Owners 0 and 1 are symmetric when unpoisoned; poison distinguishes concrete vs canonical.
            s.owner = 0;
            if (s.poison) s.poison = false;
        }
        pub fn progressMetric(_: *const State) u64 {
            return 0;
        }
        pub fn reachable_poisoned(s: *const State) bool {
            return s.poison;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            // Owner 0 only enables step_owner0; owner 1 only enables step_owner1.
            out[0] = if (s.owner == 0) .step_owner0 else .step_owner1;
            return out[0..1];
        }
        pub fn step(s: *State, a: Action) bool {
            switch (a) {
                .step_owner0 => {
                    if (s.owner == 0) {
                        s.owner = 1;
                        s.phase ^= 1;
                        return true;
                    }
                    // Unenabled for owner 1, but returns true with a poisoned state
                    // to test that cycle lifting checks target match before property invariance.
                    s.poison = true;
                    return true;
                },
                .step_owner1 => {
                    if (s.owner == 1) {
                        s.owner = 0;
                        s.phase ^= 1;
                        return true;
                    }
                    return false;
                },
            }
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .max_states = 16,
        .max_depth = 8,
        .max_stutter_steps = 4,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.livelock, res.status);
    try std.testing.expect(res.counterexample.len >= 4);
}

test "bfs: witness_corpus marks from_custom_initial_state when BfsConfig.initial_state is set" {
    const Action = enum { inc };
    const Model = struct {
        pub const State = struct { v: u8 };
        pub fn init() State {
            return .{ .v = 0 };
        }
        pub fn isTerminal(s: *const State) bool {
            return s.v >= 2;
        }
        pub fn actions(s: *const State, out: []Action) []const Action {
            if (s.v >= 2) return out[0..0];
            out[0] = .inc;
            return out[0..1];
        }
        pub fn step(s: *State, _: Action) bool {
            if (s.v >= 2) return false;
            s.v += 1;
            return true;
        }
    };

    const Checker = BfsModelChecker(Model, Action);
    var res = try Checker.check(std.testing.allocator, .{
        .initial_state = .{ .v = 1 },
        .max_states = 8,
        .max_depth = 4,
        .record_witness_corpus = true,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(BfsStatus.completed, res.status);
    try std.testing.expect(res.witness_corpus.len > 0);
    for (res.witness_corpus) |entry| {
        try std.testing.expect(entry.from_custom_initial_state);
    }
}
