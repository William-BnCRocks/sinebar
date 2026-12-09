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
        /// Models whose `step` returns `void` (or that encode soft rejections in state)
        /// may declare `pub fn witnessIsRejected(before, after, action) bool` (receiving concrete
        /// `before`/`after` states as `*const State` or `State`, and `action` as `Action`
        /// or `*const Action`) to classify state-encoded rejections of enum/tagged-union
        /// actions as `.action_rejected`.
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

/// Evaluates optional `Model.witnessIsRejected(before, after, action) bool` for witness corpus classification.
/// Supports `*const State` or `State` for `before` and `after`, and `Action` or `*const Action` for
/// `action`. Returns `false` when `Model` does not declare `witnessIsRejected`.
fn isStepStateRejected(
    comptime Model: type,
    before_ptr: *const Model.State,
    after_ptr: *const Model.State,
    action: anytype,
) bool {
    if (!@hasDecl(Model, "witnessIsRejected")) return false;
    const func = Model.witnessIsRejected;
    const fn_info = switch (@typeInfo(@TypeOf(func))) {
        .@"fn" => |info| info,
        else => @compileError("bfs: " ++ @typeName(Model) ++ ".witnessIsRejected must be a function"),
    };
    comptime {
        if (fn_info.param_types.len != 3) {
            @compileError("bfs: " ++ @typeName(Model) ++ ".witnessIsRejected must accept 3 parameters (before, after, action)");
        }
        if (fn_info.return_type != bool) {
            @compileError("bfs: " ++ @typeName(Model) ++ ".witnessIsRejected must return bool");
        }
    }
    const ActionT = @TypeOf(action);
    const BeforeT = fn_info.param_types[0] orelse *const Model.State;
    const AfterT = fn_info.param_types[1] orelse *const Model.State;
    const ParamActionT = fn_info.param_types[2] orelse ActionT;
    const before_arg = if (BeforeT == *const Model.State)
        before_ptr
    else if (BeforeT == Model.State)
        before_ptr.*
    else
        @compileError("bfs: " ++ @typeName(Model) ++ ".witnessIsRejected `before` parameter must be *const State or State");
    const after_arg = if (AfterT == *const Model.State)
        after_ptr
    else if (AfterT == Model.State)
        after_ptr.*
    else
        @compileError("bfs: " ++ @typeName(Model) ++ ".witnessIsRejected `after` parameter must be *const State or State");
    const action_arg = if (ParamActionT == ActionT)
        action
    else if (ParamActionT == *const ActionT)
        &action
    else
        @compileError("bfs: " ++ @typeName(Model) ++ ".witnessIsRejected `action` parameter must be Action or *const Action");
    return func(before_arg, after_arg, action_arg);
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
                            if (isStepStateRejected(Model, &curr_state, &next_state, action)) {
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
                            } else if (!seen_accept[info.idx]) {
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

test {
    _ = @import("bfs_tests.zig");
}
