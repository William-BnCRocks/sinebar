const std = @import("std");
const auto_shrink = @import("auto_shrink.zig");
const bfs = @import("bfs.zig");
const shadow = @import("shadow.zig");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");

pub const MAX_ACTIONS: usize = 256;
pub const MAX_STATES: usize = 1 << 20;
pub const MAX_DEPTH: u32 = auto_shrink.MAX_TRACE_LEN - 1;
pub const MAX_RUNS: usize = 65_536;

pub const PreconditionError = error{PreconditionFailed};
pub const BoundsError = error{ InvalidStateBound, InvalidDepthBound, InvalidRunBound, InvalidRunLength };
pub const Error = auto_shrink.Error || BoundsError;

const spec_fields = [_][]const u8{
    "name",
    "State",
    "Action",
    "init",
    "actions",
    "transitions",
    "invariants",
    "terminal",
    "allow_deadlock",
};

fn containsName(comptime names: []const []const u8, comptime wanted: []const u8) bool {
    for (names) |name| {
        if (std.mem.eql(u8, name, wanted)) return true;
    }
    return false;
}

fn structFieldNames(comptime value: anytype, comptime what: []const u8) []const []const u8 {
    return switch (@typeInfo(@TypeOf(value))) {
        .@"struct" => |info| info.field_names,
        else => @compileError("verify: " ++ what ++ " must be a struct literal with named fields"),
    };
}

fn isFn(comptime value: anytype) bool {
    return @typeInfo(@TypeOf(value)) == .@"fn";
}

fn actionTagNames(comptime Action: type) []const []const u8 {
    return switch (@typeInfo(Action)) {
        .@"enum" => |info| info.field_names,
        .@"union" => |info| if (info.tag_type != null)
            info.field_names
        else
            @compileError("verify: Action union must be tagged: " ++ @typeName(Action)),
        else => @compileError("verify: Action must be an enum or tagged union: " ++ @typeName(Action)),
    };
}

fn validateSpec(comptime spec: anytype) void {
    @setEvalBranchQuota(100_000);
    const fields = structFieldNames(spec, "model spec");
    for (fields) |field| {
        if (!containsName(&spec_fields, field)) @compileError("verify: unknown model spec field '" ++ field ++ "'");
    }
    for ([_][]const u8{ "State", "Action", "init", "transitions", "invariants" }) |required| {
        if (!containsName(fields, required)) @compileError("verify: model spec is missing field '" ++ required ++ "'");
    }

    const tags = actionTagNames(spec.Action);
    const transitions = structFieldNames(spec.transitions, "transitions");
    for (tags) |tag| {
        if (!containsName(transitions, tag)) @compileError("verify: action '" ++ tag ++ "' has no transition");
    }
    for (transitions) |name| {
        if (!containsName(tags, name)) @compileError("verify: transition '" ++ name ++ "' does not name an action");
        const entry = @field(spec.transitions, name);
        if (isFn(entry)) continue;
        const parts = structFieldNames(entry, "transition '" ++ name ++ "'");
        if (!containsName(parts, "apply")) @compileError("verify: transition '" ++ name ++ "' is missing 'apply'");
        for (parts) |part| {
            if (!containsName(&.{ "requires", "apply" }, part)) {
                @compileError("verify: transition '" ++ name ++ "' has unknown field '" ++ part ++ "'");
            }
            if (!isFn(@field(entry, part))) {
                @compileError("verify: transition '" ++ name ++ "' field '" ++ part ++ "' must be a function");
            }
        }
    }

    const invariants = structFieldNames(spec.invariants, "invariants");
    if (invariants.len == 0) @compileError("verify: declare at least one invariant");
    for (invariants) |name| {
        if (!isFn(@field(spec.invariants, name))) @compileError("verify: invariant '" ++ name ++ "' must be a function");
    }
}

fn actionCount(comptime spec: anytype) usize {
    const len = if (@hasField(@TypeOf(spec), "actions"))
        spec.actions.len
    else switch (@typeInfo(spec.Action)) {
        .@"enum" => |info| info.field_names.len,
        else => @compileError("verify: union actions need an explicit 'actions' list"),
    };
    if (len == 0 or len > MAX_ACTIONS) @compileError("verify: 'actions' must hold 1 to MAX_ACTIONS entries");
    return len;
}

fn actionArray(comptime spec: anytype) [actionCount(spec)]spec.Action {
    var out: [actionCount(spec)]spec.Action = undefined;
    if (@hasField(@TypeOf(spec), "actions")) {
        for (&out, 0..) |*slot, idx| slot.* = spec.actions[idx];
    } else {
        for (&out, std.enums.values(spec.Action)) |*slot, action| slot.* = action;
    }
    return out;
}

fn callWithPayload(comptime func: anytype, state: anytype, payload: anytype) @typeInfo(@TypeOf(func)).@"fn".return_type.? {
    if (comptime @typeInfo(@TypeOf(func)).@"fn".param_types.len == 1) return func(state);
    return func(state, payload);
}

pub fn model(comptime spec: anytype) type {
    comptime validateSpec(spec);
    const SpecT = @TypeOf(spec);
    const declared_actions = actionArray(spec);
    return struct {
        pub const State = spec.State;
        pub const Action = spec.Action;
        pub const name: []const u8 = if (@hasField(SpecT, "name")) spec.name else "model";
        pub const action_domain: []const Action = &declared_actions;
        pub const max_actions: usize = action_domain.len;

        pub fn init() State {
            return spec.init;
        }

        fn tagEnabled(comptime tag_name: []const u8, state: *const State, payload: anytype) bool {
            const entry = @field(spec.transitions, tag_name);
            if (comptime isFn(entry)) return true;
            if (comptime !@hasField(@TypeOf(entry), "requires")) return true;
            return callWithPayload(entry.requires, state, payload);
        }

        fn applyTag(comptime tag_name: []const u8, state: *State, payload: anytype) void {
            const entry = @field(spec.transitions, tag_name);
            callWithPayload(if (comptime isFn(entry)) entry else entry.apply, state, payload);
        }

        pub fn isEnabled(state: *const State, action: Action) bool {
            if (comptime @typeInfo(Action) == .@"enum") {
                switch (action) {
                    inline else => |tag| return tagEnabled(@tagName(tag), state, {}),
                }
            } else {
                switch (action) {
                    inline else => |payload, tag| return tagEnabled(@tagName(tag), state, payload),
                }
            }
        }

        pub fn actions(state: *const State, out: []Action) []const Action {
            std.debug.assert(out.len >= max_actions);
            var len: usize = 0;
            for (action_domain) |action| {
                if (!isEnabled(state, action)) continue;
                out[len] = action;
                len += 1;
            }
            return out[0..len];
        }

        pub fn step(state: *State, action: Action) PreconditionError!void {
            if (!isEnabled(state, action)) return error.PreconditionFailed;
            if (comptime @typeInfo(Action) == .@"enum") {
                switch (action) {
                    inline else => |tag| applyTag(@tagName(tag), state, {}),
                }
            } else {
                switch (action) {
                    inline else => |payload, tag| applyTag(@tagName(tag), state, payload),
                }
            }
        }

        pub fn checkInvariants(state: *const State) ?[]const u8 {
            inline for (@typeInfo(@TypeOf(spec.invariants)).@"struct".field_names) |invariant| {
                if (!@field(spec.invariants, invariant)(state)) return invariant;
            }
            return null;
        }

        pub fn isTerminal(state: *const State) bool {
            if (comptime @hasField(SpecT, "terminal")) {
                if (spec.terminal(state)) return true;
            }
            if (comptime @hasField(SpecT, "allow_deadlock") and spec.allow_deadlock) {
                for (action_domain) |action| {
                    if (isEnabled(state, action)) return false;
                }
                return true;
            }
            return false;
        }
    };
}

pub fn ModelSut(comptime Model: type) type {
    return struct {
        const Self = @This();

        state: Model.State,

        pub fn init() Self {
            return .{ .state = Model.init() };
        }

        pub fn step(self: *Self, action: Model.Action) @typeInfo(@TypeOf(Model.step)).@"fn".return_type.? {
            return Model.step(&self.state, action);
        }

        pub fn projectToModel(self: *const Self) Model.State {
            return self.state;
        }
    };
}

pub const Outcome = enum {
    verified,
    bound_reached,
    failed,
};

pub const Engine = enum {
    bfs,
    shadow,
};

pub fn Report(comptime Model: type) type {
    return struct {
        const Self = @This();
        pub const Counterexample = auto_shrink.Counterexample(Model.Action);

        outcome: Outcome,
        engine: Engine,
        explored_states: usize = 0,
        explored_transitions: usize = 0,
        max_depth_reached: u32 = 0,
        runs: usize = 0,
        failing_seed: ?u64 = null,
        counterexample: ?Counterexample = null,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            if (self.counterexample) |*found| found.deinit(allocator);
            self.counterexample = null;
        }

        pub fn failingInvariant(self: *const Self) ?[]const u8 {
            if (self.counterexample) |*found| return found.failingInvariant();
            return null;
        }

        pub fn expectNoFailure(self: *const Self) error{CounterexampleFound}!void {
            if (self.outcome == .failed) return error.CounterexampleFound;
        }

        pub fn writeSummary(self: *const Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("verify '{s}' engine={s} outcome={s}", .{
                Model.name,
                @tagName(self.engine),
                @tagName(self.outcome),
            });
            switch (self.engine) {
                .bfs => try writer.print(" states={d} transitions={d} depth={d}\n", .{
                    self.explored_states,
                    self.explored_transitions,
                    self.max_depth_reached,
                }),
                .shadow => {
                    try writer.print(" runs={d}", .{self.runs});
                    if (self.failing_seed) |seed| try writer.print(" seed=0x{x}", .{seed});
                    try writer.writeByte('\n');
                },
            }
            if (self.counterexample) |*found| try found.writeSummary(writer);
        }
    };
}

pub const Options = struct {
    max_states: usize = 4096,
    max_depth: u32 = 32,
    max_stutter_steps: u32 = 0,
    shrink: auto_shrink.Config = .{},
};

pub fn verify(comptime Model: type, allocator: std.mem.Allocator, options: Options) Error!Report(Model) {
    if (options.max_states == 0 or options.max_states > MAX_STATES) return error.InvalidStateBound;
    if (options.max_depth > MAX_DEPTH) return error.InvalidDepthBound;

    const Checker = bfs.BfsModelChecker(Model, Model.Action);
    const Shrinker = auto_shrink.BfsShrinker(Model, Model.Action);
    const config: Checker.Config = .{
        .max_states = options.max_states,
        .max_depth = options.max_depth,
        .max_stutter_steps = options.max_stutter_steps,
    };
    var result = try Checker.check(allocator, config);
    defer result.deinit(allocator);

    var report: Report(Model) = .{
        .outcome = if (result.status == .completed) .verified else .bound_reached,
        .engine = .bfs,
        .explored_states = result.explored_states,
        .explored_transitions = result.explored_transitions,
        .max_depth_reached = result.max_depth_reached,
    };
    if (Shrinker.signatureOf(result.status, result.failed_invariant)) |signature| {
        report.outcome = .failed;
        report.counterexample = try Shrinker.shrinkFailure(
            allocator,
            result.counterexample,
            signature,
            config,
            options.shrink,
        );
    }
    return report;
}

pub const ShadowOptions = struct {
    seed: u64 = 0x517e_ba70_7e51_0001,
    runs: usize = 64,
    steps_per_run: usize = 64,
    shadow: shadow.ShadowConfig = .{},
    shrink: auto_shrink.Config = .{},
};

pub fn verifyShadow(
    comptime Model: type,
    comptime Sut: type,
    allocator: std.mem.Allocator,
    options: ShadowOptions,
) Error!Report(Model) {
    if (options.runs == 0 or options.runs > MAX_RUNS) return error.InvalidRunBound;
    if (options.steps_per_run == 0 or options.steps_per_run > auto_shrink.MAX_TRACE_LEN) return error.InvalidRunLength;

    const Shrinker = auto_shrink.ShadowShrinker(Model, Sut, Model.Action);

    var shadow_config = options.shadow;
    if (shadow_config.backing_allocator == null) shadow_config.backing_allocator = allocator;
    if (shadow_config.replay_allocator == null) shadow_config.replay_allocator = allocator;

    const steps = try allocator.alloc(trace.TraceStep(Model.Action), options.steps_per_run);
    defer allocator.free(steps);

    for (0..options.runs) |run| {
        const seed = options.seed +% run;
        var prng = std.Random.SplitMix64.init(seed);
        for (steps) |*step| {
            const index: usize = @intCast(prng.next() % Model.action_domain.len);
            const action = Model.action_domain[index];
            step.* = .{ .action = action, .fault_plan = bfs.faultPlanForAction(Model, action) };
        }
        const walk = try Shrinker.runWalk(steps, shadow_config);
        const signature: shrink.FailureSignature = walk.signature orelse continue;
        return .{
            .outcome = .failed,
            .engine = .shadow,
            .runs = run + 1,
            .failing_seed = seed,
            .counterexample = try Shrinker.shrinkFailure(
                allocator,
                steps[0..walk.steps_executed],
                signature,
                shadow_config,
                options.shrink,
            ),
        };
    }
    return .{ .outcome = .bound_reached, .engine = .shadow, .runs = options.runs };
}

pub fn verifyWalks(comptime Model: type, allocator: std.mem.Allocator, options: ShadowOptions) Error!Report(Model) {
    return verifyShadow(Model, ModelSut(Model), allocator, options);
}

test {
    _ = @import("verify_tests.zig");
}
