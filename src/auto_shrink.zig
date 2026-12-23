const std = @import("std");
const bfs = @import("bfs.zig");
const env = @import("env.zig");
const shadow = @import("shadow.zig");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");

pub const MAX_SHRINK_STEPS: usize = 65_536;
pub const MAX_SHRINK_ROUNDS: usize = 64;
pub const MAX_TRACE_LEN: usize = 4096;

pub const deadlock_code = "deadlock";
pub const livelock_code = "livelock";

const deadlock_signature: shrink.FailureSignature = .{
    .failure_kind = .custom,
    .origin = .model,
    .error_code = deadlock_code,
};

pub const Config = struct {
    max_steps: usize = 4096,
    shrink_payloads: bool = true,
    shrink_fault_plans: bool = true,
    shrink_enum_tags: bool = false,
};

pub const Error = shrink.ShrinkError || shadow.ModelReplayError || error{
    TraceTooLong,
    ShrinkBudgetTooLarge,
    OracleFailed,
};

pub fn Counterexample(comptime Action: type) type {
    return struct {
        const Self = @This();
        pub const Step = trace.TraceStep(Action);

        steps: []Step,
        signature: shrink.FailureSignature,
        original_len: usize,
        shrink_steps: usize,
        is_minimal: bool,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            self.steps = &.{};
            self.signature.deinitOwned(allocator);
        }

        pub fn failingInvariant(self: *const Self) []const u8 {
            if (self.signature.failed_invariant_id.len > 0) return self.signature.failed_invariant_id;
            if (self.signature.error_code.len > 0) return self.signature.error_code;
            return @tagName(self.signature.failure_kind);
        }

        pub fn toSbtr(self: *const Self, allocator: std.mem.Allocator) trace.TraceError![]u8 {
            return exportSbtr(Action, allocator, self.steps);
        }

        pub fn writeSbtrBase64(
            self: *const Self,
            writer: *std.Io.Writer,
        ) (trace.TraceError || std.Io.Writer.Error)!void {
            return trace.writeTraceBase64(Action, writer, self.steps);
        }

        pub fn writeSummary(self: *const Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("failed '{s}': {d} -> {d} steps in {d} shrink steps (minimal={any})\n", .{
                self.failingInvariant(),
                self.original_len,
                self.steps.len,
                self.shrink_steps,
                self.is_minimal,
            });
            for (self.steps, 0..) |step, idx| {
                try writer.print("  [{d}] ", .{idx});
                try trace.writeJsonValue(Action, writer, step.action);
                try writer.writeByte('\n');
            }
        }
    };
}

pub fn exportSbtr(
    comptime Action: type,
    allocator: std.mem.Allocator,
    steps: []const trace.TraceStep(Action),
) trace.TraceError![]u8 {
    return trace.encodeTrace(Action, allocator, steps);
}

fn sameTag(comptime Action: type, a: Action, b: Action) bool {
    return switch (@typeInfo(Action)) {
        .@"union" => std.meta.activeTag(a) == std.meta.activeTag(b),
        .@"enum" => a == b,
        else => true,
    };
}

fn containsAction(comptime Action: type, actions: []const Action, wanted: Action) bool {
    for (actions) |action| {
        if (std.meta.eql(action, wanted)) return true;
    }
    return false;
}

fn runShrinker(
    comptime Action: type,
    allocator: std.mem.Allocator,
    steps: []const trace.TraceStep(Action),
    expected: ?shrink.FailureSignature,
    config: shrink.ShrinkConfig,
    context: anytype,
    comptime oracle: anytype,
) Error!shrink.ShrinkResult(Action) {
    return shrink.shrinkTrace(Action, allocator, steps, expected, config, context, oracle) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ZeroEvalBudget => error.ZeroEvalBudget,
        error.FailureNotReproduced => error.FailureNotReproduced,
        error.SignatureMismatch => error.SignatureMismatch,
        else => error.OracleFailed,
    };
}

fn matchingSignature(
    context: anytype,
    comptime oracle: anytype,
    steps: anytype,
    target: shrink.FailureSignature,
) error{ OutOfMemory, OracleFailed }!?shrink.FailureSignature {
    const outcome = oracle(context, steps);
    const signature: ?shrink.FailureSignature = if (@typeInfo(@TypeOf(outcome)) == .error_union)
        outcome catch |err| switch (@as(anyerror, err)) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.OracleFailed,
        }
    else
        outcome;
    const found = signature orelse return null;
    return if (found.eqlIgnoringTrigger(target)) found else null;
}

fn adoptTrigger(
    allocator: std.mem.Allocator,
    signature: *shrink.FailureSignature,
    trigger_id: []const u8,
) error{OutOfMemory}!void {
    if (std.mem.eql(u8, trigger_id, signature.trigger_id)) return;
    const copy: []const u8 = if (trigger_id.len > 0) try allocator.dupe(u8, trigger_id) else "";
    if (signature.trigger_id.len > 0) allocator.free(signature.trigger_id);
    signature.trigger_id = copy;
}

const PassOutcome = enum { unchanged, changed, exhausted };

fn substituteFromDomain(
    comptime Action: type,
    allocator: std.mem.Allocator,
    steps: []trace.TraceStep(Action),
    domain: []const Action,
    signature: *shrink.FailureSignature,
    config: Config,
    used: *usize,
    context: anytype,
    comptime oracle: anytype,
) error{ OutOfMemory, OracleFailed }!PassOutcome {
    var outcome: PassOutcome = .unchanged;
    for (steps) |*step| {
        const original = step.action;
        for (domain) |candidate| {
            if (std.meta.eql(candidate, original)) break;
            if (!config.shrink_enum_tags and !sameTag(Action, candidate, original)) continue;
            if (used.* >= config.max_steps) return .exhausted;
            used.* += 1;
            step.action = candidate;
            if (try matchingSignature(context, oracle, @as([]const trace.TraceStep(Action), steps), signature.*)) |found| {
                try adoptTrigger(allocator, signature, found.trigger_id);
                outcome = .changed;
                break;
            }
            step.action = original;
        }
    }
    return outcome;
}

pub fn shrinkWithOracle(
    comptime Action: type,
    allocator: std.mem.Allocator,
    original_steps: []const trace.TraceStep(Action),
    expected_signature: ?shrink.FailureSignature,
    domain: []const Action,
    config: Config,
    context: anytype,
    comptime oracle: anytype,
) Error!Counterexample(Action) {
    if (original_steps.len > MAX_TRACE_LEN) return error.TraceTooLong;
    if (config.max_steps > MAX_SHRINK_STEPS) return error.ShrinkBudgetTooLarge;

    const use_domain = config.shrink_payloads and domain.len > 0;
    var shrink_config: shrink.ShrinkConfig = .{
        .max_evals = config.max_steps,
        .shrink_fault_plans = config.shrink_fault_plans,
        .shrink_payloads = config.shrink_payloads and domain.len == 0,
        .shrink_enum_tags = config.shrink_enum_tags,
    };
    var best = try runShrinker(Action, allocator, original_steps, expected_signature, shrink_config, context, oracle);
    errdefer best.deinit(allocator);
    var used = best.evaluations;
    var is_minimal = !best.hit_eval_budget;

    if (use_domain and is_minimal) {
        is_minimal = false;
        for (0..MAX_SHRINK_ROUNDS) |_| {
            switch (try substituteFromDomain(Action, allocator, best.steps, domain, &best.signature, config, &used, context, oracle)) {
                .unchanged => {
                    is_minimal = true;
                    break;
                },
                .exhausted => break,
                .changed => {},
            }
            if (used >= config.max_steps) break;
            shrink_config.max_evals = config.max_steps - used;
            const next = try runShrinker(Action, allocator, best.steps, null, shrink_config, context, oracle);
            best.deinit(allocator);
            best = next;
            used += best.evaluations;
            if (best.hit_eval_budget) break;
        }
    }
    std.debug.assert(used <= config.max_steps);
    std.debug.assert(best.steps.len <= original_steps.len);

    const result: Counterexample(Action) = .{
        .steps = best.steps,
        .signature = best.signature,
        .original_len = original_steps.len,
        .shrink_steps = used,
        .is_minimal = is_minimal,
    };
    best.steps = &.{};
    best.signature = .{ .failure_kind = result.signature.failure_kind };
    best.deinit(allocator);
    return result;
}

fn actionDomain(comptime Model: type, comptime Action: type) []const Action {
    return if (@hasDecl(Model, "action_domain")) Model.action_domain else &.{};
}

pub fn ShadowShrinker(comptime Model: type, comptime Sut: type, comptime Action: type) type {
    const Runner = shadow.ShadowRunner(Model, Sut, Action);
    const max_actions: usize = if (@hasDecl(Model, "max_actions")) Model.max_actions else 64;
    return struct {
        pub const Boundary = enum { open, terminal, deadlock };

        pub const Walk = struct {
            signature: ?shrink.FailureSignature,
            steps_executed: usize,
            boundary: Boundary,
        };

        const ProbeError = shadow.ModelReplayError || error{TraceTooLong};

        const step_can_reject_plan = blk: {
            const step_info = @typeInfo(@TypeOf(Model.step)).@"fn";
            break :blk step_info.param_types.len > 2 and @typeInfo(step_info.return_type.?) == .error_union;
        };

        const BoundaryObserver = struct {
            steps: []const Runner.Step,
            config: shadow.ShadowConfig,
            clock: env.VirtualClock,
            executed: usize = 0,
            model_ooms: std.StaticBitSet(MAX_TRACE_LEN) = .empty,
            replayable: bool = true,
            boundary: Boundary = .open,
            probe_error: ?ProbeError = null,

            pub fn recordStep(self: *@This(), step: Runner.Step, model_oom: bool) void {
                if (self.executed < MAX_TRACE_LEN) {
                    self.model_ooms.setValue(self.executed, model_oom);
                } else {
                    self.replayable = false;
                }
                self.clock.advance(step.fault_plan.mono_delta_ns, step.fault_plan.wall_delta_ns);
                self.executed += 1;
            }

            pub fn observe(self: *@This(), state: *const Runner.State) void {
                self.boundary = self.boundaryOf(state) catch |err| {
                    self.probe_error = err;
                    return;
                };
            }

            pub fn shouldStop(self: *const @This()) bool {
                return self.boundary != .open or self.probe_error != null;
            }

            fn boundaryOf(self: *const @This(), state: *const Runner.State) ProbeError!Boundary {
                if (comptime @hasDecl(Model, "isTerminal")) {
                    if (bfs.isStateTerminal(Model, state)) return .terminal;
                }
                if (comptime @hasDecl(Model, "actions")) {
                    var actions_buf: [max_actions]Action = undefined;
                    const candidates = Model.actions(state, &actions_buf);
                    bfs.validateActionsSlice(Action, candidates, &actions_buf);
                    for (candidates) |action| {
                        if (try self.isActionEnabled(state, action)) return .open;
                    }
                    if (try self.isNextStepEnabled(state, candidates)) return .open;
                    return .deadlock;
                }
                return .open;
            }

            fn isActionEnabled(self: *const @This(), state: *const Runner.State, action: Action) ProbeError!bool {
                if (comptime @hasDecl(Model, "isEnabled")) return Model.isEnabled(state, action);
                return self.isStepEnabled(state, .{
                    .action = action,
                    .fault_plan = bfs.faultPlanForAction(Model, action),
                });
            }

            fn isNextStepEnabled(
                self: *const @This(),
                state: *const Runner.State,
                candidates: []const Action,
            ) ProbeError!bool {
                if (comptime !step_can_reject_plan or @hasDecl(Model, "isEnabled")) return false;
                if (self.executed >= self.steps.len) return false;
                const next = self.steps[self.executed];
                if (std.meta.eql(next.fault_plan, bfs.faultPlanForAction(Model, next.action))) return false;
                if (!containsAction(Action, candidates, next.action)) return false;
                return self.isStepEnabled(state, next);
            }

            fn isStepEnabled(self: *const @This(), state: *const Runner.State, candidate: Runner.Step) ProbeError!bool {
                if (comptime bfs.typeContainsMutablePointer(Runner.State, &.{})) {
                    if (!self.replayable) return error.TraceTooLong;
                }
                const step_error = try Runner.probeModelStep(
                    state,
                    self.clock,
                    self.steps[0..self.executed],
                    &self.model_ooms,
                    candidate,
                    self.config,
                );
                return !std.mem.eql(u8, step_error orelse return true, "PreconditionFailed");
            }
        };

        pub fn runWalk(steps: []const Runner.Step, shadow_config: shadow.ShadowConfig) Error!Walk {
            var observer: BoundaryObserver = .{
                .steps = steps,
                .config = shadow_config,
                .clock = .init(shadow_config.initial_mono_ns, shadow_config.initial_wall_ns),
            };
            const summary = Runner.runTraceWithObserver(steps, shadow_config, &observer);
            if (observer.probe_error) |err| return err;
            const stuck: ?shrink.FailureSignature = if (observer.boundary == .deadlock) deadlock_signature else null;
            return .{
                .signature = summary.signature() orelse stuck,
                .steps_executed = summary.steps_executed,
                .boundary = observer.boundary,
            };
        }

        pub fn shrinkOracle(shadow_config: shadow.ShadowConfig, steps: []const Runner.Step) Error!?shrink.FailureSignature {
            const walk = try runWalk(steps, Runner.shrinkOracleConfig(shadow_config));
            if (walk.boundary != .open and walk.steps_executed < steps.len) return null;
            return walk.signature;
        }

        pub fn shrinkFailure(
            allocator: std.mem.Allocator,
            steps: []const Runner.Step,
            expected_signature: ?shrink.FailureSignature,
            shadow_config: shadow.ShadowConfig,
            config: Config,
        ) Error!Counterexample(Action) {
            var oracle_config = shadow_config;
            if (oracle_config.replay_allocator == null) oracle_config.replay_allocator = allocator;
            return shrinkWithOracle(
                Action,
                allocator,
                steps,
                expected_signature,
                comptime actionDomain(Model, Action),
                config,
                oracle_config,
                shrinkOracle,
            );
        }
    };
}

pub fn BfsShrinker(comptime Model: type, comptime Action: type) type {
    const Checker = bfs.BfsModelChecker(Model, Action);
    const State = Model.State;
    const max_actions: usize = if (@hasDecl(Model, "max_actions")) Model.max_actions else 64;
    return struct {
        pub const Step = trace.TraceStep(Action);

        fn isAdmissible(config: Checker.Config, steps: []const Step) bool {
            var state: State = config.initial_state orelse Model.init();
            for (steps) |step| {
                var actions_buf: [max_actions]Action = undefined;
                if (!containsAction(Action, Model.actions(&state, &actions_buf), step.action)) return false;
                const single = [_]Step{step};
                const replay = bfs.replayTrace(Model, Action, &single, .{ .initial_state = state });
                switch (replay.status) {
                    .safety_violation => return true,
                    .rejected_step => return false,
                    else => state = replay.final_state,
                }
            }
            return true;
        }

        pub fn signatureOf(status: bfs.BfsStatus, failed_invariant: ?[]const u8) ?shrink.FailureSignature {
            return switch (status) {
                .safety_violation => .{
                    .failure_kind = .invariant_violation,
                    .origin = .model,
                    .failed_invariant_id = failed_invariant orelse "",
                },
                .deadlock => deadlock_signature,
                .livelock => .{ .failure_kind = .custom, .origin = .model, .error_code = livelock_code },
                else => null,
            };
        }

        pub fn shrinkOracle(config: Checker.Config, steps: []const Step) ?shrink.FailureSignature {
            if (!isAdmissible(config, steps)) return null;
            const replay = bfs.replayTrace(Model, Action, steps, config);
            return signatureOf(replay.status, replay.failed_invariant);
        }

        pub fn shrinkFailure(
            allocator: std.mem.Allocator,
            steps: []const Step,
            expected_signature: ?shrink.FailureSignature,
            bfs_config: Checker.Config,
            config: Config,
        ) Error!Counterexample(Action) {
            var bfs_shrink_config = config;
            bfs_shrink_config.shrink_fault_plans = false;
            return shrinkWithOracle(
                Action,
                allocator,
                steps,
                expected_signature,
                comptime actionDomain(Model, Action),
                bfs_shrink_config,
                bfs_config,
                shrinkOracle,
            );
        }
    };
}
