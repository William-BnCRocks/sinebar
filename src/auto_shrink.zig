const std = @import("std");
const bfs = @import("bfs.zig");
const shadow = @import("shadow.zig");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");

pub const MAX_SHRINK_STEPS: usize = 65_536;
pub const MAX_SHRINK_ROUNDS: usize = 64;
pub const MAX_TRACE_LEN: usize = 4096;

pub const deadlock_code = "deadlock";
pub const livelock_code = "livelock";

pub const Config = struct {
    max_steps: usize = 4096,
    shrink_payloads: bool = true,
    shrink_fault_plans: bool = true,
    shrink_enum_tags: bool = false,
};

pub const Error = shrink.ShrinkError || error{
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

fn oracleMatches(
    context: anytype,
    comptime oracle: anytype,
    steps: anytype,
    target: shrink.FailureSignature,
) error{OracleFailed}!bool {
    const outcome = oracle(context, steps);
    const signature: ?shrink.FailureSignature = if (@typeInfo(@TypeOf(outcome)) == .error_union)
        outcome catch return error.OracleFailed
    else
        outcome;
    const found = signature orelse return false;
    return found.eqlIgnoringTrigger(target);
}

const PassOutcome = enum { unchanged, changed, exhausted };

fn substituteFromDomain(
    comptime Action: type,
    steps: []trace.TraceStep(Action),
    domain: []const Action,
    target: shrink.FailureSignature,
    config: Config,
    used: *usize,
    context: anytype,
    comptime oracle: anytype,
) error{OracleFailed}!PassOutcome {
    var outcome: PassOutcome = .unchanged;
    for (steps) |*step| {
        const original = step.action;
        for (domain) |candidate| {
            if (std.meta.eql(candidate, original)) break;
            if (!config.shrink_enum_tags and !sameTag(Action, candidate, original)) continue;
            if (used.* >= config.max_steps) return .exhausted;
            used.* += 1;
            step.action = candidate;
            if (try oracleMatches(context, oracle, @as([]const trace.TraceStep(Action), steps), target)) {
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
            switch (try substituteFromDomain(Action, best.steps, domain, best.signature, config, &used, context, oracle)) {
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
    return struct {
        pub fn shrinkFailure(
            allocator: std.mem.Allocator,
            steps: []const Runner.Step,
            expected_signature: ?shrink.FailureSignature,
            shadow_config: shadow.ShadowConfig,
            config: Config,
        ) Error!Counterexample(Action) {
            return shrinkWithOracle(
                Action,
                allocator,
                steps,
                expected_signature,
                comptime actionDomain(Model, Action),
                config,
                shadow_config,
                Runner.shrinkOracle,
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
                .deadlock => .{ .failure_kind = .custom, .origin = .model, .error_code = deadlock_code },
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
