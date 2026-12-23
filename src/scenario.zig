const std = @import("std");
const auto_shrink = @import("auto_shrink.zig");
const bfs = @import("bfs.zig");
const replay = @import("replay.zig");
const shadow = @import("shadow.zig");
const trace = @import("trace.zig");
const verify = @import("verify.zig");

pub const RunOptions = struct {
    seed: ?u64 = null,
    shrink_budget: ?usize = null,
};

pub const Error = verify.Error || replay.Error || error{ SeedNotSupported, ReplayNotVerbatim };

pub const RunReport = struct {
    outcome: verify.Outcome,
    replay_file: ?[]u8 = null,

    pub fn deinit(self: *RunReport, allocator: std.mem.Allocator) void {
        if (self.replay_file) |bytes| allocator.free(bytes);
        self.replay_file = null;
    }
};

pub const Scenario = struct {
    name: []const u8,
    engine: replay.Engine,
    runFn: *const fn (std.mem.Allocator, RunOptions, *std.Io.Writer) Error!RunReport,
    replayFn: *const fn (std.mem.Allocator, *const replay.File, *std.Io.Writer) Error!replay.Verdict,

    pub fn run(
        self: Scenario,
        allocator: std.mem.Allocator,
        options: RunOptions,
        out: *std.Io.Writer,
    ) Error!RunReport {
        return self.runFn(allocator, options, out);
    }

    pub fn replayFile(
        self: Scenario,
        allocator: std.mem.Allocator,
        bytes: []const u8,
        out: *std.Io.Writer,
    ) Error!replay.Verdict {
        var file = try replay.File.parse(allocator, bytes);
        defer file.deinit();
        return self.replayFn(allocator, &file, out);
    }
};

pub fn find(scenarios: []const Scenario, name: []const u8) ?Scenario {
    for (scenarios) |scenario| {
        if (std.mem.eql(u8, scenario.name, name)) return scenario;
    }
    return null;
}

pub fn duplicateName(scenarios: []const Scenario) ?[]const u8 {
    for (scenarios, 0..) |scenario, index| {
        if (find(scenarios[0..index], scenario.name) != null) return scenario.name;
    }
    return null;
}

fn finish(
    comptime Model: type,
    comptime name: []const u8,
    allocator: std.mem.Allocator,
    report: *const verify.Report(Model),
    config: replay.Config,
    budget: usize,
    out: *std.Io.Writer,
    comptime execute: fn ([]const trace.TraceStep(Model.Action), replay.Config) replay.Error!?replay.Failure,
) Error!RunReport {
    try out.print("scenario '{s}'\n", .{name});
    try report.writeSummary(out);
    const found = if (report.counterexample) |*c| c else return .{ .outcome = report.outcome };

    const failure = (try execute(found.steps, config)) orelse return error.ReplayNotVerbatim;
    if (!failure.signature.eqlIgnoringTrigger(found.signature)) return error.ReplayNotVerbatim;
    const bytes = try (replay.Record(Model.Action){
        .scenario = name,
        .config = config,
        .action_seed = report.failing_seed,
        .minimality = .of(found.is_minimal),
        .original_len = found.original_len,
        .shrink_evaluations = found.shrink_steps,
        .shrink_budget = budget,
        .failure = .{ .signature = failure.signature, .failed_step_index = failure.failed_step_index },
        .steps = found.steps,
    }).toOwnedBytes(allocator);
    errdefer allocator.free(bytes);

    var file = try replay.File.parse(allocator, bytes);
    defer file.deinit();
    var checked = try replay.run(Model.Action, allocator, &file, name, config, execute);
    defer checked.deinit(allocator);
    if (checked.verdict != .verbatim) return error.ReplayNotVerbatim;
    return .{ .outcome = report.outcome, .replay_file = bytes };
}

fn writeReplay(
    comptime Action: type,
    name: []const u8,
    replayed: *const replay.Replayed(Action),
    out: *std.Io.Writer,
) std.Io.Writer.Error!void {
    try out.print("replay '{s}' verdict={s} minimality={s}\n", .{
        name,
        @tagName(replayed.verdict),
        @tagName(replayed.minimality),
    });
    if (replayed.observed) |failure| {
        try out.print("  failure: {f} failed_step={?d}\n", .{ failure.signature, failure.failed_step_index });
    }
    for (replayed.steps, 0..) |step, index| {
        try out.print("  [{d}] ", .{index});
        try trace.writeStepJson(Action, out, step);
        try out.writeByte('\n');
    }
}

pub fn bfsScenario(
    comptime name: []const u8,
    comptime Model: type,
    comptime options: verify.Options,
) Scenario {
    const Impl = struct {
        const Shrinker = auto_shrink.BfsShrinker(Model, Model.Action);
        const base: replay.Config = .{ .bfs = .{
            .max_states = options.max_states,
            .max_depth = options.max_depth,
            .max_stutter_steps = options.max_stutter_steps,
        } };

        fn execute(steps: []const trace.TraceStep(Model.Action), config: replay.Config) replay.Error!?replay.Failure {
            const result = bfs.replayEnabledTrace(Model, Model.Action, steps, .{
                .max_states = config.bfs.max_states,
                .max_depth = config.bfs.max_depth,
                .max_stutter_steps = config.bfs.max_stutter_steps,
            });
            return .{
                .signature = Shrinker.signatureOf(result.status, result.failed_invariant) orelse return null,
                .failed_step_index = result.failed_step_index,
            };
        }

        fn run(allocator: std.mem.Allocator, run_options: RunOptions, out: *std.Io.Writer) Error!RunReport {
            if (run_options.seed != null) return error.SeedNotSupported;
            var effective = options;
            if (run_options.shrink_budget) |budget| effective.shrink.max_steps = budget;
            var report = try verify.verify(Model, allocator, effective);
            defer report.deinit(allocator);
            return finish(Model, name, allocator, &report, base, effective.shrink.max_steps, out, execute);
        }

        fn replayOne(
            allocator: std.mem.Allocator,
            file: *const replay.File,
            out: *std.Io.Writer,
        ) Error!replay.Verdict {
            var replayed = try replay.run(Model.Action, allocator, file, name, base, execute);
            defer replayed.deinit(allocator);
            try writeReplay(Model.Action, name, &replayed, out);
            return replayed.verdict;
        }
    };
    return .{ .name = name, .engine = .bfs, .runFn = Impl.run, .replayFn = Impl.replayOne };
}

pub fn shadowScenario(
    comptime name: []const u8,
    comptime Model: type,
    comptime Sut: type,
    comptime options: verify.ShadowOptions,
) Scenario {
    const Impl = struct {
        const Runner = shadow.ShadowRunner(Model, Sut, Model.Action);
        const Shrinker = auto_shrink.ShadowShrinker(Model, Sut, Model.Action);

        fn execute(steps: []const trace.TraceStep(Model.Action), config: replay.Config) replay.Error!?replay.Failure {
            const walk = try Shrinker.runWalk(steps, config.shadow);
            if (walk.signature == null) return null;
            if (walk.boundary == .deadlock) {
                return .{
                    .signature = walk.signature.?,
                    .failed_step_index = if (walk.steps_executed == 0) null else walk.steps_executed - 1,
                };
            }
            const failure = Runner.runTrace(steps, config.shadow).failure orelse return null;
            return .{
                .signature = failure.signature,
                .failed_step_index = if (failure.initial_state_failure) null else failure.step_index,
            };
        }

        fn withAllocator(allocator: std.mem.Allocator) replay.Config {
            var config = options.shadow;
            if (config.backing_allocator == null) config.backing_allocator = allocator;
            if (config.replay_allocator == null) config.replay_allocator = allocator;
            return .{ .shadow = config };
        }

        fn run(allocator: std.mem.Allocator, run_options: RunOptions, out: *std.Io.Writer) Error!RunReport {
            var effective = options;
            if (run_options.seed) |seed| effective.seed = seed;
            if (run_options.shrink_budget) |budget| effective.shrink.max_steps = budget;
            const config = withAllocator(allocator);
            effective.shadow = config.shadow;
            var report = try verify.verifyShadow(Model, Sut, allocator, effective);
            defer report.deinit(allocator);
            return finish(Model, name, allocator, &report, config, effective.shrink.max_steps, out, execute);
        }

        fn replayOne(
            allocator: std.mem.Allocator,
            file: *const replay.File,
            out: *std.Io.Writer,
        ) Error!replay.Verdict {
            var replayed = try replay.run(Model.Action, allocator, file, name, withAllocator(allocator), execute);
            defer replayed.deinit(allocator);
            try writeReplay(Model.Action, name, &replayed, out);
            return replayed.verdict;
        }
    };
    return .{ .name = name, .engine = .shadow, .runFn = Impl.run, .replayFn = Impl.replayOne };
}

pub const ExitCode = enum(u8) {
    ok = 0,
    usage = 2,
    counterexample = 3,
    replay_mismatch = 4,
};

const usage_text =
    \\usage:
    \\  --list
    \\  --test <exact scenario name> [--seed <u64>] [--shrink-budget <n>] [--out <path>]
    \\  --replay <path>
    \\
;

const Command = struct {
    list: bool = false,
    test_name: ?[]const u8 = null,
    replay_path: ?[]const u8 = null,
    out_path: ?[]const u8 = null,
    options: RunOptions = .{},

    fn parse(args: []const []const u8) error{InvalidUsage}!Command {
        var command: Command = .{};
        var index: usize = 0;
        while (index < args.len) : (index += 1) {
            const flag = args[index];
            if (std.mem.eql(u8, flag, "--list")) {
                command.list = true;
                continue;
            }
            index += 1;
            if (index >= args.len) return error.InvalidUsage;
            const value = args[index];
            if (std.mem.eql(u8, flag, "--test") and command.test_name == null) {
                command.test_name = value;
            } else if (std.mem.eql(u8, flag, "--replay") and command.replay_path == null) {
                command.replay_path = value;
            } else if (std.mem.eql(u8, flag, "--out") and command.out_path == null) {
                command.out_path = value;
            } else if (std.mem.eql(u8, flag, "--seed") and command.options.seed == null) {
                command.options.seed = std.fmt.parseInt(u64, value, 0) catch return error.InvalidUsage;
            } else if (std.mem.eql(u8, flag, "--shrink-budget") and command.options.shrink_budget == null) {
                command.options.shrink_budget = std.fmt.parseInt(usize, value, 0) catch return error.InvalidUsage;
            } else return error.InvalidUsage;
        }
        const modes = @as(usize, @intFromBool(command.list)) +
            @intFromBool(command.test_name != null) +
            @intFromBool(command.replay_path != null);
        if (modes != 1) return error.InvalidUsage;
        const has_run_flags = command.out_path != null or
            command.options.seed != null or
            command.options.shrink_budget != null;
        if (has_run_flags and command.test_name == null) return error.InvalidUsage;
        return command;
    }
};

fn unknownScenario(scenarios: []const Scenario, name: []const u8, out: *std.Io.Writer) std.Io.Writer.Error!ExitCode {
    try out.print("error: no scenario is named '{s}'\n", .{name});
    for (scenarios) |scenario| {
        if (std.mem.find(u8, scenario.name, name) != null) try out.print("  similar: {s}\n", .{scenario.name});
    }
    return .usage;
}

pub fn runCli(
    allocator: std.mem.Allocator,
    scenarios: []const Scenario,
    args: []const []const u8,
    out: *std.Io.Writer,
    host: anytype,
) !ExitCode {
    if (duplicateName(scenarios)) |name| {
        try out.print("error: scenario name '{s}' is registered twice\n", .{name});
        return .usage;
    }
    const command = Command.parse(args) catch {
        try out.writeAll(usage_text);
        return .usage;
    };
    if (command.list) {
        for (scenarios) |scenario| try out.print("{s} {s}\n", .{ @tagName(scenario.engine), scenario.name });
        return .ok;
    }
    const started = host.nowNs();
    if (command.replay_path) |path| {
        const bytes = try host.readFile(allocator, path);
        defer allocator.free(bytes);
        var file = try replay.File.parse(allocator, bytes);
        defer file.deinit();
        const scenario = find(scenarios, file.scenario) orelse
            return unknownScenario(scenarios, file.scenario, out);
        const verdict = try scenario.replayFn(allocator, &file, out);
        try writeElapsed(out, started, host.nowNs());
        return if (verdict == .verbatim) .ok else .replay_mismatch;
    }

    const name = command.test_name.?;
    const scenario = find(scenarios, name) orelse return unknownScenario(scenarios, name, out);
    var report = try scenario.run(allocator, command.options, out);
    defer report.deinit(allocator);
    try writeElapsed(out, started, host.nowNs());
    const bytes = report.replay_file orelse {
        if (command.out_path) |path| try out.print("no counterexample, so {s} was not written\n", .{path});
        return .ok;
    };
    if (command.out_path) |path| {
        try host.writeFile(path, bytes);
        try out.print("replay file: {s}\n", .{path});
    } else {
        try out.writeAll("add --out <path> to save a replay file\n");
    }
    return .counterexample;
}

fn writeElapsed(out: *std.Io.Writer, started: u64, ended: u64) std.Io.Writer.Error!void {
    try out.print("scenarios_run=1 elapsed_us={d}\n", .{(ended -| started) / std.time.ns_per_us});
}

test {
    _ = @import("scenario_tests.zig");
}
