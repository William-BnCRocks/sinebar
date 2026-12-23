const std = @import("std");
const shadow = @import("shadow.zig");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");

pub const schema = "sinebar.replay.v1";
pub const max_file_bytes: usize = 64 * 1024 * 1024;

pub const Engine = enum { shadow, bfs };

pub const Minimality = enum {
    minimal,
    not_minimal,

    pub fn of(is_minimal: bool) Minimality {
        return if (is_minimal) .minimal else .not_minimal;
    }
};

pub const BfsLimits = struct {
    max_states: usize,
    max_depth: u32,
    max_stutter_steps: u32,
};

pub const Config = union(Engine) {
    shadow: shadow.ShadowConfig,
    bfs: BfsLimits,

    pub fn writeJson(self: Config, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .shadow => |config| try shadow.writeShadowConfigJson(writer, config),
            .bfs => |limits| try writer.print(
                "{{\"max_states\":{d},\"max_depth\":{d},\"max_stutter_steps\":{d}}}",
                .{ limits.max_states, limits.max_depth, limits.max_stutter_steps },
            ),
        }
    }
};

pub const Failure = struct {
    signature: shrink.FailureSignature,
    failed_step_index: ?usize,
};

pub const Verdict = enum {
    verbatim,
    not_canonical,
    signature_changed,
    failed_step_changed,
    no_failure,
};

pub const ParseError = error{ OutOfMemory, InvalidReplayFile, UnsupportedReplaySchema };

pub const Error = ParseError || trace.TraceDecodeError || std.Io.Writer.Error || shrink.ShrinkError || shadow.ModelReplayError || error{
    InvalidTraceBase64,
    InvalidShadowConfigJson,
    ScenarioMismatch,
    EngineMismatch,
    TraceTooLong,
    ShrinkBudgetTooLarge,
    OracleFailed,
};

pub fn Record(comptime Action: type) type {
    return struct {
        const Self = @This();

        scenario: []const u8,
        config: Config,
        action_seed: ?u64,
        minimality: Minimality,
        original_len: usize,
        shrink_evaluations: usize,
        shrink_budget: usize,
        failure: Failure,
        steps: []const trace.TraceStep(Action),

        pub fn writeJson(self: Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("{{\n\"schema\":\"{s}\",\n\"scenario\":", .{schema});
            try trace.writeJsonString(writer, self.scenario);
            try writer.print(",\n\"engine\":\"{s}\",\n\"action_seed\":", .{@tagName(self.config)});
            if (self.action_seed) |seed| {
                try writer.print("\"{d}\"", .{seed});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\n\"config\":");
            try self.config.writeJson(writer);
            try writer.print(
                ",\n\"minimality\":\"{s}\",\n\"original_len\":{d},\n\"shrink_evaluations\":{d},\n\"shrink_budget\":{d},\n\"failed_step_index\":",
                .{ @tagName(self.minimality), self.original_len, self.shrink_evaluations, self.shrink_budget },
            );
            if (self.failure.failed_step_index) |index| {
                try writer.print("{d}", .{index});
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\n\"signature\":");
            try self.failure.signature.writeJson(writer);
            try writer.writeAll(",\n\"trace\":");
            try trace.writeTraceJson(Action, writer, self.steps);
            try writer.writeAll("\n}\n");
        }

        pub fn toOwnedBytes(self: Self, allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
            var out: std.Io.Writer.Allocating = .init(allocator);
            defer out.deinit();
            self.writeJson(&out.writer) catch return error.OutOfMemory;
            return out.toOwnedSlice();
        }
    };
}

pub const File = struct {
    bytes: []const u8,
    parsed: std.json.Parsed(std.json.Value),
    scenario: []const u8,
    engine: Engine,

    pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) ParseError!File {
        if (bytes.len > max_file_bytes) return error.InvalidReplayFile;
        var parsed = std.json.parseFromSlice(std.json.Value, allocator, bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidReplayFile,
        };
        errdefer parsed.deinit();
        if (!std.mem.eql(u8, try stringField(parsed.value, "schema"), schema)) return error.UnsupportedReplaySchema;
        return .{
            .bytes = bytes,
            .parsed = parsed,
            .scenario = try stringField(parsed.value, "scenario"),
            .engine = try enumField(Engine, parsed.value, "engine"),
        };
    }

    pub fn deinit(self: *File) void {
        self.parsed.deinit();
    }

    fn config(self: *const File, base: Config) error{ InvalidReplayFile, InvalidShadowConfigJson }!Config {
        const value = try field(self.parsed.value, "config");
        return switch (base) {
            .shadow => |shadow_base| .{ .shadow = try shadow.applyShadowConfigJson(shadow_base, value) },
            .bfs => .{ .bfs = .{
                .max_states = try intField(usize, value, "max_states"),
                .max_depth = try intField(u32, value, "max_depth"),
                .max_stutter_steps = try intField(u32, value, "max_stutter_steps"),
            } },
        };
    }
};

fn field(value: std.json.Value, name: []const u8) error{InvalidReplayFile}!std.json.Value {
    if (value != .object) return error.InvalidReplayFile;
    return value.object.get(name) orelse error.InvalidReplayFile;
}

fn stringField(value: std.json.Value, name: []const u8) error{InvalidReplayFile}![]const u8 {
    const found = try field(value, name);
    return if (found == .string) found.string else error.InvalidReplayFile;
}

fn enumField(comptime E: type, value: std.json.Value, name: []const u8) error{InvalidReplayFile}!E {
    return std.meta.stringToEnum(E, try stringField(value, name)) orelse error.InvalidReplayFile;
}

fn intField(comptime T: type, value: std.json.Value, name: []const u8) error{InvalidReplayFile}!T {
    const found = try field(value, name);
    if (found != .integer) return error.InvalidReplayFile;
    return std.math.cast(T, found.integer) orelse error.InvalidReplayFile;
}

fn optionalIndex(value: std.json.Value, name: []const u8) error{InvalidReplayFile}!?usize {
    if (try field(value, name) == .null) return null;
    return try intField(usize, value, name);
}

fn optionalSeed(value: std.json.Value) error{InvalidReplayFile}!?u64 {
    if (try field(value, "action_seed") == .null) return null;
    return std.fmt.parseInt(u64, try stringField(value, "action_seed"), 10) catch error.InvalidReplayFile;
}

pub fn Replayed(comptime Action: type) type {
    return struct {
        const Self = @This();

        verdict: Verdict,
        minimality: Minimality,
        observed: ?Failure,
        steps: []trace.TraceStep(Action),

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            if (self.observed) |*failure| failure.signature.deinitOwned(allocator);
        }
    };
}

pub fn run(
    comptime Action: type,
    allocator: std.mem.Allocator,
    file: *const File,
    scenario: []const u8,
    base_config: Config,
    comptime execute: anytype,
) Error!Replayed(Action) {
    const ExecuteReturn = @typeInfo(@TypeOf(execute)).@"fn".return_type.?;
    const is_fallible = comptime @typeInfo(ExecuteReturn) == .error_union;
    const execute_payload = if (is_fallible) @typeInfo(ExecuteReturn).error_union.payload else ExecuteReturn;
    if (execute_payload != ?Failure) @compileError("execute must return ?replay.Failure or replay.Error!?replay.Failure");

    if (!std.mem.eql(u8, file.scenario, scenario)) return error.ScenarioMismatch;
    if (file.engine != std.meta.activeTag(base_config)) return error.EngineMismatch;

    const root = file.parsed.value;
    const config = try file.config(base_config);
    const recorded_step = try optionalIndex(root, "failed_step_index");
    const recorded_signature = try field(root, "signature");
    const minimality = try enumField(Minimality, root, "minimality");
    const action_seed = try optionalSeed(root);
    const original_len = try intField(usize, root, "original_len");
    const shrink_evaluations = try intField(usize, root, "shrink_evaluations");
    const shrink_budget = try intField(usize, root, "shrink_budget");
    const steps = try trace.decodeTraceBase64(
        Action,
        allocator,
        try stringField(try field(root, "trace"), "sbtr_base64"),
    );
    errdefer allocator.free(steps);
    if (original_len < steps.len or shrink_evaluations > shrink_budget) return error.InvalidReplayFile;

    const maybe_failure = if (is_fallible) try execute(steps, config) else execute(steps, config);
    const transient = maybe_failure orelse
        return .{ .verdict = .no_failure, .minimality = minimality, .observed = null, .steps = steps };
    var observed: Failure = .{
        .signature = try transient.signature.dupe(allocator),
        .failed_step_index = transient.failed_step_index,
    };
    errdefer observed.signature.deinitOwned(allocator);

    const rendered = try (Record(Action){
        .scenario = scenario,
        .config = config,
        .action_seed = action_seed,
        .minimality = minimality,
        .original_len = original_len,
        .shrink_evaluations = shrink_evaluations,
        .shrink_budget = shrink_budget,
        .failure = observed,
        .steps = steps,
    }).toOwnedBytes(allocator);
    defer allocator.free(rendered);

    const verdict: Verdict = if (!observed.signature.matchesJson(recorded_signature))
        .signature_changed
    else if (observed.failed_step_index != recorded_step)
        .failed_step_changed
    else if (!std.mem.eql(u8, rendered, file.bytes))
        .not_canonical
    else
        .verbatim;
    return .{ .verdict = verdict, .minimality = minimality, .observed = observed, .steps = steps };
}
