const std = @import("std");
const env = @import("env.zig");
const hash = @import("hash.zig");
const trace = @import("trace.zig");
const shrink = @import("shrink.zig");

pub const FailureKind = shrink.FailureKind;
pub const FailureSignature = shrink.FailureSignature;

/// Configuration for `ShadowRunner` executions.
pub const ShadowConfig = struct {
    seed: u64 = 0x517e_ba70_54ad_0001,
    initial_mono_ns: u64 = 0,
    initial_wall_ns: i64 = 0,
    /// When set, invokes paired `Model.initNearLimit(cfg)` and
    /// `Sut.initNearLimit(&env, cfg)` (or `Sut.initNearLimit(allocator, cfg)`)
    /// to test counter wraparound and fixed-capacity boundaries immediately.
    near_limit: ?env.NearLimitConfig = null,
    /// Optional backing allocator for `Env`. Defaults to `std.testing.allocator`
    /// inside `zig test` binaries.
    backing_allocator: ?std.mem.Allocator = null,
    /// Upper bound on steps decoded by `runFuzzBytes` / `runFuzzSmith`.
    max_fuzz_steps: usize = 64,
    /// Upper bound on raw bytes pulled from `*std.testing.Smith` per fuzz iteration.
    max_fuzz_bytes: u32 = 4096,
    /// Verify initial `SUT.projectToModel() == Model` and all `inv_*` predicates
    /// before executing step 0.
    check_initial_state: bool = true,
};

pub const FailureInfo = struct {
    step_index: usize,
    initial_state_failure: bool = false,
    signature: FailureSignature,
    oom_injected: bool = false,
};

pub const RunSummary = struct {
    passed: bool,
    steps_executed: usize,
    oom_injections: usize,
    expected_rejections: usize,
    failure: ?FailureInfo = null,

    pub fn signature(self: RunSummary) ?FailureSignature {
        if (self.failure) |f| return f.signature;
        return null;
    }
};

pub fn SeededRunResult(comptime Action: type) type {
    return struct {
        const Self = @This();

        summary: RunSummary,
        steps: []trace.TraceStep(Action),

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.steps);
            self.steps = &.{};
        }
    };
}

fn ModelStateType(comptime Model: type) type {
    if (@hasDecl(Model, "State")) return Model.State;
    return Model;
}

fn callStatePredicate(
    comptime ReturnT: type,
    comptime Container: type,
    comptime StateT: type,
    comptime decl_name: []const u8,
    state_ptr: *const StateT,
) ReturnT {
    const func = @field(Container, decl_name);
    const fn_info = @typeInfo(@TypeOf(func)).@"fn";
    if (fn_info.param_types.len != 1) {
        @compileError("shadow: " ++ @typeName(Container) ++ "." ++ decl_name ++ " must take exactly 1 parameter");
    }
    const ParamT = fn_info.param_types[0] orelse return func(state_ptr);
    if (ParamT == *const StateT) return func(state_ptr);
    if (ParamT == StateT) return func(state_ptr.*);
    @compileError("shadow: " ++ @typeName(Container) ++ "." ++ decl_name ++ " parameter must be *const State or State");
}

fn checkModelInvariants(comptime Model: type, comptime StateT: type, state_ptr: *const StateT) ?[]const u8 {
    const model_info = @typeInfo(Model);
    if (model_info != .@"struct") {
        @compileError("shadow: Model must be a struct container: " ++ @typeName(Model));
    }
    inline for (model_info.@"struct".decl_names) |decl_name| {
        if (comptime std.mem.startsWith(u8, decl_name, "inv_")) {
            const ok = callStatePredicate(bool, Model, StateT, decl_name, state_ptr);
            if (!ok) return decl_name;
        }
    }
    if (@hasDecl(Model, "checkInvariants")) {
        return callStatePredicate(?[]const u8, Model, StateT, "checkInvariants", state_ptr);
    }
    return null;
}

fn checkSutInvariants(comptime Sut: type, sut_ptr: *const Sut) ?[]const u8 {
    const sut_info = @typeInfo(Sut);
    if (sut_info != .@"struct") return null;
    if (@hasDecl(Sut, "checkInvariants")) {
        return callStatePredicate(?[]const u8, Sut, Sut, "checkInvariants", sut_ptr);
    }
    return null;
}

fn initModel(comptime Model: type, comptime StateT: type, near_limit: ?env.NearLimitConfig) StateT {
    if (near_limit) |cfg| {
        if (comptime @hasDecl(Model, "initNearLimit")) {
            return Model.initNearLimit(cfg);
        }
        @panic("ShadowRunner: near_limit configured but Model does not declare initNearLimit");
    }
    return Model.init();
}

fn initSut(comptime Sut: type, env_ptr: *env.Env, near_limit: ?env.NearLimitConfig) anyerror!Sut {
    if (near_limit) |cfg| {
        if (comptime !@hasDecl(Sut, "initNearLimit")) {
            @panic("ShadowRunner: near_limit configured but Sut does not declare initNearLimit");
        }
        const fn_info = @typeInfo(@TypeOf(Sut.initNearLimit)).@"fn";
        if (fn_info.param_types.len != 2) {
            @compileError("shadow: Sut.initNearLimit must take (*Env, NearLimitConfig) or (std.mem.Allocator, NearLimitConfig)");
        }
        const FirstParam = fn_info.param_types[0].?;
        const RetT = fn_info.return_type.?;
        const is_err = @typeInfo(RetT) == .error_union;
        if (FirstParam == *env.Env) {
            return if (is_err) try Sut.initNearLimit(env_ptr, cfg) else Sut.initNearLimit(env_ptr, cfg);
        } else if (FirstParam == std.mem.Allocator) {
            return if (is_err) try Sut.initNearLimit(env_ptr.allocator(), cfg) else Sut.initNearLimit(env_ptr.allocator(), cfg);
        }
        @compileError("shadow: Sut.initNearLimit first parameter must be *Env or std.mem.Allocator");
    }

    const fn_info = @typeInfo(@TypeOf(Sut.init)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_err = @typeInfo(RetT) == .error_union;
    if (fn_info.param_types.len == 0) {
        return if (is_err) try Sut.init() else Sut.init();
    } else if (fn_info.param_types.len == 1) {
        const FirstParam = fn_info.param_types[0].?;
        if (FirstParam == *env.Env) {
            return if (is_err) try Sut.init(env_ptr) else Sut.init(env_ptr);
        } else if (FirstParam == std.mem.Allocator) {
            return if (is_err) try Sut.init(env_ptr.allocator()) else Sut.init(env_ptr.allocator());
        }
        @compileError("shadow: Sut.init parameter must be *Env or std.mem.Allocator");
    }
    @compileError("shadow: Sut.init must take 0 or 1 parameters");
}

fn deinitSut(comptime Sut: type, sut_ptr: *Sut) void {
    if (comptime @hasDecl(Sut, "deinit")) {
        sut_ptr.deinit();
    }
}

fn callSutStep(comptime Sut: type, comptime Action: type, sut_ptr: *Sut, env_ptr: *env.Env, action: Action) ?[]const u8 {
    const fn_info = @typeInfo(@TypeOf(Sut.step)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_err = @typeInfo(RetT) == .error_union;

    if (fn_info.param_types.len == 3) {
        if (is_err) {
            sut_ptr.step(env_ptr, action) catch |err| return @errorName(err);
        } else {
            sut_ptr.step(env_ptr, action);
        }
        return null;
    } else if (fn_info.param_types.len == 2) {
        if (is_err) {
            sut_ptr.step(action) catch |err| return @errorName(err);
        } else {
            sut_ptr.step(action);
        }
        return null;
    }
    @compileError("shadow: Sut.step must take (*Sut, *Env, Action) or (*Sut, Action)");
}

fn callModelStep(
    comptime Model: type,
    comptime StateT: type,
    comptime Action: type,
    state_ptr: *StateT,
    clock_ptr: *const env.VirtualClock,
    faults_ptr: *env.StepFaultCursor,
    action: Action,
) ?[]const u8 {
    const fn_info = @typeInfo(@TypeOf(Model.step)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_err = @typeInfo(RetT) == .error_union;

    if (fn_info.param_types.len == 2) {
        if (is_err) {
            Model.step(state_ptr, action) catch |err| return @errorName(err);
        } else {
            Model.step(state_ptr, action);
        }
        return null;
    } else if (fn_info.param_types.len == 3) {
        const MidParam = fn_info.param_types[1].?;
        if (MidParam == *const env.VirtualClock) {
            if (is_err) {
                Model.step(state_ptr, clock_ptr, action) catch |err| return @errorName(err);
            } else {
                Model.step(state_ptr, clock_ptr, action);
            }
            return null;
        } else if (MidParam == *env.StepFaultCursor or MidParam == *const env.StepFaultCursor) {
            if (is_err) {
                Model.step(state_ptr, faults_ptr, action) catch |err| return @errorName(err);
            } else {
                Model.step(state_ptr, faults_ptr, action);
            }
            return null;
        }
        @compileError("shadow: 3-arg Model.step middle parameter must be *const VirtualClock or *StepFaultCursor");
    } else if (fn_info.param_types.len == 4) {
        if (is_err) {
            Model.step(state_ptr, clock_ptr, faults_ptr, action) catch |err| return @errorName(err);
        } else {
            Model.step(state_ptr, clock_ptr, faults_ptr, action);
        }
        return null;
    }
    @compileError("shadow: Model.step must take 2, 3, or 4 parameters");
}

fn callModelOnOom(comptime Model: type, comptime StateT: type, comptime Action: type, state_ptr: *StateT, action: Action) void {
    if (comptime @hasDecl(Model, "onOom")) {
        const fn_info = @typeInfo(@TypeOf(Model.onOom)).@"fn";
        if (fn_info.param_types.len == 2) {
            Model.onOom(state_ptr, action);
        } else if (fn_info.param_types.len == 1) {
            Model.onOom(state_ptr);
        } else {
            @compileError("shadow: Model.onOom must take (*State, Action) or (*State)");
        }
    }
}

/// Two-tier verification runner that steps a pure reference `Model` alongside a
/// mutable `Sut` under a deterministic `Env` seam.
///
/// Enforces:
/// - Paired `init` / `initNearLimit(NearLimitConfig)` construction.
/// - Model-driven rejection atomicity: invalid actions are fed to both `Model`
///   and `Sut` (never filtered out), asserting identical error names and
///   `canonicalEql(sut.projectToModel(), model)` after every step.
/// - Step-scoped OOM, stream, disk, and dual-clock fault injection via
///   `Env.beginStep` / `Env.endStep`, verifying both zero leaks and valid
///   post-OOM domain state.
/// - Direct integration with `shrink.shrinkTrace` and `std.testing.fuzz`.
pub fn ShadowRunner(comptime Model: type, comptime Sut: type, comptime Action: type) type {
    const StateT = ModelStateType(Model);
    comptime {
        if (!trace.isSerializableActionType(Action)) {
            @compileError("shadow: Action must be a serializable value type: " ++ @typeName(Action));
        }
        if (!hash.isCanonicalType(StateT)) {
            @compileError("shadow: Model state must be a canonical hashable type: " ++ @typeName(StateT));
        }
        if (!@hasDecl(Model, "init")) {
            @compileError("shadow: Model must declare pub fn init()");
        }
        if (!@hasDecl(Model, "step")) {
            @compileError("shadow: Model must declare pub fn step(...)");
        }
        if (!@hasDecl(Sut, "init")) {
            @compileError("shadow: Sut must declare pub fn init(...)");
        }
        if (!@hasDecl(Sut, "step")) {
            @compileError("shadow: Sut must declare pub fn step(...)");
        }
        if (!@hasDecl(Sut, "projectToModel")) {
            @compileError("shadow: Sut must declare pub fn projectToModel(*const Sut) State");
        }
    }

    return struct {
        const Self = @This();
        pub const State = StateT;
        pub const Step = trace.TraceStep(Action);

        pub const FuzzContext = struct {
            allocator: std.mem.Allocator,
            config: ShadowConfig = .{},
        };

        /// Executes `steps` against a fresh `(Env, Model, Sut)` triple, verifying
        /// outcome parity, projected-state equality, and all `inv_*` predicates
        /// after every step.
        pub fn runTrace(steps: []const Step, config: ShadowConfig) RunSummary {
            var env_inst = env.Env.init(.{
                .seed = config.seed,
                .backing_allocator = config.backing_allocator,
                .initial_mono_ns = config.initial_mono_ns,
                .initial_wall_ns = config.initial_wall_ns,
            });

            var model = initModel(Model, StateT, config.near_limit);
            var sut = initSut(Sut, &env_inst, config.near_limit) catch |err| {
                return .{
                    .passed = false,
                    .steps_executed = 0,
                    .oom_injections = 0,
                    .expected_rejections = 0,
                    .failure = .{
                        .step_index = 0,
                        .initial_state_failure = true,
                        .signature = .{
                            .failure_kind = .startup_error,
                            .error_code = @errorName(err),
                        },
                    },
                };
            };
            defer {
                env_inst.alloc.disarm();
                env_inst.alloc.clearOdometer();
                deinitSut(Sut, &sut);
            }

            if (config.check_initial_state) {
                const init_proj = sut.projectToModel();
                if (!hash.canonicalEql(init_proj, model)) {
                    return .{
                        .passed = false,
                        .steps_executed = 0,
                        .oom_injections = 0,
                        .expected_rejections = 0,
                        .failure = .{
                            .step_index = 0,
                            .initial_state_failure = true,
                            .signature = .{ .failure_kind = .state_mismatch },
                        },
                    };
                }
                if (checkModelInvariants(Model, StateT, &model)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = 0,
                        .oom_injections = 0,
                        .expected_rejections = 0,
                        .failure = .{
                            .step_index = 0,
                            .initial_state_failure = true,
                            .signature = .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = inv_name,
                            },
                        },
                    };
                }
                if (checkSutInvariants(Sut, &sut)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = 0,
                        .oom_injections = 0,
                        .expected_rejections = 0,
                        .failure = .{
                            .step_index = 0,
                            .initial_state_failure = true,
                            .signature = .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = inv_name,
                            },
                        },
                    };
                }
            }

            var oom_injections: usize = 0;
            var expected_rejections: usize = 0;

            for (steps, 0..) |step, idx| {
                env_inst.beginStep(step.fault_plan);
                const sut_err = callSutStep(Sut, Action, &sut, &env_inst, step.action);
                const odo = env_inst.endStep();

                const is_injected_oom = odo.oom_injected and
                    sut_err != null and
                    std.mem.eql(u8, sut_err.?, "OutOfMemory");

                if (is_injected_oom) {
                    oom_injections += 1;
                    callModelOnOom(Model, StateT, Action, &model, step.action);

                    const projected = sut.projectToModel();
                    if (!hash.canonicalEql(projected, model)) {
                        return .{
                            .passed = false,
                            .steps_executed = idx + 1,
                            .oom_injections = oom_injections,
                            .expected_rejections = expected_rejections,
                            .failure = .{
                                .step_index = idx,
                                .oom_injected = true,
                                .signature = .{
                                    .failure_kind = .oom_corruption,
                                    .error_code = "OutOfMemory",
                                },
                            },
                        };
                    }
                    if (checkModelInvariants(Model, StateT, &model)) |inv_name| {
                        return .{
                            .passed = false,
                            .steps_executed = idx + 1,
                            .oom_injections = oom_injections,
                            .expected_rejections = expected_rejections,
                            .failure = .{
                                .step_index = idx,
                                .oom_injected = true,
                                .signature = .{
                                    .failure_kind = .oom_corruption,
                                    .failed_invariant_id = inv_name,
                                    .error_code = "OutOfMemory",
                                },
                            },
                        };
                    }
                    if (checkSutInvariants(Sut, &sut)) |inv_name| {
                        return .{
                            .passed = false,
                            .steps_executed = idx + 1,
                            .oom_injections = oom_injections,
                            .expected_rejections = expected_rejections,
                            .failure = .{
                                .step_index = idx,
                                .oom_injected = true,
                                .signature = .{
                                    .failure_kind = .oom_corruption,
                                    .failed_invariant_id = inv_name,
                                    .error_code = "OutOfMemory",
                                },
                            },
                        };
                    }
                    continue;
                }

                var model_faults: env.StepFaultCursor = .{};
                model_faults.reset(step.fault_plan);
                const model_err = callModelStep(
                    Model,
                    StateT,
                    Action,
                    &model,
                    &env_inst.clock,
                    &model_faults,
                    step.action,
                );

                if (model_err == null and sut_err != null) {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections,
                        .expected_rejections = expected_rejections,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = odo.oom_injected,
                            .signature = .{
                                .failure_kind = .unexpected_sut_error,
                                .error_code = sut_err.?,
                            },
                        },
                    };
                }
                if (model_err != null and sut_err == null) {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections,
                        .expected_rejections = expected_rejections,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = odo.oom_injected,
                            .signature = .{
                                .failure_kind = .missing_expected_error,
                                .error_code = model_err.?,
                            },
                        },
                    };
                }
                if (model_err != null and sut_err != null) {
                    if (!std.mem.eql(u8, model_err.?, sut_err.?)) {
                        return .{
                            .passed = false,
                            .steps_executed = idx + 1,
                            .oom_injections = oom_injections,
                            .expected_rejections = expected_rejections,
                            .failure = .{
                                .step_index = idx,
                                .oom_injected = odo.oom_injected,
                                .signature = .{
                                    .failure_kind = .error_mismatch,
                                    .error_code = sut_err.?,
                                },
                            },
                        };
                    }
                    expected_rejections += 1;
                }

                const projected = sut.projectToModel();
                if (!hash.canonicalEql(projected, model)) {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections,
                        .expected_rejections = expected_rejections,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = odo.oom_injected,
                            .signature = .{ .failure_kind = .state_mismatch },
                        },
                    };
                }

                if (checkModelInvariants(Model, StateT, &model)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections,
                        .expected_rejections = expected_rejections,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = odo.oom_injected,
                            .signature = .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = inv_name,
                            },
                        },
                    };
                }
                if (checkSutInvariants(Sut, &sut)) |inv_name| {
                    return .{
                        .passed = false,
                        .steps_executed = idx + 1,
                        .oom_injections = oom_injections,
                        .expected_rejections = expected_rejections,
                        .failure = .{
                            .step_index = idx,
                            .oom_injected = odo.oom_injected,
                            .signature = .{
                                .failure_kind = .invariant_violation,
                                .failed_invariant_id = inv_name,
                            },
                        },
                    };
                }
            }

            return .{
                .passed = true,
                .steps_executed = steps.len,
                .oom_injections = oom_injections,
                .expected_rejections = expected_rejections,
            };
        }

        /// Oracle adapter suitable for passing directly to `shrink.shrinkTrace`.
        pub fn shrinkOracle(config: ShadowConfig, steps: []const Step) ?FailureSignature {
            return runTrace(steps, config).signature();
        }

        /// Convenience wrapper that shrinks a failing trace while locking onto
        /// the original `FailureSignature`.
        pub fn shrinkFailure(
            allocator: std.mem.Allocator,
            original_steps: []const Step,
            expected_signature: ?FailureSignature,
            shadow_config: ShadowConfig,
            shrink_config: shrink.ShrinkConfig,
        ) anyerror!shrink.ShrinkResult(Action) {
            return shrink.shrinkTrace(
                Action,
                allocator,
                original_steps,
                expected_signature,
                shrink_config,
                shadow_config,
                shrinkOracle,
            );
        }

        /// Generates a deterministic `SplitMix64`-driven trace of `step_count`
        /// steps via `nextStep(gen_ctx, &prng, step_idx)` and executes it under
        /// `runTrace`. On failure, the returned `steps` slice is trimmed to the
        /// exact failing prefix (`0..summary.steps_executed`).
        pub fn runSeeded(
            allocator: std.mem.Allocator,
            seed: u64,
            step_count: usize,
            config: ShadowConfig,
            gen_ctx: anytype,
            comptime nextStep: fn (ctx: @TypeOf(gen_ctx), prng: *std.Random.SplitMix64, step_idx: usize) Step,
        ) error{OutOfMemory}!SeededRunResult(Action) {
            var prng = std.Random.SplitMix64.init(seed);
            var generated = try allocator.alloc(Step, step_count);
            errdefer allocator.free(generated);

            for (0..step_count) |i| {
                generated[i] = nextStep(gen_ctx, &prng, i);
            }

            const summary = runTrace(generated, config);
            if (!summary.passed and summary.steps_executed < generated.len) {
                const prefix = try allocator.alloc(Step, summary.steps_executed);
                @memcpy(prefix, generated[0..summary.steps_executed]);
                allocator.free(generated);
                return .{
                    .summary = summary,
                    .steps = prefix,
                };
            }
            return .{
                .summary = summary,
                .steps = generated,
            };
        }

        /// Total, infallible `std.testing.fuzz` byte bridge: decodes arbitrary
        /// fuzz bytes into a bounded `TraceStep(Action)` stream and runs `runTrace`.
        pub fn runFuzzBytes(
            allocator: std.mem.Allocator,
            fuzz_bytes: []const u8,
            config: ShadowConfig,
        ) error{OutOfMemory}!RunSummary {
            const buf = try allocator.alloc(Step, config.max_fuzz_steps);
            defer allocator.free(buf);
            const steps = trace.decodeFuzzBytes(Action, fuzz_bytes, buf);
            return runTrace(steps, config);
        }

        /// Bridges Zig 0.17's `*std.testing.Smith` fuzzer handle into
        /// `runFuzzBytes` using a bounded byte slice.
        pub fn runFuzzSmith(
            allocator: std.mem.Allocator,
            smith: *std.testing.Smith,
            config: ShadowConfig,
        ) error{OutOfMemory}!RunSummary {
            const buf = try allocator.alloc(u8, config.max_fuzz_bytes);
            defer allocator.free(buf);
            const schema_tag: u32 = @truncate(trace.actionSchemaHash(Action));
            const len = smith.sliceWithHash(buf, schema_tag);
            return runFuzzBytes(allocator, buf[0..len], config);
        }

        /// Direct callback for `std.testing.fuzz(Runner.FuzzContext{ ... }, Runner.fuzzTestOne, .{})`.
        pub fn fuzzTestOne(ctx: FuzzContext, smith: *std.testing.Smith) anyerror!void {
            const summary = try runFuzzSmith(ctx.allocator, smith, ctx.config);
            if (!summary.passed) return error.ShadowVerificationFailed;
        }
    };
}

test "ShadowRunner verifies paired initNearLimit, rejection projections, and OOM atomicity" {
    const Action = union(enum) {
        insert: struct { slot: u8, val: u32 },
        remove: u8,
        bump_id,
    };

    const StoreModel = struct {
        pub const max_slots = 4;
        pub const State = struct {
            present: [max_slots]bool = @splat(false),
            values: [max_slots]u32 = @splat(0),
            next_id: u32 = 0,
            rejections: u32 = 0,
            oom_rollbacks: u32 = 0,
        };

        pub fn init() State {
            return .{};
        }

        pub fn initNearLimit(cfg: env.NearLimitConfig) State {
            var s: State = .{ .next_id = cfg.u32_id_start };
            const fill = cfg.initialFillForCapacity(max_slots);
            for (0..fill) |i| {
                s.present[i] = true;
                s.values[i] = @intCast(i + 1);
            }
            return s;
        }

        pub fn step(s: *State, action: Action) error{ InvalidSlot, SlotEmpty }!void {
            switch (action) {
                .insert => |ins| {
                    if (ins.slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    s.present[ins.slot] = true;
                    s.values[ins.slot] = ins.val;
                },
                .remove => |slot| {
                    if (slot >= max_slots) {
                        s.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    if (!s.present[slot]) {
                        s.rejections +|= 1;
                        return error.SlotEmpty;
                    }
                    s.present[slot] = false;
                    s.values[slot] = 0;
                },
                .bump_id => {
                    s.next_id +%= 1;
                },
            }
        }

        pub fn onOom(s: *State, _: Action) void {
            s.oom_rollbacks +|= 1;
        }

        pub fn inv_empty_slots_zeroed(s: *const State) bool {
            for (0..max_slots) |i| {
                if (!s.present[i] and s.values[i] != 0) return false;
            }
            return true;
        }
    };

    const HeapSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        slots: [StoreModel.max_slots]?*u32 = @splat(null),
        next_id: u32 = 0,
        rejections: u32 = 0,
        oom_rollbacks: u32 = 0,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn initNearLimit(allocator: std.mem.Allocator, cfg: env.NearLimitConfig) error{OutOfMemory}!Self {
            var self = Self{
                .allocator = allocator,
                .next_id = cfg.u32_id_start,
            };
            errdefer self.deinit();
            const fill = cfg.initialFillForCapacity(StoreModel.max_slots);
            for (0..fill) |i| {
                const ptr = try allocator.create(u32);
                ptr.* = @intCast(i + 1);
                self.slots[i] = ptr;
            }
            return self;
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.*) |ptr| {
                    self.allocator.destroy(ptr);
                    slot.* = null;
                }
            }
        }

        pub fn step(self: *Self, _: *env.Env, action: Action) error{ InvalidSlot, SlotEmpty, OutOfMemory }!void {
            switch (action) {
                .insert => |ins| {
                    if (ins.slot >= StoreModel.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    // Allocate replacement before freeing old slot so OOM leaves
                    // the existing slot untouched and leaks zero bytes.
                    const fresh = self.allocator.create(u32) catch |err| {
                        self.oom_rollbacks +|= 1;
                        return err;
                    };
                    fresh.* = ins.val;
                    if (self.slots[ins.slot]) |old| {
                        self.allocator.destroy(old);
                    }
                    self.slots[ins.slot] = fresh;
                },
                .remove => |slot| {
                    if (slot >= StoreModel.max_slots) {
                        self.rejections +|= 1;
                        return error.InvalidSlot;
                    }
                    const old = self.slots[slot] orelse {
                        self.rejections +|= 1;
                        return error.SlotEmpty;
                    };
                    self.allocator.destroy(old);
                    self.slots[slot] = null;
                },
                .bump_id => {
                    self.next_id +%= 1;
                },
            }
        }

        pub fn projectToModel(self: *const Self) StoreModel.State {
            var out: StoreModel.State = .{
                .next_id = self.next_id,
                .rejections = self.rejections,
                .oom_rollbacks = self.oom_rollbacks,
            };
            for (0..StoreModel.max_slots) |i| {
                if (self.slots[i]) |ptr| {
                    out.present[i] = true;
                    out.values[i] = ptr.*;
                }
            }
            return out;
        }
    };

    const Runner = ShadowRunner(StoreModel, HeapSut, Action);
    const steps = [_]Runner.Step{
        // Wrap u32_id_start (maxInt - 2) across maxInt -> 0.
        .{ .action = .bump_id },
        .{ .action = .bump_id },
        .{ .action = .bump_id },
        // Invalid slot rejection must match both error and rejection counter.
        .{ .action = .{ .insert = .{ .slot = 99, .val = 42 } } },
        // Removing empty slot 3 (near-limit filled 0..3) returns SlotEmpty.
        .{ .action = .{ .remove = 3 } },
        // Inject OOM on first allocation during insert: must roll back cleanly with zero leaks.
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .{ .insert = .{ .slot = 0, .val = 777 } } },
        // Subsequent unarmed insert succeeds and matches model.
        .{ .action = .{ .insert = .{ .slot = 3, .val = 55 } } },
        .{ .action = .{ .remove = 0 } },
    };

    const summary = Runner.runTrace(&steps, .{
        .near_limit = .{},
    });
    try std.testing.expect(summary.passed);
    try std.testing.expectEqual(steps.len, summary.steps_executed);
    try std.testing.expectEqual(@as(usize, 1), summary.oom_injections);
    try std.testing.expectEqual(@as(usize, 2), summary.expected_rejections);
}

test "ShadowRunner detects OOM post-error domain corruption" {
    const Action = union(enum) { set: u32 };

    const SimpleModel = struct {
        pub const State = struct { value: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) void {
            s.value = a.set;
        }
    };

    const BuggyOomSut = struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        ptr: ?*u32 = null,
        cached_value: u32 = 0,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }
        pub fn deinit(self: *Self) void {
            if (self.ptr) |p| self.allocator.destroy(p);
        }
        pub fn step(self: *Self, _: *env.Env, a: Action) error{OutOfMemory}!void {
            // Bug: mutates cached_value before the fallible allocation!
            self.cached_value = a.set;
            const fresh = try self.allocator.create(u32);
            fresh.* = a.set;
            if (self.ptr) |old| self.allocator.destroy(old);
            self.ptr = fresh;
        }
        pub fn projectToModel(self: *const Self) SimpleModel.State {
            return .{ .value = self.cached_value };
        }
    };

    const Runner = ShadowRunner(SimpleModel, BuggyOomSut, Action);
    const steps = [_]Runner.Step{
        .{ .action = .{ .set = 10 } },
        .{ .fault_plan = env.StepFaultPlan.withOom(0), .action = .{ .set = 99 } },
    };

    const summary = Runner.runTrace(&steps, .{});
    try std.testing.expect(!summary.passed);
    const failure = summary.failure.?;
    try std.testing.expectEqual(@as(usize, 1), failure.step_index);
    try std.testing.expect(failure.oom_injected);
    try std.testing.expectEqual(FailureKind.oom_corruption, failure.signature.failure_kind);
    try std.testing.expectEqualStrings("OutOfMemory", failure.signature.error_code);
}

test "ShadowRunner std.testing.fuzz bridge and runSeeded" {
    const Action = union(enum) {
        add: u8,
        sub: u8,
    };

    const CounterModel = struct {
        pub const State = struct { count: u32 = 0 };
        pub fn init() State {
            return .{};
        }
        pub fn step(s: *State, a: Action) void {
            switch (a) {
                .add => |v| s.count +|= v,
                .sub => |v| s.count -|= v,
            }
        }
    };

    const CounterSut = struct {
        count: u32 = 0,
        pub fn init() @This() {
            return .{};
        }
        pub fn step(self: *@This(), a: Action) void {
            switch (a) {
                .add => |v| self.count +|= v,
                .sub => |v| self.count -|= v,
            }
        }
        pub fn projectToModel(self: *const @This()) CounterModel.State {
            return .{ .count = self.count };
        }
    };

    const Runner = ShadowRunner(CounterModel, CounterSut, Action);

    // 1. Direct std.testing.fuzz bridge with corpus input.
    try std.testing.fuzz(
        Runner.FuzzContext{
            .allocator = std.testing.allocator,
            .config = .{ .max_fuzz_steps = 16, .max_fuzz_bytes = 256 },
        },
        Runner.fuzzTestOne,
        .{ .corpus = &.{&.{ 4, 0, 0, 0, 0x00, 0x05, 0x01, 0x03 }} },
    );

    // 2. Seeded SplitMix64 generator run.
    const Gen = struct {
        fn next(_: void, prng: *std.Random.SplitMix64, _: usize) Runner.Step {
            const raw = prng.next();
            const val: u8 = @truncate(raw >> 8);
            return .{
                .action = if ((raw & 1) == 0) .{ .add = val } else .{ .sub = val },
            };
        }
    };

    var seeded = try Runner.runSeeded(std.testing.allocator, 0x1234_5678, 32, .{}, {}, Gen.next);
    defer seeded.deinit(std.testing.allocator);
    try std.testing.expect(seeded.summary.passed);
    try std.testing.expectEqual(@as(usize, 32), seeded.summary.steps_executed);
}
