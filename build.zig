const std = @import("std");
const builtin = @import("builtin");

pub const AuditProfile = enum {
    smoke,
    deep,
};

pub const ReportFormat = enum {
    text,
    json,
};

pub const AuditMatrixOptions = struct {
    name: []const u8 = "sinebar-audit",
    root_source_file: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    modes: []const std.builtin.Optimize = &.{ .debug, .safe, .fast },
    filters: []const []const u8 = &.{},
    link_libc: ?bool = null,
    imports: []const std.Build.Module.Import = &.{},
    make_imports: ?*const fn (
        b: *std.Build,
        target: std.Build.ResolvedTarget,
        optimize: std.builtin.Optimize,
    ) []const std.Build.Module.Import = null,
    configure_module: ?*const fn (
        b: *std.Build,
        mod: *std.Build.Module,
        target: std.Build.ResolvedTarget,
        optimize: std.builtin.Optimize,
    ) void = null,
    cross_targets: []const std.Target.Query = &.{},
    cross_optimize: std.builtin.Optimize = .safe,
    profile: AuditProfile = .smoke,
    report_format: ReportFormat = .text,
    fmt_paths: []const std.Build.LazyPath = &.{},
    prerequisites: []const *std.Build.Step = &.{},
    debug_gate: ?*std.Build.Step = null,
};

fn optimizeSuffix(mode: std.builtin.Optimize) []const u8 {
    return switch (mode) {
        .debug => "debug",
        .safe => "release-safe",
        .fast => "release-fast",
        .small => "release-small",
    };
}

fn optSliceEql(a: ?[]const u8, b: ?[]const u8) bool {
    const sa = a orelse return b == null;
    const sb = b orelse return false;
    return std.mem.eql(u8, sa, sb);
}

fn semverEql(a: std.SemanticVersion, b: std.SemanticVersion) bool {
    return a.major == b.major and
        a.minor == b.minor and
        a.patch == b.patch and
        optSliceEql(a.pre, b.pre) and
        optSliceEql(a.build, b.build);
}

fn semverRangeEql(a: std.SemanticVersion.Range, b: std.SemanticVersion.Range) bool {
    return semverEql(a.min, b.min) and semverEql(a.max, b.max);
}

fn osVersionRangeEql(a: std.Target.Os.TaggedVersionRange, b: std.Target.Os.TaggedVersionRange) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    return switch (a) {
        .none => true,
        .semver => |lhs| semverRangeEql(lhs, b.semver),
        .hurd => |lhs| semverRangeEql(lhs.range, b.hurd.range) and semverEql(lhs.glibc, b.hurd.glibc),
        .linux => |lhs| semverRangeEql(lhs.range, b.linux.range) and
            semverEql(lhs.glibc, b.linux.glibc) and
            lhs.android == b.linux.android,
        .windows => |lhs| lhs.min == b.windows.min and lhs.max == b.windows.max,
    };
}

fn resolvedTargetsEql(a: std.Target, b: std.Target) bool {
    const same_model = a.cpu.model == b.cpu.model or std.mem.eql(u8, a.cpu.model.name, b.cpu.model.name);
    return a.cpu.arch == b.cpu.arch and
        same_model and
        a.cpu.features.eql(b.cpu.features) and
        a.os.tag == b.os.tag and
        osVersionRangeEql(a.os.versionRange(), b.os.versionRange()) and
        a.abi == b.abi and
        a.ofmt == b.ofmt and
        a.dynamic_linker.eql(b.dynamic_linker);
}

fn checkUniqueImportNames(caller: []const u8, imports: []const std.Build.Module.Import, source: []const u8) void {
    for (imports, 0..) |imp, i| {
        for (imports[i + 1 ..]) |other| {
            if (std.mem.eql(u8, imp.name, other.name)) {
                std.debug.panic(
                    "{s}: duplicate import '{s}' in {s}",
                    .{ caller, imp.name, source },
                );
            }
        }
    }
}

fn validateStaticImports(
    b: *std.Build,
    caller: []const u8,
    source: []const u8,
    imports: []const std.Build.Module.Import,
    check_target: bool,
    native_target: ?std.Build.ResolvedTarget,
    skip_audit_options: bool,
) void {
    checkUniqueImportNames(caller, imports, source);
    if (imports.len == 0) return;

    var visited: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer visited.deinit(b.allocator);

    var stack: std.ArrayList(std.Build.Module.Import) = .empty;
    defer stack.deinit(b.allocator);

    stack.appendSlice(b.allocator, imports) catch @panic("OOM");
    while (stack.pop()) |imp| {
        if (skip_audit_options and std.mem.eql(u8, imp.name, "sinebar_audit_options")) continue;
        const gop = visited.getOrPut(b.allocator, imp.module) catch @panic("OOM");
        if (gop.found_existing) continue;

        if (imp.module.optimize != null) {
            if (skip_audit_options) {
                std.debug.panic(
                    "{s}: imported module '{s}' pins .optimize; leave .optimize unset or use make_imports so each matrix leg uses its own optimize mode",
                    .{ caller, imp.name },
                );
            } else {
                std.debug.panic(
                    "{s}: module '{s}' pins .optimize; leave .optimize unset so freestanding legs inherit freestanding_optimize",
                    .{ caller, imp.name },
                );
            }
        }
        if (imp.module.resolved_target) |pinned_target| {
            if (check_target) {
                if (skip_audit_options) {
                    std.debug.panic(
                        "{s}: imported module '{s}' pins .target; leave .target unset or use make_imports when cross_targets is non-empty",
                        .{ caller, imp.name },
                    );
                } else {
                    std.debug.panic(
                        "{s}: module '{s}' pins .target; leave .target unset so each freestanding target leg compiles it for freestanding",
                        .{ caller, imp.name },
                    );
                }
            }
            if (native_target) |expected| {
                if (!resolvedTargetsEql(pinned_target.result, expected.result)) {
                    std.debug.panic(
                        "{s}: imported module '{s}' pins a different .target than the matrix target",
                        .{ caller, imp.name },
                    );
                }
            }
        }

        var it = imp.module.import_table.iterator();
        while (it.next()) |entry| {
            stack.append(b.allocator, .{
                .name = entry.key_ptr.*,
                .module = entry.value_ptr.*,
            }) catch @panic("OOM");
        }
    }
}

fn validateLegImports(
    b: *std.Build,
    static_imports: []const std.Build.Module.Import,
    leg_imports: []const std.Build.Module.Import,
    expected_target: std.Build.ResolvedTarget,
    expected_optimize: std.builtin.Optimize,
) void {
    checkUniqueImportNames("addAuditMatrix", leg_imports, "make_imports");
    for (leg_imports) |leg_imp| {
        for (static_imports) |static_imp| {
            if (std.mem.eql(u8, leg_imp.name, static_imp.name)) {
                std.debug.panic(
                    "addAuditMatrix: duplicate import '{s}' provided by both imports and make_imports",
                    .{leg_imp.name},
                );
            }
        }
    }
    if (leg_imports.len == 0) return;

    var visited: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer visited.deinit(b.allocator);

    var stack: std.ArrayList(std.Build.Module.Import) = .empty;
    defer stack.deinit(b.allocator);

    stack.appendSlice(b.allocator, leg_imports) catch @panic("OOM");
    while (stack.pop()) |imp| {
        if (std.mem.eql(u8, imp.name, "sinebar_audit_options")) continue;
        const gop = visited.getOrPut(b.allocator, imp.module) catch @panic("OOM");
        if (gop.found_existing) continue;

        if (imp.module.optimize) |pinned| {
            if (pinned != expected_optimize) {
                std.debug.panic(
                    "addAuditMatrix: make_imports returned module '{s}' pinned to .{s} for .{s} leg",
                    .{ imp.name, @tagName(pinned), @tagName(expected_optimize) },
                );
            }
        }
        if (imp.module.resolved_target) |pinned_target| {
            if (!resolvedTargetsEql(pinned_target.result, expected_target.result)) {
                std.debug.panic(
                    "addAuditMatrix: make_imports returned module '{s}' pinned to a different target than the matrix leg",
                    .{imp.name},
                );
            }
        }

        var it = imp.module.import_table.iterator();
        while (it.next()) |entry| {
            stack.append(b.allocator, .{
                .name = entry.key_ptr.*,
                .module = entry.value_ptr.*,
            }) catch @panic("OOM");
        }
    }
}

fn prepareLegImports(
    b: *std.Build,
    static_imports: []const std.Build.Module.Import,
    leg_imports: []const std.Build.Module.Import,
    profile_mod: *std.Build.Module,
) []const std.Build.Module.Import {
    const total_len = static_imports.len + leg_imports.len;
    if (total_len == 0) return &.{};

    var visited: std.AutoArrayHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer visited.deinit(b.allocator);

    var direct_needs_profile: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer direct_needs_profile.deinit(b.allocator);

    var needs_profile: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer needs_profile.deinit(b.allocator);

    var stack: std.ArrayList(std.Build.Module.Import) = .empty;
    defer stack.deinit(b.allocator);

    stack.appendSlice(b.allocator, static_imports) catch @panic("OOM");
    stack.appendSlice(b.allocator, leg_imports) catch @panic("OOM");
    while (stack.pop()) |imp| {
        if (std.mem.eql(u8, imp.name, "sinebar_audit_options")) continue;

        if (std.mem.eql(u8, imp.name, "sinebar") or imp.module.import_table.contains("sinebar_audit_options")) {
            direct_needs_profile.put(b.allocator, imp.module, {}) catch @panic("OOM");
            needs_profile.put(b.allocator, imp.module, {}) catch @panic("OOM");
        }

        const gop = visited.getOrPut(b.allocator, imp.module) catch @panic("OOM");
        if (gop.found_existing) continue;

        var it = imp.module.import_table.iterator();
        while (it.next()) |entry| {
            stack.append(b.allocator, .{
                .name = entry.key_ptr.*,
                .module = entry.value_ptr.*,
            }) catch @panic("OOM");
        }
    }

    var changed = true;
    while (changed) {
        changed = false;
        for (visited.keys()) |mod| {
            if (needs_profile.contains(mod)) continue;
            var it = mod.import_table.iterator();
            while (it.next()) |entry| {
                if (std.mem.eql(u8, entry.key_ptr.*, "sinebar_audit_options")) continue;
                if (needs_profile.contains(entry.value_ptr.*)) {
                    needs_profile.put(b.allocator, mod, {}) catch @panic("OOM");
                    changed = true;
                    break;
                }
            }
        }
    }

    var clones: std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module) = .empty;
    defer clones.deinit(b.allocator);

    var np_it = needs_profile.keyIterator();
    while (np_it.next()) |orig_ptr| {
        const orig = orig_ptr.*;
        const cloned = b.allocator.create(std.Build.Module) catch @panic("OOM");
        cloned.* = orig.*;
        cloned.cached_graph = .{ .modules = &.{}, .names = &.{} };
        cloned.import_table = .empty;
        clones.put(b.allocator, orig, cloned) catch @panic("OOM");
    }

    var clone_it = clones.iterator();
    while (clone_it.next()) |pair| {
        const orig = pair.key_ptr.*;
        const cloned = pair.value_ptr.*;
        var it = orig.import_table.iterator();
        while (it.next()) |entry| {
            if (std.mem.eql(u8, entry.key_ptr.*, "sinebar_audit_options")) continue;
            const orig_child = entry.value_ptr.*;
            const child = clones.get(orig_child) orelse orig_child;
            cloned.addImport(entry.key_ptr.*, child);
        }
        if (direct_needs_profile.contains(orig)) {
            cloned.addImport("sinebar_audit_options", profile_mod);
        }
    }

    const result = b.allocator.alloc(std.Build.Module.Import, total_len) catch @panic("OOM");
    for (static_imports, 0..) |imp, i| {
        result[i] = .{
            .name = imp.name,
            .module = if (std.mem.eql(u8, imp.name, "sinebar_audit_options"))
                profile_mod
            else
                clones.get(imp.module) orelse imp.module,
        };
    }
    for (leg_imports, 0..) |imp, i| {
        result[static_imports.len + i] = .{
            .name = imp.name,
            .module = if (std.mem.eql(u8, imp.name, "sinebar_audit_options"))
                profile_mod
            else
                clones.get(imp.module) orelse imp.module,
        };
    }
    return result;
}

fn createConfiguredLegModule(
    b: *std.Build,
    opts: AuditMatrixOptions,
    leg_target: std.Build.ResolvedTarget,
    leg_optimize: std.builtin.Optimize,
    combined_imports: []const std.Build.Module.Import,
    profile_mod: *std.Build.Module,
) *std.Build.Module {
    const mod = b.createModule(.{
        .root_source_file = opts.root_source_file,
        .target = leg_target,
        .optimize = leg_optimize,
        .link_libc = opts.link_libc,
        .imports = combined_imports,
    });
    mod.addImport("sinebar_audit_options", profile_mod);

    if (opts.configure_module) |configure_fn| {
        configure_fn(b, mod, leg_target, leg_optimize);
        mod.cached_graph = .{ .modules = &.{}, .names = &.{} };

        for (combined_imports) |imp| {
            if (mod.import_table.get(imp.name) != imp.module) {
                std.debug.panic(
                    "addAuditMatrix: configure_module overwrote or removed import '{s}'",
                    .{imp.name},
                );
            }
        }
        if (mod.import_table.get("sinebar_audit_options") != profile_mod) {
            @panic("addAuditMatrix: configure_module overwrote or removed 'sinebar_audit_options'");
        }
        if (opts.link_libc) |expected_libc| {
            if (mod.link_libc != expected_libc) {
                std.debug.panic(
                    "addAuditMatrix: configure_module changed link_libc from {} to {any}",
                    .{ expected_libc, mod.link_libc },
                );
            }
        }
    }

    return mod;
}

fn dependOnAll(step: *std.Build.Step, gates: []const *std.Build.Step) void {
    for (gates) |gate| step.dependOn(gate);
}

fn gateHelperCompiles(
    b: *std.Build,
    leg_module: *std.Build.Module,
    shared_imports: []const std.Build.Module.Import,
    leg_optimize: std.builtin.Optimize,
    gates: []const *std.Build.Step,
) void {
    var probe: std.Build.Step = .init(.{
        .tag = std.Build.Step.TopLevel.base_tag,
        .name = "audit-leg-helpers",
        .owner = b,
    });
    var seen_modules: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    var pending_modules: std.ArrayList(*std.Build.Module) = .empty;
    pending_modules.append(b.allocator, leg_module) catch @panic("OOM");
    while (pending_modules.pop()) |mod| {
        const entry = seen_modules.getOrPut(b.allocator, mod) catch @panic("OOM");
        if (entry.found_existing) continue;
        if (mod.root_source_file) |source| source.addStepDependencies(&probe);
        var imports = mod.import_table.iterator();
        next_import: while (imports.next()) |imp| {
            if (mod == leg_module) {
                for (shared_imports) |shared| {
                    if (std.mem.eql(u8, shared.name, imp.key_ptr.*)) continue :next_import;
                }
            }
            pending_modules.append(b.allocator, imp.value_ptr.*) catch @panic("OOM");
        }
    }

    var seen_steps: std.AutoHashMapUnmanaged(*std.Build.Step, void) = .empty;
    var pending_steps: std.ArrayList(*std.Build.Step) = .empty;
    pending_steps.appendSlice(b.allocator, probe.dependencies.items) catch @panic("OOM");
    while (pending_steps.pop()) |step| {
        const entry = seen_steps.getOrPut(b.allocator, step) catch @panic("OOM");
        if (entry.found_existing) continue;
        if (step.cast(std.Build.Step.Compile)) |compile| {
            if ((compile.root_module.optimize orelse .debug) == leg_optimize) dependOnAll(step, gates);
        } else {
            pending_steps.appendSlice(b.allocator, step.dependencies.items) catch @panic("OOM");
        }
    }
}

pub fn addAuditMatrix(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: AuditMatrixOptions,
) void {
    if (opts.modes.len == 0 and opts.cross_targets.len == 0) {
        @panic("addAuditMatrix: modes and cross_targets cannot both be empty");
    }

    var seen_modes: std.EnumSet(std.builtin.Optimize) = .empty;
    for (opts.modes) |mode| {
        if (seen_modes.contains(mode)) {
            std.debug.panic(
                "addAuditMatrix: duplicate optimize mode '.{s}' in modes",
                .{@tagName(mode)},
            );
        }
        seen_modes.insert(mode);
    }

    const resolved_cross_targets = b.allocator.alloc(
        std.Build.ResolvedTarget,
        opts.cross_targets.len,
    ) catch @panic("OOM");
    defer b.allocator.free(resolved_cross_targets);
    for (opts.cross_targets, 0..) |query, i| {
        resolved_cross_targets[i] = b.resolveTargetQuery(query);
        for (resolved_cross_targets[0..i], 0..) |prev, prev_idx| {
            if (resolvedTargetsEql(prev.result, resolved_cross_targets[i].result)) {
                std.debug.panic(
                    "addAuditMatrix: duplicate cross_targets entry at index {d} (matches index {d})",
                    .{ i, prev_idx },
                );
            }
        }
    }

    const profile_options = b.addOptions();
    profile_options.addOption(AuditProfile, "audit_profile", opts.profile);
    profile_options.addOption(ReportFormat, "report_format", opts.report_format);
    const profile_mod = profile_options.createModule();

    validateStaticImports(
        b,
        "addAuditMatrix",
        "imports",
        opts.imports,
        opts.cross_targets.len > 0,
        if (opts.modes.len > 0) opts.target else null,
        true,
    );

    const shared_static_imports = if (opts.make_imports == null)
        prepareLegImports(b, opts.imports, &.{}, profile_mod)
    else
        &[_]std.Build.Module.Import{};

    if (opts.debug_gate == parent_step) {
        @panic("addAuditMatrix: debug_gate must not be the parent step");
    }

    const ordered_modes = b.allocator.dupe(std.builtin.Optimize, opts.modes) catch @panic("OOM");
    if (std.mem.findScalar(std.builtin.Optimize, ordered_modes, .debug)) |debug_idx| {
        std.mem.swap(std.builtin.Optimize, &ordered_modes[0], &ordered_modes[debug_idx]);
    }
    var optimized_gates: std.ArrayList(*std.Build.Step) = .empty;
    optimized_gates.appendSlice(b.allocator, opts.prerequisites) catch @panic("OOM");
    if (opts.debug_gate) |gate| optimized_gates.append(b.allocator, gate) catch @panic("OOM");

    for (ordered_modes) |mode| {
        const combined_imports = if (opts.make_imports) |make_fn| blk: {
            const leg_imports = make_fn(b, opts.target, mode);
            validateLegImports(b, opts.imports, leg_imports, opts.target, mode);
            break :blk prepareLegImports(b, opts.imports, leg_imports, profile_mod);
        } else shared_static_imports;

        const mod = createConfiguredLegModule(
            b,
            opts,
            opts.target,
            mode,
            combined_imports,
            profile_mod,
        );

        const tests = b.addTest(.{
            .name = b.fmt("{s}-{s}", .{ opts.name, optimizeSuffix(mode) }),
            .root_module = mod,
            .filters = opts.filters,
        });
        const run_tests = b.addRunArtifact(tests);
        parent_step.dependOn(&run_tests.step);
        if (mode == .debug) {
            dependOnAll(&tests.step, opts.prerequisites);
            gateHelperCompiles(b, mod, opts.imports, mode, opts.prerequisites);
            if (opts.debug_gate) |gate| {
                gate.dependOn(&run_tests.step);
            } else {
                optimized_gates.append(b.allocator, &run_tests.step) catch @panic("OOM");
            }
        } else {
            dependOnAll(&tests.step, optimized_gates.items);
            gateHelperCompiles(b, mod, opts.imports, mode, optimized_gates.items);
        }
    }

    for (resolved_cross_targets, 0..) |cross_target, idx| {
        const combined_imports = if (opts.make_imports) |make_fn| blk: {
            const leg_imports = make_fn(b, cross_target, opts.cross_optimize);
            validateLegImports(b, opts.imports, leg_imports, cross_target, opts.cross_optimize);
            break :blk prepareLegImports(b, opts.imports, leg_imports, profile_mod);
        } else shared_static_imports;

        const cross_mod = createConfiguredLegModule(
            b,
            opts,
            cross_target,
            opts.cross_optimize,
            combined_imports,
            profile_mod,
        );

        const cross_tests = b.addTest(.{
            .name = b.fmt("{s}-cross-{d}", .{ opts.name, idx }),
            .root_module = cross_mod,
            .filters = opts.filters,
        });
        _ = cross_tests.getEmittedBin();
        parent_step.dependOn(&cross_tests.step);
        dependOnAll(&cross_tests.step, optimized_gates.items);
        gateHelperCompiles(b, cross_mod, opts.imports, opts.cross_optimize, optimized_gates.items);
    }

    if (opts.fmt_paths.len > 0) {
        const fmt_check = b.addFmt(.{
            .paths = opts.fmt_paths,
            .check = true,
        });
        parent_step.dependOn(&fmt_check.step);
    }
}

fn preferSelfHostedBackend(target: std.Build.ResolvedTarget) ?bool {
    if (target.result.cpu.arch != .x86_64) return null;
    return switch (target.result.os.tag) {
        .windows, .linux => false,
        else => null,
    };
}

pub const FastTestOptions = struct {
    name: []const u8 = "sinebar-fast-test",
    root_source_file: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    filters: []const []const u8 = &.{},
    imports: []const std.Build.Module.Import = &.{},
    link_libc: ?bool = null,
};

pub fn addFastTest(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: FastTestOptions,
) void {
    const mod = b.createModule(.{
        .root_source_file = opts.root_source_file,
        .target = opts.target,
        .optimize = .debug,
        .link_libc = opts.link_libc,
        .imports = opts.imports,
    });
    const use_llvm = if (opts.link_libc == true) null else preferSelfHostedBackend(opts.target);
    const tests = b.addTest(.{
        .name = opts.name,
        .root_module = mod,
        .filters = opts.filters,
        .use_llvm = use_llvm,
        .use_lld = use_llvm,
    });

    const run_tests = std.Build.Step.Run.create(b, b.fmt("run fast tests {s}", .{opts.name}));
    run_tests.producer = tests;
    run_tests.addArtifactArg(tests);
    run_tests.has_side_effects = true;
    const test_output = run_tests.captureStdErr(.{ .basename = "test-output.txt" });

    const wf = b.addWriteFiles();
    const tool_exe = b.addExecutable(.{
        .name = b.fmt("{s}-filter-tool", .{opts.name}),
        .root_module = b.createModule(.{
            .root_source_file = wf.add("test_filter_tool.zig", @embedFile("tools/test_filter_tool.zig")),
            .target = b.graph.host,
            .optimize = .debug,
        }),
        .use_llvm = preferSelfHostedBackend(b.graph.host),
        .use_lld = preferSelfHostedBackend(b.graph.host),
    });
    const run_tool = b.addRunArtifact(tool_exe);
    run_tool.setName(b.fmt("check test filters {s}", .{opts.name}));
    run_tool.addFileArg(test_output);
    run_tool.addArgs(opts.filters);
    run_tool.expectExitCode(0);
    parent_step.dependOn(&run_tool.step);
}

pub const ScenarioRunnerOptions = struct {
    name: []const u8 = "sinebar-scenario",
    root_source_file: std.Build.LazyPath,
    sinebar: *std.Build.Module,
    optimize: std.builtin.Optimize = .debug,
};

pub fn addScenarioRunner(b: *std.Build, opts: ScenarioRunnerOptions) *std.Build.Step.Compile {
    const use_llvm = if (opts.optimize == .debug) preferSelfHostedBackend(b.graph.host) else null;
    const wf = b.addWriteFiles();
    return b.addExecutable(.{
        .name = opts.name,
        .root_module = b.createModule(.{
            .root_source_file = wf.add("scenario_main.zig", @embedFile("tools/scenario_main.zig")),
            .target = b.graph.host,
            .optimize = opts.optimize,
            .imports = &.{
                .{ .name = "sinebar", .module = opts.sinebar },
                .{ .name = "scenarios", .module = b.createModule(.{
                    .root_source_file = opts.root_source_file,
                    .imports = &.{.{ .name = "sinebar", .module = opts.sinebar }},
                }) },
            },
        }),
        .use_llvm = use_llvm,
        .use_lld = use_llvm,
    });
}

pub const default_freestanding_targets = [_]std.Target.Query{
    .{ .cpu_arch = .x86_64, .os_tag = .freestanding, .abi = .none },
    .{ .cpu_arch = .aarch64, .os_tag = .freestanding, .abi = .none },
};

pub const default_32bit_freestanding_targets = [_]std.Target.Query{
    .{ .cpu_arch = .x86, .os_tag = .freestanding, .abi = .none },
};

pub const ContractAuditOptions = struct {
    name: []const u8 = "sinebar-contract",
    freestanding_modules: []const std.Build.Module.Import = &.{},
    freestanding_targets: []const std.Target.Query = &default_freestanding_targets,
    freestanding_optimize: std.builtin.Optimize = .safe,
    prerequisites: []const *std.Build.Step = &.{},
};

pub fn addContractAudit(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: ContractAuditOptions,
) void {
    _ = addAttestedContractAudit(b, parent_step, opts);
}

pub fn addAttestedContractAudit(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: ContractAuditOptions,
) *std.Build.Module {
    if (opts.freestanding_modules.len == 0) {
        @panic("addContractAudit: freestanding_modules cannot be empty");
    }
    if (opts.freestanding_targets.len == 0) {
        @panic("addContractAudit: freestanding_targets cannot be empty");
    }

    validateStaticImports(b, "addContractAudit", "freestanding_modules", opts.freestanding_modules, true, null, false);

    const resolved_targets = b.allocator.alloc(
        std.Build.ResolvedTarget,
        opts.freestanding_targets.len,
    ) catch @panic("OOM");
    defer b.allocator.free(resolved_targets);

    for (opts.freestanding_targets, 0..) |query, i| {
        resolved_targets[i] = b.resolveTargetQuery(query);
        if (resolved_targets[i].result.os.tag != .freestanding) {
            std.debug.panic(
                "addContractAudit: freestanding_targets[{d}] must target os.tag == .freestanding (got .{s})",
                .{ i, @tagName(resolved_targets[i].result.os.tag) },
            );
        }
        for (resolved_targets[0..i], 0..) |prev, prev_idx| {
            if (resolvedTargetsEql(prev.result, resolved_targets[i].result)) {
                std.debug.panic(
                    "addContractAudit: duplicate freestanding_targets entry at index {d} (matches index {d})",
                    .{ i, prev_idx },
                );
            }
        }
    }

    const wf = b.addWriteFiles();
    const check_src = wf.add("freestanding_contract_check.zig",
        \\const std = @import("std");
        \\comptime {
        \\    @setEvalBranchQuota(100_000);
        \\    var worklist: [256]type = undefined;
        \\    var len: usize = 0;
        \\    worklist[len] = @import("target");
        \\    len += 1;
        \\    var idx: usize = 0;
        \\    while (idx < len) : (idx += 1) {
        \\        const T = worklist[idx];
        \\        switch (@typeInfo(T)) {
        \\            .@"struct", .@"union", .@"enum", .@"opaque" => {},
        \\            else => continue,
        \\        }
        \\        for (std.meta.declarations(T)) |decl_name| {
        \\            _ = &@field(T, decl_name);
        \\            if (@TypeOf(@field(T, decl_name)) == type) {
        \\                const Sub = @field(T, decl_name);
        \\                switch (@typeInfo(Sub)) {
        \\                    .@"struct", .@"union", .@"enum", .@"opaque" => {
        \\                        var seen = false;
        \\                        for (worklist[0..len]) |prev| {
        \\                            if (prev == Sub) {
        \\                                seen = true;
        \\                                break;
        \\                            }
        \\                        }
        \\                        if (!seen) {
        \\                            if (len == worklist.len) {
        \\                                @compileError("addContractAudit: distinct container type graph exceeds 256 entries");
        \\                            }
        \\                            worklist[len] = Sub;
        \\                            len += 1;
        \\                        }
        \\                    },
        \\                    else => {},
        \\                }
        \\            }
        \\        }
        \\    }
        \\}
        \\export fn _sinebar_freestanding_contract_check() void {}
        \\
    );

    const attestation = b.addWriteFiles();
    var source: std.Io.Writer.Allocating = .init(b.allocator);
    source.writer.writeAll("const modules = .{\n") catch @panic("OOM");
    for (opts.freestanding_modules) |imp| {
        source.writer.print("    @import(\"{f}\"),\n", .{std.zig.fmtString(imp.name)}) catch @panic("OOM");
    }
    source.writer.writeAll(
        \\};
        \\
        \\pub fn covers(comptime Module: type) bool {
        \\    inline for (modules) |attested| {
        \\        if (Module == attested) return true;
        \\    }
        \\    return false;
        \\}
        \\
        \\pub const targets = [_][]const u8{
        \\
    ) catch @panic("OOM");
    for (resolved_targets) |fs_target| {
        const triple = fs_target.result.zigTriple(b.allocator) catch @panic("OOM");
        source.writer.print("    \"{s}\",\n", .{triple}) catch @panic("OOM");
    }
    source.writer.writeAll("};\n") catch @panic("OOM");

    for (opts.freestanding_modules) |imp| {
        for (resolved_targets, 0..) |fs_target, idx| {
            const mod = b.createModule(.{
                .root_source_file = check_src,
                .target = fs_target,
                .optimize = opts.freestanding_optimize,
                .imports = &.{.{
                    .name = "target",
                    .module = imp.module,
                }},
            });
            const obj = b.addObject(.{
                .name = b.fmt("{s}-{s}-freestanding-{d}", .{ opts.name, imp.name, idx }),
                .root_module = mod,
            });
            _ = obj.getEmittedBin();
            dependOnAll(&obj.step, opts.prerequisites);
            parent_step.dependOn(&obj.step);
            attestation.step.dependOn(&obj.step);
        }
    }
    return b.createModule(.{
        .root_source_file = attestation.add("freestanding_attestation.zig", source.written()),
        .imports = opts.freestanding_modules,
    });
}

pub const default_c_abi_flags: []const []const u8 = &.{
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
};

pub const CAbiAuditOptions = struct {
    name: []const u8,
    library: *std.Build.Step.Compile,
    symbols: []const []const u8,
    header: ?std.Build.LazyPath = null,
    include_paths: []const std.Build.LazyPath = &.{},
    c_flags: []const []const u8 = default_c_abi_flags,
    require_pic: bool = true,
    link_libc: ?bool = null,
    link_libcpp: bool = false,
    system_libraries: []const []const u8 = &.{},
    allowed_unlisted_exports: []const []const u8 = &.{},
    compare_signatures: bool = true,
    unverified_signatures: []const []const u8 = &.{},
};

fn isValidCIdentifier(sym: []const u8) bool {
    if (sym.len == 0) return false;
    const first = sym[0];
    const first_ok = (first >= 'a' and first <= 'z') or (first >= 'A' and first <= 'Z') or first == '_';
    if (!first_ok) return false;
    for (sym[1..]) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_';
        if (!ok) return false;
    }
    return true;
}

const SignatureFlags = struct {
    defines: []const u8,
    macro_args: []const []const u8,
    has_macro_files: bool,
    forced_includes: []const []const u8,
    include_args: []const []const u8,
    unsupported: []const []const u8,

    fn needsWrapper(self: SignatureFlags) bool {
        return self.defines.len > 0 or self.has_macro_files or self.forced_includes.len > 0;
    }
};

fn stdcVersionDirective(standard: []const u8) []const u8 {
    const versions = [_]struct { []const u8, []const u8 }{
        .{ "89", "" },
        .{ "90", "" },
        .{ "99", "199901L" },
        .{ "9x", "199901L" },
        .{ "23", "202311L" },
        .{ "2x", "202311L" },
    };
    inline for (versions) |entry| {
        if (std.mem.endsWith(u8, standard, entry[0])) {
            return "#undef __STDC_VERSION__\n" ++
                (if (entry[1].len > 0) "#define __STDC_VERSION__ " ++ entry[1] ++ "\n" else "");
        }
    }
    return "";
}

fn splitSignatureFlags(b: *std.Build, c_flags: []const []const u8) SignatureFlags {
    const abi_flags = [_][]const u8{
        "-fshort-enums",
        "-fno-short-enums",
        "-fshort-wchar",
        "-fno-short-wchar",
        "-fsigned-char",
        "-fno-signed-char",
        "-funsigned-char",
        "-fno-unsigned-char",
        "-fpack-struct",
        "-mms-bitfields",
        "-mno-ms-bitfields",
        "-mlong-double-",
        "-m32",
        "-m64",
        "-mx32",
    };
    const operand_flags = [_][]const u8{
        "-D", "-U", "-include", "-imacros", "-isystem", "-iquote", "-idirafter", "-iframework", "-I", "-F",
    };
    const arena = b.allocator;
    var defines: std.ArrayList(u8) = .empty;
    var macro_args: std.ArrayList([]const u8) = .empty;
    var has_macro_files = false;
    var forced_includes: std.ArrayList([]const u8) = .empty;
    var include_args: std.ArrayList([]const u8) = .empty;
    var unsupported: std.ArrayList([]const u8) = .empty;

    var idx: usize = 0;
    next_flag: while (idx < c_flags.len) : (idx += 1) {
        const flag = c_flags[idx];
        for (abi_flags) |abi_flag| {
            if (std.mem.startsWith(u8, flag, abi_flag)) {
                unsupported.append(arena, flag) catch @panic("OOM");
                continue :next_flag;
            }
        }
        if (std.mem.startsWith(u8, flag, "-std=")) {
            defines.appendSlice(arena, stdcVersionDirective(flag["-std=".len..])) catch @panic("OOM");
            macro_args.append(arena, flag) catch @panic("OOM");
            continue;
        }
        const name = for (operand_flags) |candidate| {
            if (std.mem.startsWith(u8, flag, candidate)) break candidate;
        } else continue;
        const operand = if (flag.len > name.len) flag[name.len..] else blk: {
            idx += 1;
            if (idx == c_flags.len) break;
            break :blk c_flags[idx];
        };
        if (std.mem.eql(u8, name, "-include")) {
            forced_includes.append(arena, operand) catch @panic("OOM");
            continue;
        }
        macro_args.appendSlice(arena, &.{ name, operand }) catch @panic("OOM");
        if (std.mem.eql(u8, name, "-D")) {
            const eq = std.mem.findScalar(u8, operand, '=');
            defines.appendSlice(arena, b.fmt("#define {s} {s}\n", .{
                operand[0 .. eq orelse operand.len],
                if (eq) |at| operand[at + 1 ..] else "1",
            })) catch @panic("OOM");
        } else if (std.mem.eql(u8, name, "-U")) {
            defines.appendSlice(arena, b.fmt("#undef {s}\n", .{operand})) catch @panic("OOM");
        } else if (std.mem.eql(u8, name, "-imacros")) {
            has_macro_files = true;
        } else {
            const translate_name = if (std.mem.eql(u8, name, "-iquote")) "-I" else name;
            include_args.appendSlice(arena, &.{ translate_name, operand }) catch @panic("OOM");
        }
    }
    return .{
        .defines = defines.items,
        .macro_args = macro_args.items,
        .has_macro_files = has_macro_files,
        .forced_includes = forced_includes.items,
        .include_args = include_args.items,
        .unsupported = unsupported.items,
    };
}

fn addMacroFileDump(
    b: *std.Build,
    opts: CAbiAuditOptions,
    header: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    macro_args: []const []const u8,
) std.Build.LazyPath {
    const dump = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "cc",
        "-target",
        target.result.zigTriple(b.allocator) catch @panic("OOM"),
        b.fmt("-mcpu={s}", .{std.zig.serializeCpuAlloc(b.allocator, target.result.cpu) catch @panic("OOM")}),
        "-E",
        "-dD",
        "-MD",
        "-MF",
    });
    dump.setName(b.fmt("read -imacros files for {s}", .{opts.name}));
    _ = dump.addDepFileOutputArg2("macros.d", .{});
    dump.addPrefixedDirectoryArg("-I", header.dirname());
    for (opts.include_paths) |inc| dump.addPrefixedDirectoryArg("-I", inc);
    dump.addArgs(macro_args);
    dump.addArgs(&.{ "-x", "c" });
    dump.addFileArg(b.addWriteFiles().add("_sinebar_c_abi_empty.c", ""));
    return dump.captureStdOut(.{ .basename = "macros.txt" });
}

fn addCAbiSignatureCheck(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: CAbiAuditOptions,
    header: std.Build.LazyPath,
    audit_tool: *std.Build.Step.Run,
    target: std.Build.ResolvedTarget,
    link_libc: bool,
) void {
    const flags = splitSignatureFlags(b, opts.c_flags);
    if (flags.unsupported.len > 0) {
        parent_step.dependOn(&b.addFail(b.fmt(
            "addCAbiAudit: '{s}' passes {s} in .c_flags, which can change C type layouts but cannot be applied by the signature check; set .compare_signatures = false for this header",
            .{ opts.name, std.mem.join(b.allocator, " ", flags.unsupported) catch @panic("OOM") },
        )).step);
        return;
    }
    const configured_header = if (!flags.needsWrapper()) header else blk: {
        const prelude = b.addWriteFiles().add("_sinebar_c_abi_prelude.h", flags.defines);
        audit_tool.addPrefixedFileArg("--signature-prelude=", prelude);
        if (flags.has_macro_files) {
            audit_tool.addPrefixedFileArg("--signature-macros=", addMacroFileDump(b, opts, header, target, flags.macro_args));
        }
        audit_tool.addDirectoryArg2(b.path("."), .{ .prefix = "--cache-key=", .make_absolute = true });
        for (flags.forced_includes) |operand| audit_tool.addArg(b.fmt("--signature-include={s}", .{operand}));
        break :blk audit_tool.addPrefixedOutputFileArg("--signature-wrapper=", "_sinebar_c_abi_header.h");
    };
    const translate = b.addTranslateC(.{
        .root_source_file = configured_header,
        .target = target,
        .optimize = .debug,
        .link_libc = link_libc,
    });
    translate.addIncludePath(header.dirname());
    for (opts.include_paths) |inc| translate.addIncludePath(inc);
    translate.addCFlags(flags.include_args);

    const names = b.addOptions();
    names.addOption([]const []const u8, "symbols", opts.symbols);
    names.addOption([]const []const u8, "unverified", opts.unverified_signatures);

    const wf = b.addWriteFiles();
    _ = wf.add("compare.zig", @embedFile("tools/c_abi_signature_compare.zig"));
    const check_mod = b.createModule(.{
        .root_source_file = wf.add("signature_check.zig",
            \\const names = @import("signature_names");
            \\comptime {
            \\    @import("compare.zig").check(@import("c_header"), @import("zig_api"), .{
            \\        .symbols = names.symbols,
            \\        .unverified = names.unverified,
            \\    });
            \\}
            \\
        ),
        .target = target,
        .optimize = .debug,
        .link_libc = link_libc,
    });
    check_mod.addOptions("signature_names", names);
    check_mod.addImport("c_header", translate.createModule());
    check_mod.addImport("zig_api", opts.library.root_module);
    const check_obj = b.addObject(.{
        .name = b.fmt("{s}-c-abi-signatures", .{opts.name}),
        .root_module = check_mod,
    });
    parent_step.dependOn(&check_obj.step);
}

pub fn addCAbiAudit(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: CAbiAuditOptions,
) void {
    if (opts.name.len == 0) {
        @panic("addCAbiAudit: opts.name must not be empty");
    }
    if (opts.symbols.len == 0) {
        @panic("addCAbiAudit: opts.symbols must not be empty");
    }
    if (opts.library.kind != .lib or opts.library.linkage != .static) {
        std.debug.panic(
            "addCAbiAudit: '{s}' must be a static library (.kind == .lib and .linkage == .static)",
            .{opts.library.name},
        );
    }
    for (opts.symbols) |sym| {
        if (!isValidCIdentifier(sym)) {
            std.debug.panic("addCAbiAudit: invalid C symbol identifier '{s}'", .{sym});
        }
    }
    if (opts.require_pic and opts.library.root_module.pic != true) {
        std.debug.panic(
            "addCAbiAudit: static library '{s}' must set .pic = true on its root_module (or pass .require_pic = false explicitly)",
            .{opts.library.name},
        );
    }

    const lib_target = opts.library.root_module.resolved_target orelse b.graph.host;
    const lib_optimize = opts.library.root_module.optimize orelse .debug;
    const should_link_libc = opts.link_libc orelse (opts.library.root_module.link_libc orelse false);
    const leading_underscore = lib_target.result.ofmt == .macho or
        (lib_target.result.ofmt == .coff and lib_target.result.cpu.arch == .x86);

    const wf = b.addWriteFiles();
    const tool_src = wf.add("c_abi_audit_tool.zig", @embedFile("tools/c_abi_audit_tool.zig"));
    const tool_mod = b.createModule(.{
        .root_source_file = tool_src,
        .target = b.graph.host,
        .optimize = .debug,
    });
    const tool_exe = b.addExecutable(.{
        .name = b.fmt("{s}-c-abi-tool", .{opts.name}),
        .root_module = tool_mod,
        .use_llvm = preferSelfHostedBackend(b.graph.host),
        .use_lld = preferSelfHostedBackend(b.graph.host),
    });

    const run_tool = b.addRunArtifact(tool_exe);
    run_tool.addFileArg(opts.library.getEmittedBin());
    run_tool.addArg(if (leading_underscore) "1" else "0");
    const members_zig = run_tool.addOutputFileArg("_sinebar_c_abi_members.zig");
    const maybe_probe_c: ?std.Build.LazyPath = if (opts.header) |hdr| blk: {
        run_tool.addFileArg(hdr);
        break :blk run_tool.addOutputFileArg("_sinebar_c_abi_probe.c");
    } else blk: {
        run_tool.addArg("-");
        run_tool.addArg("-");
        break :blk null;
    };
    for (opts.symbols) |sym| {
        run_tool.addArg(sym);
    }
    for (opts.allowed_unlisted_exports) |pattern| {
        run_tool.addArg(b.fmt("--allow-unlisted={s}", .{pattern}));
    }

    const probe_mod = b.createModule(.{
        .root_source_file = members_zig,
        .target = lib_target,
        .optimize = lib_optimize,
        .pic = if (opts.require_pic) true else null,
        .link_libc = should_link_libc,
        .link_libcpp = opts.link_libcpp,
    });
    if (opts.header) |hdr| {
        probe_mod.addIncludePath(hdr.dirname());
        for (opts.include_paths) |inc| {
            probe_mod.addIncludePath(inc);
        }
        probe_mod.addCSourceFile(.{
            .file = maybe_probe_c.?,
            .flags = opts.c_flags,
        });
    }

    probe_mod.linkLibrary(opts.library);
    for (opts.system_libraries) |syslib| {
        probe_mod.linkSystemLibrary(syslib, .{});
    }

    const probe_lib = b.addLibrary(.{
        .name = b.fmt("{s}-c-abi-probe", .{opts.name}),
        .linkage = .dynamic,
        .root_module = probe_mod,
    });
    probe_lib.link_gc_sections = false;
    if (lib_target.result.os.tag == .windows and !should_link_libc) {
        probe_lib.entry = .disabled;
    }
    if (lib_target.result.ofmt == .elf) {
        probe_lib.link_z_defs = true;
        probe_lib.linker_allow_shlib_undefined = false;
    }
    _ = probe_lib.getEmittedBin();
    parent_step.dependOn(&probe_lib.step);

    if (opts.header) |hdr| {
        if (opts.compare_signatures and opts.library.root_module.root_source_file != null) {
            addCAbiSignatureCheck(b, parent_step, opts, hdr, run_tool, lib_target, should_link_libc);
        }
    }
}

fn isHostRunnableTarget(target: std.Build.ResolvedTarget) bool {
    return target.result.os.tag == builtin.os.tag and target.result.cpu.arch == builtin.cpu.arch;
}

const ModuleTargetSpec = struct {
    step_name: []const u8,
    source_path: []const u8,
    description: []const u8,
};

const module_test_specs = [_]ModuleTargetSpec{
    .{ .step_name = "test-env", .source_path = "src/env.zig", .description = "Run unit tests for src/env.zig" },
    .{ .step_name = "test-fault-stream", .source_path = "src/fault_stream.zig", .description = "Run unit tests for src/fault_stream.zig" },
    .{ .step_name = "test-sim-io", .source_path = "src/sim_io.zig", .description = "Run unit tests for src/sim_io.zig" },
    .{ .step_name = "test-crash-oracle", .source_path = "src/crash_oracle.zig", .description = "Run unit tests for src/crash_oracle.zig" },
    .{ .step_name = "test-sim-net", .source_path = "src/sim_net.zig", .description = "Run unit tests for src/sim_net.zig" },
    .{ .step_name = "test-poisons", .source_path = "src/poisons.zig", .description = "Run unit tests for src/poisons.zig" },
    .{ .step_name = "test-hash", .source_path = "src/hash.zig", .description = "Run unit tests for src/hash.zig" },
    .{ .step_name = "test-trace", .source_path = "src/trace.zig", .description = "Run unit tests for src/trace.zig" },
    .{ .step_name = "test-bfs", .source_path = "src/bfs.zig", .description = "Run unit tests for src/bfs.zig" },
    .{ .step_name = "test-shrink", .source_path = "src/shrink.zig", .description = "Run unit tests for src/shrink.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow.zig", .description = "Run unit tests for src/shadow.zig" },
    .{ .step_name = "test-shadow-harness", .source_path = "src/shadow_harness.zig", .description = "Run unit tests for src/shadow_harness.zig" },
    .{ .step_name = "test-diff", .source_path = "src/diff.zig", .description = "Run unit tests for src/diff.zig" },
    .{ .step_name = "test-sbpp", .source_path = "src/sbpp.zig", .description = "Run unit tests for src/sbpp.zig" },
    .{ .step_name = "test-conformance", .source_path = "src/conformance.zig", .description = "Run unit tests for src/conformance.zig" },
    .{ .step_name = "test-contract", .source_path = "src/contract.zig", .description = "Run unit tests for src/contract.zig" },
    .{ .step_name = "test-effects", .source_path = "src/effects.zig", .description = "Run unit tests for src/effects.zig" },
    .{ .step_name = "test-auto-shrink", .source_path = "src/auto_shrink.zig", .description = "Run unit tests for src/auto_shrink.zig" },
    .{ .step_name = "test-verify", .source_path = "src/verify.zig", .description = "Run unit tests for src/verify.zig" },
    .{ .step_name = "test-scenario", .source_path = "src/scenario.zig", .description = "Run unit tests for src/scenario.zig and src/replay.zig" },
};

fn makeLeaseReplayImports(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) []const std.Build.Module.Import {
    const sinebar_mod = b.modules.get("sinebar").?;
    const mode_replay_mod = b.createModule(.{
        .root_source_file = b.path("examples/lease_expiry_replay.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const mode_replay_exe = b.addExecutable(.{
        .name = b.fmt("example-lease-expiry-replay-{s}", .{optimizeSuffix(optimize)}),
        .root_module = mode_replay_mod,
    });
    const mode_replay_opts = b.addOptions();
    mode_replay_opts.addOption(bool, "is_native_target", isHostRunnableTarget(target));
    mode_replay_opts.addOptionPath("replay_exe_path", mode_replay_exe.getEmittedBin());

    const imports = b.allocator.alloc(std.Build.Module.Import, 1) catch @panic("OOM");
    imports[0] = .{
        .name = "lease_replay_options",
        .module = mode_replay_opts.createModule(),
    };
    return imports;
}

fn configureSbppConformanceModule(
    b: *std.Build,
    mod: *std.Build.Module,
    _: std.Build.ResolvedTarget,
    _: std.builtin.Optimize,
) void {
    mod.addAnonymousImport("sbpp_vectors", .{
        .root_source_file = b.path("vectors/sbpp_v1.json"),
    });
}

fn configureRasterDiffModule(
    b: *std.Build,
    mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) void {
    const sinebar_mod = b.modules.get("sinebar").?;
    const mode_worker_mod = b.createModule(.{
        .root_source_file = b.path("examples/sbpp_worker.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const mode_worker_exe = b.addExecutable(.{
        .name = b.fmt("example-sbpp-worker-{s}", .{optimizeSuffix(optimize)}),
        .root_module = mode_worker_mod,
    });
    const mode_worker_opts = b.addOptions();
    mode_worker_opts.addOption(bool, "is_native_target", isHostRunnableTarget(target));
    mode_worker_opts.addOptionPath("worker_exe_path", mode_worker_exe.getEmittedBin());
    mod.addOptions("sbpp_worker_options", mode_worker_opts);
}

pub const NoCommentsAllow = struct {
    safety: bool = false,
    doc_comments: bool = false,
    zig_fmt: bool = false,
};

pub const NoCommentsAuditOptions = struct {
    name: []const u8 = "no-comments",
    paths: []const std.Build.LazyPath,
    allow: NoCommentsAllow = .{},
};

pub fn addNoCommentsAudit(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: NoCommentsAuditOptions,
) void {
    if (opts.paths.len == 0) {
        @panic("addNoCommentsAudit: paths cannot be empty");
    }

    const wf = b.addWriteFiles();
    const tool_src = wf.add("no_comments_tool.zig", @embedFile("tools/no_comments_tool.zig"));
    const tool_mod = b.createModule(.{
        .root_source_file = tool_src,
        .target = b.graph.host,
        .optimize = .debug,
    });
    const tool_exe = b.addExecutable(.{
        .name = b.fmt("{s}-tool", .{opts.name}),
        .root_module = tool_mod,
        .use_llvm = preferSelfHostedBackend(b.graph.host),
        .use_lld = preferSelfHostedBackend(b.graph.host),
    });
    const run_tool = b.addRunArtifact(tool_exe);
    inline for (@typeInfo(NoCommentsAllow).@"struct".field_names) |field| {
        if (@field(opts.allow, field)) run_tool.addArg("--allow=" ++ field);
    }
    for (opts.paths) |p| {
        run_tool.addDirectoryArg(p);
    }
    parent_step.dependOn(&run_tool.step);
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const profile = b.option(
        AuditProfile,
        "audit-profile",
        "Time budget profile for audit suites (smoke or deep)",
    ) orelse .smoke;
    const report_format = b.option(
        ReportFormat,
        "sinebar-report",
        "Report output format for verification harnesses (text or json)",
    ) orelse .text;

    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Run only tests whose name contains this text in test-fast and the test-<module> steps (repeatable; no match fails)",
    ) orelse &.{};

    const default_options = b.addOptions();
    default_options.addOption(AuditProfile, "audit_profile", profile);
    default_options.addOption(ReportFormat, "report_format", report_format);

    const default_options_mod = default_options.createModule();

    const sinebar_mod = b.addModule("sinebar", .{
        .root_source_file = b.path("src/root.zig"),
    });
    sinebar_mod.addOptions("sinebar_audit_options", default_options);

    const unit_test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    unit_test_mod.addOptions("sinebar_audit_options", default_options);

    const unit_tests = b.addTest(.{
        .name = "sinebar-test",
        .root_module = unit_test_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);

    for (module_test_specs) |spec| {
        const mod_test_root = b.createModule(.{
            .root_source_file = b.path(spec.source_path),
            .target = target,
            .optimize = optimize,
        });
        mod_test_root.addOptions("sinebar_audit_options", default_options);
        const mod_step = b.step(spec.step_name, spec.description);
        if (test_filters.len > 0) {
            addFastTest(b, mod_step, .{
                .name = b.fmt("{s}-filtered", .{spec.step_name}),
                .root_source_file = b.path(spec.source_path),
                .target = target,
                .filters = test_filters,
                .imports = &.{.{ .name = "sinebar_audit_options", .module = default_options_mod }},
            });
            continue;
        }
        const mod_tests = b.addTest(.{
            .name = spec.step_name,
            .root_module = mod_test_root,
        });
        const run_mod_tests = b.addRunArtifact(mod_tests);
        mod_step.dependOn(&run_mod_tests.step);
    }

    const test_fast_step = b.step("test-fast", "Run src/ unit tests in Debug only; combine with -Dtest-filter=<text>");
    addFastTest(b, test_fast_step, .{
        .name = "sinebar-test-fast",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .filters = test_filters,
        .imports = &.{.{ .name = "sinebar_audit_options", .module = default_options_mod }},
    });

    const example_alloc_mod = b.createModule(.{
        .root_source_file = b.path("examples/alloc_store.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const example_alloc_tests = b.addTest(.{
        .name = "example-alloc-store",
        .root_module = example_alloc_mod,
    });
    const run_example_alloc_tests = b.addRunArtifact(example_alloc_tests);

    const lease_replay_mod = b.createModule(.{
        .root_source_file = b.path("examples/lease_expiry_replay.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const lease_replay_exe = b.addExecutable(.{
        .name = "example-lease-expiry-replay",
        .root_module = lease_replay_mod,
    });

    const lease_replay_options = b.addOptions();
    lease_replay_options.addOption(bool, "is_native_target", isHostRunnableTarget(target));
    lease_replay_options.addOptionPath("replay_exe_path", lease_replay_exe.getEmittedBin());
    const lease_replay_options_mod = lease_replay_options.createModule();

    const example_lease_mod = b.createModule(.{
        .root_source_file = b.path("examples/lease_expiry.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "lease_replay_options", .module = lease_replay_options_mod },
        },
    });
    const example_lease_tests = b.addTest(.{
        .name = "example-lease-expiry",
        .root_module = example_lease_mod,
    });
    const run_example_lease_tests = b.addRunArtifact(example_lease_tests);

    const shadow_shrink_options = b.addOptions();
    shadow_shrink_options.addOption(bool, "is_native_target", isHostRunnableTarget(target));
    shadow_shrink_options.addOption([]const u8, "zig_exe_path", b.graph.zig_exe);
    shadow_shrink_options.addOptionPath("sinebar_root_path", b.path("src/root.zig"));
    shadow_shrink_options.addOptionPath("fixture_root_path", b.path("examples/shadow_shrink.zig"));
    const shadow_shrink_options_mod = shadow_shrink_options.createModule();

    const example_shadow_mod = b.createModule(.{
        .root_source_file = b.path("examples/shadow_shrink.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "shadow_shrink_options", .module = shadow_shrink_options_mod },
        },
    });
    const example_shadow_tests = b.addTest(.{
        .name = "example-shadow-shrink",
        .root_module = example_shadow_mod,
    });
    const run_example_shadow_tests = b.addRunArtifact(example_shadow_tests);

    const sbpp_worker_mod = b.createModule(.{
        .root_source_file = b.path("examples/sbpp_worker.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const sbpp_worker_exe = b.addExecutable(.{
        .name = "example-sbpp-worker",
        .root_module = sbpp_worker_mod,
    });

    const sbpp_worker_options = b.addOptions();
    sbpp_worker_options.addOption(bool, "is_native_target", isHostRunnableTarget(target));
    sbpp_worker_options.addOptionPath("worker_exe_path", sbpp_worker_exe.getEmittedBin());
    const sbpp_worker_options_mod = sbpp_worker_options.createModule();

    const example_raster_mod = b.createModule(.{
        .root_source_file = b.path("examples/raster_diff.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "sbpp_worker_options", .module = sbpp_worker_options_mod },
        },
    });
    const example_raster_tests = b.addTest(.{
        .name = "example-raster-diff",
        .root_module = example_raster_mod,
    });
    const run_example_raster_tests = b.addRunArtifact(example_raster_tests);

    const example_sbpp_conformance_mod = b.createModule(.{
        .root_source_file = b.path("examples/sbpp_conformance.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    configureSbppConformanceModule(b, example_sbpp_conformance_mod, target, optimize);
    const example_sbpp_conformance_tests = b.addTest(.{
        .name = "example-sbpp-conformance",
        .root_module = example_sbpp_conformance_mod,
    });
    const run_example_sbpp_conformance_tests = b.addRunArtifact(example_sbpp_conformance_tests);

    const no_comments_test_mod = b.createModule(.{
        .root_source_file = b.path("tools/no_comments_tool.zig"),
        .target = target,
        .optimize = optimize,
    });
    const no_comments_tests = b.addTest(.{
        .name = "sinebar-no-comments-test",
        .root_module = no_comments_test_mod,
    });
    const run_no_comments_tests = b.addRunArtifact(no_comments_tests);

    const c_abi_tool_test_mod = b.createModule(.{
        .root_source_file = b.path("tools/c_abi_audit_tool.zig"),
        .target = target,
        .optimize = optimize,
    });
    const c_abi_tool_tests = b.addTest(.{
        .name = "sinebar-c-abi-tool-test",
        .root_module = c_abi_tool_test_mod,
    });
    const run_c_abi_tool_tests = b.addRunArtifact(c_abi_tool_tests);

    const c_abi_signature_tests = b.addTest(.{
        .name = "sinebar-c-abi-signature-test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/c_abi_signature_compare.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_c_abi_signature_tests = b.addRunArtifact(c_abi_signature_tests);

    const audit_tool_test_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_tool.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const audit_tool_tests = b.addTest(.{
        .name = "sinebar-audit-tool-test",
        .root_module = audit_tool_test_mod,
    });
    const run_audit_tool_tests = b.addRunArtifact(audit_tool_tests);

    const test_filter_tool_tests = b.addTest(.{
        .name = "sinebar-test-filter-tool-test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/test_filter_tool.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_test_filter_tool_tests = b.addRunArtifact(test_filter_tool_tests);

    const example_effects_mod = b.createModule(.{
        .root_source_file = b.path("examples/effects_service.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const example_effects_tests = b.addTest(.{
        .name = "example-effects-service-test",
        .root_module = example_effects_mod,
    });
    const run_example_effects_tests = b.addRunArtifact(example_effects_tests);
    const example_effects_exe = b.addExecutable(.{
        .name = "example-effects-service",
        .root_module = example_effects_mod,
    });
    const run_example_effects = b.addRunArtifact(example_effects_exe);
    const example_effects_step = b.step("example-effects", "Run examples/effects_service.zig on the deterministic test layer");
    example_effects_step.dependOn(&run_example_effects.step);

    const audit_effects_test_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_effects_tool.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    audit_effects_test_mod.addAnonymousImport("effects_source", .{ .root_source_file = b.path("src/effects.zig") });
    audit_effects_test_mod.addAnonymousImport("effects_tests_source", .{ .root_source_file = b.path("src/effects_tests.zig") });
    audit_effects_test_mod.addAnonymousImport("effects_service_source", .{ .root_source_file = b.path("examples/effects_service.zig") });
    const audit_effects_tests = b.addTest(.{
        .name = "sinebar-audit-effects-tool-test",
        .root_module = audit_effects_test_mod,
    });
    const run_audit_effects_tests = b.addRunArtifact(audit_effects_tests);

    const audit_effects_exe = b.addExecutable(.{
        .name = "sinebar-audit-effects-tool",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/audit_effects_tool.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        }),
        .use_llvm = preferSelfHostedBackend(b.graph.host),
        .use_lld = preferSelfHostedBackend(b.graph.host),
    });
    const run_audit_effects = b.addRunArtifact(audit_effects_exe);
    run_audit_effects.addArgs(&.{ "--default=src", "--sealed=src/sim_io.zig", "--sealed=src/sbpp.zig", "--sealed=src/shadow_harness.zig" });
    run_audit_effects.addPassthruArgs();
    run_audit_effects.setCwd(b.path("."));
    const audit_effects_step = b.step("audit-effects", "Report direct OS and std I/O outside cmd/, tools/, examples/, and tests; pass paths after --");
    audit_effects_step.dependOn(&run_audit_effects.step);

    const harness_failure_exe = b.addExecutable(.{
        .name = "example-harness-failure-report",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/harness_failure_report.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        }),
    });
    const run_harness_failure = b.addRunArtifact(harness_failure_exe);
    run_harness_failure.expectExitCode(3);
    const failure_report_needles: []const []const u8 = switch (report_format) {
        .text => &.{
            "sinebar harness=default_config_failure verdict=killed",
            "  clean seed=",
            "  clean signature: kind=state_mismatch origin=sut oom=false invariant=",
            " shrunk from ",
            "    [0] {\"action\":{\"add\":",
            "  clean sbtr_base64: U0JUUg",
        },
        .json => &.{
            "\"schema\":\"sinebar.harness_verdict.v2\"",
            "\"verdict\":\"killed\"",
            "\"sbtr_base64\":\"U0JUUg",
        },
    };
    for (failure_report_needles) |needle| run_harness_failure.expectStdErrMatch(needle);

    const verify_dsl_exe = b.addExecutable(.{
        .name = "example-verify-dsl",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/verify_dsl.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        }),
    });
    const example_verify_dsl_step = b.step("example-verify-dsl", "Run the verify DSL example");
    example_verify_dsl_step.dependOn(&b.addRunArtifact(verify_dsl_exe).step);
    const check_verify_dsl = b.addRunArtifact(verify_dsl_exe);
    check_verify_dsl.expectStdOutMatch("never_overdrawn");
    check_verify_dsl.expectStdOutMatch("sbtr_base64: U0JUUg");

    const example_protocol_tests = b.addTest(.{
        .name = "example-protocol-framing",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/protocol_framing.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        }),
    });
    const run_example_protocol_tests = b.addRunArtifact(example_protocol_tests);

    const protocol_step = b.step("test-protocol-framing", "Run the protocol framing example tests in Debug; combine with -Dtest-filter=<text>");
    addFastTest(b, protocol_step, .{
        .name = "protocol-framing-fast",
        .root_source_file = b.path("examples/protocol_framing.zig"),
        .target = target,
        .filters = test_filters,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });

    const scenario_exe = addScenarioRunner(b, .{
        .root_source_file = b.path("examples/protocol_framing.zig"),
        .sinebar = sinebar_mod,
    });
    const run_scenario = b.addRunArtifact(scenario_exe);
    run_scenario.has_side_effects = true;
    run_scenario.addPassthruArgs();
    const scenario_step = b.step("scenario", "Run one model scenario: -- --list, -- --test <name> [--out <path>], or -- --replay <path>");
    scenario_step.dependOn(&run_scenario.step);
    const check_scenario_replays = b.step("check-scenario-replays", "Save a replay file from a failing scenario of each engine and replay it in a new process");
    for ([_]struct { name: []const u8, steps: []const u8 }{
        .{ .name = "http1/content-length/wraps", .steps = "42 -> 21 steps" },
        .{ .name = "http1/header-count/off-by-one", .steps = "65 -> 65 steps" },
    }) |entry| {
        const save = b.addRunArtifact(scenario_exe);
        save.addArgs(&.{ "--test", entry.name, "--out" });
        const saved = save.addOutputFileArg("replay.json");
        save.expectExitCode(3);
        save.expectStdOutMatch(entry.steps);
        save.expectStdOutMatch("(minimal=true)");
        save.expectStdOutMatch("scenarios_run=1");
        const replayed = b.addRunArtifact(scenario_exe);
        replayed.addArg("--replay");
        replayed.addFileArg(saved);
        replayed.expectExitCode(0);
        replayed.expectStdOutMatch("verdict=verbatim minimality=minimal");
        check_scenario_replays.dependOn(&replayed.step);
    }
    const install_scenario_step = b.step("install-scenario", "Install the scenario runner to zig-out/bin");
    install_scenario_step.dependOn(&b.addInstallArtifact(scenario_exe, .{}).step);

    const test_step = b.step("test", "Run unit tests");
    if (test_filters.len > 0) {
        test_step.dependOn(&b.addFail("-Dtest-filter applies to test-fast and test-<module>, not to the full test step").step);
    }
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_example_alloc_tests.step);
    test_step.dependOn(&run_example_lease_tests.step);
    test_step.dependOn(&run_example_shadow_tests.step);
    test_step.dependOn(&run_example_raster_tests.step);
    test_step.dependOn(&run_example_sbpp_conformance_tests.step);
    test_step.dependOn(&run_example_protocol_tests.step);
    test_step.dependOn(check_scenario_replays);
    test_step.dependOn(&run_no_comments_tests.step);
    test_step.dependOn(&run_c_abi_tool_tests.step);
    test_step.dependOn(&run_c_abi_signature_tests.step);
    test_step.dependOn(&run_audit_tool_tests.step);
    test_step.dependOn(&run_test_filter_tool_tests.step);
    test_step.dependOn(&run_audit_effects_tests.step);
    test_step.dependOn(&run_example_effects_tests.step);
    if (isHostRunnableTarget(target)) {
        test_step.dependOn(&run_harness_failure.step);
        test_step.dependOn(&run_example_effects.step);
        test_step.dependOn(&check_verify_dsl.step);
    } else {
        test_step.dependOn(&harness_failure_exe.step);
        test_step.dependOn(&example_effects_exe.step);
        test_step.dependOn(&verify_dsl_exe.step);
    }

    const fmt_paths = [_]std.Build.LazyPath{
        b.path("build.zig"),
        b.path("build.zig.zon"),
        b.path("src"),
        b.path("examples"),
        b.path("tools"),
    };

    const audit_tool_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_tool.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    });
    const audit_tool_exe = b.addExecutable(.{
        .name = "sinebar-audit-tool",
        .root_module = audit_tool_mod,
        .use_llvm = preferSelfHostedBackend(b.graph.host),
        .use_lld = preferSelfHostedBackend(b.graph.host),
    });

    const run_audit_map = b.addRunArtifact(audit_tool_exe);
    run_audit_map.addArg("map");
    run_audit_map.addDirectoryArg(b.path("."));
    const audit_map_step = b.step("audit-map", "Print live file-to-test-target map with non-test and test line counts");
    audit_map_step.dependOn(&run_audit_map.step);

    const boundaries_fmt = b.addFmt(.{
        .paths = &fmt_paths,
        .check = true,
    });
    const run_audit_boundaries = b.addRunArtifact(audit_tool_exe);
    run_audit_boundaries.addArg("boundaries");
    run_audit_boundaries.addDirectoryArg(b.path("."));

    const check_rules_step = b.step("check-rules", "Run the cheap repository checks: formatting, module boundaries, and the no-comments rule");
    check_rules_step.dependOn(&boundaries_fmt.step);
    check_rules_step.dependOn(&run_audit_boundaries.step);
    addNoCommentsAudit(b, check_rules_step, .{ .name = "sinebar-no-comments", .paths = &fmt_paths });

    const pure_freestanding_paths = [_]struct { name: []const u8, path: []const u8, needs_opts: bool }{
        .{ .name = "hash", .path = "src/hash.zig", .needs_opts = false },
        .{ .name = "poisons", .path = "src/poisons.zig", .needs_opts = false },
        .{ .name = "trace", .path = "src/trace.zig", .needs_opts = false },
        .{ .name = "bfs", .path = "src/bfs.zig", .needs_opts = false },
        .{ .name = "shrink", .path = "src/shrink.zig", .needs_opts = false },
        .{ .name = "conformance", .path = "src/conformance.zig", .needs_opts = false },
        .{ .name = "contract", .path = "src/contract.zig", .needs_opts = false },
        .{ .name = "fault_stream", .path = "src/fault_stream.zig", .needs_opts = false },
        .{ .name = "shadow", .path = "src/shadow.zig", .needs_opts = true },
        .{ .name = "shadow_detail", .path = "src/shadow_detail.zig", .needs_opts = false },
        .{ .name = "shadow_harness", .path = "src/shadow_harness.zig", .needs_opts = true },
        .{ .name = "shadow_sensitivity", .path = "src/shadow_sensitivity.zig", .needs_opts = true },
        .{ .name = "sbpp_wire", .path = "src/sbpp_wire.zig", .needs_opts = false },
        .{ .name = "crash_oracle", .path = "src/crash_oracle.zig", .needs_opts = false },
        .{ .name = "effects", .path = "src/effects.zig", .needs_opts = false },
        .{ .name = "effects_tests", .path = "src/effects_tests.zig", .needs_opts = false },
        .{ .name = "auto_shrink", .path = "src/auto_shrink.zig", .needs_opts = true },
        .{ .name = "verify", .path = "src/verify.zig", .needs_opts = true },
        .{ .name = "verify_tests", .path = "src/verify_tests.zig", .needs_opts = true },
        .{ .name = "replay", .path = "src/replay.zig", .needs_opts = true },
        .{ .name = "scenario", .path = "src/scenario.zig", .needs_opts = true },
        .{ .name = "sim_net", .path = "src/sim_net.zig", .needs_opts = false },
    };
    var pure_freestanding_imports: [pure_freestanding_paths.len]std.Build.Module.Import = undefined;
    for (pure_freestanding_paths, 0..) |entry, i| {
        const mod = b.createModule(.{ .root_source_file = b.path(entry.path) });
        if (entry.needs_opts) {
            mod.addImport("sinebar_audit_options", default_options_mod);
        }
        pure_freestanding_imports[i] = .{
            .name = entry.name,
            .module = mod,
        };
    }
    const check_pure_freestanding_step = b.step(
        "check-pure-freestanding",
        "Compile-check pure Sinebar modules on x86_64/aarch64 freestanding targets with refAllDecls",
    );
    const sim_net_fs_wf = b.addWriteFiles();
    const sim_net_fs_src = sim_net_fs_wf.add("sim_net_freestanding_fixture.zig",
        \\const sim_net = @import("sim_net");
        \\pub const Net = sim_net.SimNetwork(u8, 4, 4);
        \\pub fn exercise() sim_net.NetError!u8 {
        \\    var net = try Net.initWithSkews(2, .{}, &.{
        \\        .{ .drift_ppm = sim_net.min_drift_ppm },
        \\        .{ .mono_offset_ns = 10 },
        \\    });
        \\    try net.sendDelayed(0, 1, 7, 1);
        \\    _ = try net.apply(.{ .advance_all = .{ .delta_ns = 2 } });
        \\    var act_buf: [4]sim_net.NetAction = undefined;
        \\    const acts = net.appendDeliverableActions(&act_buf);
        \\    if (acts.len == 0) return 0;
        \\    const out = try net.apply(acts[0]);
        \\    return switch (out) {
        \\        .none => 0,
        \\        .delivered => |env_msg| env_msg.payload,
        \\    };
        \\}
        \\
    );
    const sim_net_fs_mod = b.createModule(.{
        .root_source_file = sim_net_fs_src,
        .imports = &.{.{ .name = "sim_net", .module = pure_freestanding_imports[pure_freestanding_paths.len - 1].module }},
    });
    var all_freestanding_imports: [pure_freestanding_paths.len + 1]std.Build.Module.Import = undefined;
    @memcpy(all_freestanding_imports[0..pure_freestanding_paths.len], &pure_freestanding_imports);
    all_freestanding_imports[pure_freestanding_paths.len] = .{
        .name = "sim_net_fixture",
        .module = sim_net_fs_mod,
    };
    addContractAudit(b, check_pure_freestanding_step, .{
        .name = "sinebar-pure",
        .freestanding_modules = &all_freestanding_imports,
        .prerequisites = &.{check_rules_step},
    });

    const check_32bit_step = b.step(
        "check-32bit",
        "Compile the pure modules for x86 freestanding and every unit test for x86 Linux",
    );
    addContractAudit(b, check_32bit_step, .{
        .name = "sinebar-pure-32bit",
        .freestanding_modules = &all_freestanding_imports,
        .freestanding_targets = &default_32bit_freestanding_targets,
        .freestanding_optimize = .debug,
        .prerequisites = &.{check_rules_step},
    });
    const tests_32bit = b.addTest(.{
        .name = "sinebar-test-x86-linux",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = b.resolveTargetQuery(.{ .cpu_arch = .x86, .os_tag = .linux, .abi = .musl }),
            .optimize = .debug,
            .imports = &.{.{ .name = "sinebar_audit_options", .module = default_options_mod }},
        }),
    });
    tests_32bit.step.dependOn(check_rules_step);
    check_32bit_step.dependOn(&tests_32bit.step);

    const audit_boundaries_step = b.step("audit-boundaries", "Check formatting, zero external dependencies, freestanding purity, and Layer 3 hygiene ratchet");
    audit_boundaries_step.dependOn(check_rules_step);
    audit_boundaries_step.dependOn(&run_audit_tool_tests.step);
    audit_boundaries_step.dependOn(check_pure_freestanding_step);
    audit_boundaries_step.dependOn(check_32bit_step);

    const consumer_cache_dir = std.Build.LazyPath.cache_root.path(b, "consumer-smoke-cache");
    const consumer_plain_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "test",
        "--cache-dir",
    });
    consumer_plain_cmd.addDirectoryArg(consumer_cache_dir);
    consumer_plain_cmd.setCwd(b.path("examples/consumer_smoke"));

    const consumer_audit_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "audit",
        "-Denable-audit=true",
        "--cache-dir",
    });
    consumer_audit_cmd.addDirectoryArg(consumer_cache_dir);
    consumer_audit_cmd.setCwd(b.path("examples/consumer_smoke"));
    consumer_audit_cmd.step.dependOn(&consumer_plain_cmd.step);

    const gate_probe_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "gate-probe",
        "-Denable-audit=true",
        "--summary",
        "all",
        "--cache-dir",
    });
    gate_probe_cmd.setName("broken Debug leg blocks optimized compiles");
    gate_probe_cmd.addDirectoryArg(consumer_cache_dir);
    gate_probe_cmd.setCwd(b.path("examples/consumer_smoke"));
    gate_probe_cmd.expectExitCode(1);
    for ([_][]const u8{
        "run test gate-probe-debug 0 pass, 1 fail (1 total)",
        "compile test gate-probe-release-safe safe native transitive failure",
        "compile test gate-probe-release-fast fast native transitive failure",
        "compile exe gate-probe-helper-safe safe native transitive failure",
        "compile exe gate-probe-helper-fast fast native transitive failure",
    }) |needle| gate_probe_cmd.expectStdErrMatch(needle);

    const zero_match_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "test-fast",
        "-Denable-audit=true",
        "-Dtest-filter=no-such-test-name",
        "--cache-dir",
    });
    zero_match_cmd.setName("test filter without a match fails");
    zero_match_cmd.addDirectoryArg(consumer_cache_dir);
    zero_match_cmd.setCwd(b.path("examples/consumer_smoke"));
    zero_match_cmd.expectExitCode(1);
    zero_match_cmd.expectStdErrMatch("test filter 'no-such-test-name' matched no tests");

    const c_abi_mutation_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "c-abi-mutation-probe",
        "-Denable-audit=true",
        "--cache-dir",
    });
    c_abi_mutation_cmd.setName("C ABI audit rejects mutated headers and unlisted exports");
    c_abi_mutation_cmd.addDirectoryArg(consumer_cache_dir);
    c_abi_mutation_cmd.setCwd(b.path("examples/consumer_smoke"));
    c_abi_mutation_cmd.expectExitCode(1);
    for ([_][]const u8{
        "consumer_smoke_add return type: type differs: header has u64, Zig has u32",
        "consumer_smoke_add parameter 1: type differs: header has u64, Zig has u32",
        "demo_point: size differs: header has 16, Zig has 8",
        "demo_point.y: offset differs: header has 8, Zig has 4",
        "exports 'consumer_smoke_tls_bump', which is missing from .symbols",
        "flagged_level parameter 1: type differs: header has u64, Zig has u32",
        "passes -fshort-enums in .c_flags",
    }) |needle| c_abi_mutation_cmd.expectStdErrMatch(needle);

    const prerequisite_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "prerequisite-probe",
        "-Denable-audit=true",
        "--summary",
        "all",
        "--cache-dir",
    });
    prerequisite_cmd.setName("a failed prerequisite blocks the Debug leg and its helpers");
    prerequisite_cmd.addDirectoryArg(consumer_cache_dir);
    prerequisite_cmd.setCwd(b.path("examples/consumer_smoke"));
    prerequisite_cmd.expectExitCode(1);
    for ([_][]const u8{
        "prerequisite failed on purpose",
        "compile test prerequisite-probe-debug debug native transitive failure",
        "compile exe gate-probe-helper-debug debug native transitive failure",
        "compile test prerequisite-probe-release-safe safe native transitive failure",
    }) |needle| prerequisite_cmd.expectStdErrMatch(needle);

    const fast_test_failure_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "fast-test-failure-probe",
        "-Denable-audit=true",
        "--summary",
        "all",
        "--cache-dir",
    });
    fast_test_failure_cmd.setName("fast tests use the build system's executor and print their failures");
    fast_test_failure_cmd.addDirectoryArg(consumer_cache_dir);
    fast_test_failure_cmd.setCwd(b.path("examples/consumer_smoke"));
    fast_test_failure_cmd.expectExitCode(1);
    for ([_][]const u8{
        "unable to spawn foreign binary",
        "run fast tests foreign-fast-test failure",
        "failing_test.test.fails so its output can be checked",
        "FAIL (TestExpectedEqual)",
        "run fast tests failing-fast-test failure",
    }) |needle| fast_test_failure_cmd.expectStdErrMatch(needle);

    const no_comments_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "no-comments-probe",
        "-Denable-audit=true",
        "--summary",
        "all",
        "--cache-dir",
    });
    no_comments_cmd.setName("no-comments audit lists every violation and honors its allowlist");
    no_comments_cmd.addDirectoryArg(consumer_cache_dir);
    no_comments_cmd.setCwd(b.path("examples/consumer_smoke"));
    no_comments_cmd.expectExitCode(1);
    for ([_][]const u8{
        "first.zig:1 contains a forbidden comment",
        "first.zig:3 contains a forbidden comment",
        "second.zig:1 contains a forbidden doc comment",
        "no-comments: 3 violation(s) in 2 file(s)",
        "run exe allowed-comments-tool success",
    }) |needle| no_comments_cmd.expectStdErrMatch(needle);

    const attestation_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "attestation-probe",
        "-Denable-audit=true",
        "--summary",
        "all",
        "--cache-dir",
    });
    attestation_cmd.setName("a failed freestanding compile withholds the contract attestation");
    attestation_cmd.addDirectoryArg(consumer_cache_dir);
    attestation_cmd.setCwd(b.path("examples/consumer_smoke"));
    attestation_cmd.expectExitCode(1);
    for ([_][]const u8{
        "impure_kernel cannot build without an operating system",
        "WriteFile freestanding_attestation.zig transitive failure",
        "compile test attestation-probe debug native transitive failure",
    }) |needle| attestation_cmd.expectStdErrMatch(needle);

    const offline_lazy_files = b.addWriteFiles();
    _ = offline_lazy_files.addCopyFile(b.path("examples/consumer_smoke/build.zig"), "build.zig");
    _ = offline_lazy_files.addCopyFile(b.path("examples/consumer_smoke/src/plain_test.zig"), "src/plain_test.zig");
    _ = offline_lazy_files.add("build.zig.zon",
        \\.{
        \\    .name = .sinebar_offline_lazy_smoke,
        \\    .version = "0.0.1",
        \\    .fingerprint = 0x3bc1fc2ffc2fbc1,
        \\    .minimum_zig_version = "0.17.1",
        \\    .dependencies = .{
        \\        .sinebar = .{
        \\            .url = "https://127.0.0.1:1/unavailable-sinebar.tar.gz",
        \\            .hash = "sinebar-0.1.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        \\            .lazy = true,
        \\        },
        \\    },
        \\    .paths = .{""},
        \\}
        \\
    );
    const offline_lazy_cache_dir = std.Build.LazyPath.cache_root.path(b, "consumer-offline-lazy-cache");
    const consumer_offline_lazy_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "test",
        "--cache-dir",
    });
    consumer_offline_lazy_cmd.addDirectoryArg(offline_lazy_cache_dir);
    consumer_offline_lazy_cmd.setCwd(offline_lazy_files.getDirectory());
    consumer_offline_lazy_cmd.step.dependOn(&offline_lazy_files.step);

    const audit_debug_step = b.step("audit-debug", "Run the cheap repository checks and every Debug leg of the audit matrix");
    audit_debug_step.dependOn(check_rules_step);
    consumer_audit_cmd.step.dependOn(audit_debug_step);

    const audit_step = b.step("audit", "Run Debug legs first, then the ReleaseSafe and ReleaseFast verification matrix");
    if (test_filters.len > 0) {
        audit_step.dependOn(&b.addFail("-Dtest-filter applies to test-fast and test-<module>, not to the audit step").step);
    }
    audit_step.dependOn(audit_boundaries_step);
    for ([_]*std.Build.Step.Run{
        gate_probe_cmd,
        prerequisite_cmd,
        c_abi_mutation_cmd,
        zero_match_cmd,
        fast_test_failure_cmd,
        no_comments_cmd,
        attestation_cmd,
    }) |probe_cmd| {
        probe_cmd.step.dependOn(check_rules_step);
        audit_step.dependOn(&probe_cmd.step);
    }
    audit_step.dependOn(&consumer_audit_cmd.step);
    audit_step.dependOn(&consumer_offline_lazy_cmd.step);
    addAuditMatrix(b, audit_step, .{
        .name = "sinebar-audit",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .profile = profile,
        .report_format = report_format,
        .prerequisites = &.{check_rules_step},
        .debug_gate = audit_debug_step,
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-alloc-store-audit",
        .root_source_file = b.path("examples/alloc_store.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .profile = profile,
        .report_format = report_format,
        .prerequisites = &.{check_rules_step},
        .debug_gate = audit_debug_step,
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-shadow-shrink-audit",
        .root_source_file = b.path("examples/shadow_shrink.zig"),
        .target = target,
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "shadow_shrink_options", .module = shadow_shrink_options_mod },
        },
        .profile = profile,
        .report_format = report_format,
        .prerequisites = &.{check_rules_step},
        .debug_gate = audit_debug_step,
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-lease-expiry-audit",
        .root_source_file = b.path("examples/lease_expiry.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .make_imports = makeLeaseReplayImports,
        .profile = profile,
        .report_format = report_format,
        .prerequisites = &.{check_rules_step},
        .debug_gate = audit_debug_step,
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-raster-diff-audit",
        .root_source_file = b.path("examples/raster_diff.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .configure_module = configureRasterDiffModule,
        .profile = profile,
        .report_format = report_format,
        .prerequisites = &.{check_rules_step},
        .debug_gate = audit_debug_step,
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-sbpp-conformance-audit",
        .root_source_file = b.path("examples/sbpp_conformance.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .configure_module = configureSbppConformanceModule,
        .profile = profile,
        .report_format = report_format,
        .prerequisites = &.{check_rules_step},
        .debug_gate = audit_debug_step,
    });
}
