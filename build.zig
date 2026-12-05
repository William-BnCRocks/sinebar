const std = @import("std");
const builtin = @import("builtin");

pub const AuditProfile = enum {
    smoke,
    deep,
};

pub const AuditMatrixOptions = struct {
    name: []const u8 = "sinebar-audit",
    root_source_file: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    /// Optimization modes to compile and run on `target`.
    /// Defaults to Debug, ReleaseSafe, and ReleaseFast.
    /// May be empty only when `cross_targets` is non-empty.
    modes: []const std.builtin.Optimize = &.{ .debug, .safe, .fast },
    /// Optional test name filters forwarded to `b.addTest`.
    filters: []const []const u8 = &.{},
    /// Optional `link_libc` setting applied to every matrix root module.
    link_libc: ?bool = null,
    /// Static imported modules shared across all matrix legs.
    /// Modules passed here (and their transitive imports) must leave `.optimize`
    /// unset (and `.target` unset when `cross_targets` is non-empty) so each
    /// matrix leg inherits its own optimization mode and target.
    /// For dependencies that pin `.optimize` or `.target` (such as
    /// `b.dependency(..., .{ .target = target, .optimize = optimize })`), use
    /// `make_imports` instead.
    imports: []const std.Build.Module.Import = &.{},
    /// Optional per-leg import factory invoked for each native mode leg and
    /// each `cross_targets` compile-check leg. Modules returned here may pin
    /// `.optimize` to the leg's `optimize` mode and `.target` to `target`.
    make_imports: ?*const fn (
        b: *std.Build,
        target: std.Build.ResolvedTarget,
        optimize: std.builtin.Optimize,
    ) []const std.Build.Module.Import = null,
    /// Optional per-leg root module customizer invoked after creating each
    /// leg's root module and before `b.addTest` (e.g. `linkSystemLibrary`,
    /// `addCSourceFiles`, `addOptions`, or non-sinebar `addAnonymousImport`).
    /// Imports that depend on `sinebar` or `sinebar_audit_options` must be
    /// provided via `imports` or `make_imports` so `addAuditMatrix` can wire
    /// `sinebar_audit_options` consistently and preserve module identity.
    configure_module: ?*const fn (
        b: *std.Build,
        mod: *std.Build.Module,
        target: std.Build.ResolvedTarget,
        optimize: std.builtin.Optimize,
    ) void = null,
    cross_targets: []const std.Target.Query = &.{},
    /// Optimization mode used for `cross_targets` compile-only legs.
    cross_optimize: std.builtin.Optimize = .safe,
    profile: AuditProfile = .smoke,
    fmt_paths: []const std.Build.LazyPath = &.{},
};

fn optimizeSuffix(mode: std.builtin.Optimize) []const u8 {
    return switch (mode) {
        .debug => "debug",
        .safe => "release-safe",
        .fast => "release-fast",
        .small => "release-small",
    };
}

fn checkUniqueImportNames(imports: []const std.Build.Module.Import, source: []const u8) void {
    for (imports, 0..) |imp, i| {
        for (imports[i + 1 ..]) |other| {
            if (std.mem.eql(u8, imp.name, other.name)) {
                std.debug.panic(
                    "addAuditMatrix: duplicate import '{s}' in {s}",
                    .{ imp.name, source },
                );
            }
        }
    }
}

fn prepareMatrixImports(
    b: *std.Build,
    imports: []const std.Build.Module.Import,
    check_target: bool,
    expected_target: ?std.Build.ResolvedTarget,
    expected_optimize: ?std.builtin.Optimize,
    profile_mod: *std.Build.Module,
    existing_clones: ?*const std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module),
    out_clones: ?*std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module),
) []const std.Build.Module.Import {
    if (imports.len == 0) return &.{};
    checkUniqueImportNames(imports, if (expected_optimize != null) "make_imports" else "imports");

    var visited: std.AutoArrayHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer visited.deinit(b.allocator);

    var direct_needs_profile: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer direct_needs_profile.deinit(b.allocator);

    var needs_profile: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer needs_profile.deinit(b.allocator);

    var stack: std.ArrayList(std.Build.Module.Import) = .empty;
    defer stack.deinit(b.allocator);

    stack.appendSlice(b.allocator, imports) catch @panic("OOM");
    while (stack.pop()) |imp| {
        if (std.mem.eql(u8, imp.name, "sinebar_audit_options")) continue;

        if (std.mem.eql(u8, imp.name, "sinebar") or imp.module.import_table.contains("sinebar_audit_options")) {
            direct_needs_profile.put(b.allocator, imp.module, {}) catch @panic("OOM");
            needs_profile.put(b.allocator, imp.module, {}) catch @panic("OOM");
        }

        const gop = visited.getOrPut(b.allocator, imp.module) catch @panic("OOM");
        if (gop.found_existing) continue;

        if (imp.module.optimize) |pinned| {
            if (expected_optimize) |expected| {
                if (pinned != expected) {
                    std.debug.panic(
                        "addAuditMatrix: make_imports returned module '{s}' pinned to .{s} for .{s} leg",
                        .{ imp.name, @tagName(pinned), @tagName(expected) },
                    );
                }
            } else {
                std.debug.panic(
                    "addAuditMatrix: imported module '{s}' pins .optimize; leave .optimize unset or use make_imports so each matrix leg uses its own optimize mode",
                    .{imp.name},
                );
            }
        }
        if (imp.module.resolved_target) |pinned_target| {
            if (expected_target) |expected| {
                if (!pinned_target.query.eql(expected.query)) {
                    std.debug.panic(
                        "addAuditMatrix: make_imports returned module '{s}' pinned to a different target than the matrix leg",
                        .{imp.name},
                    );
                }
            } else if (check_target) {
                std.debug.panic(
                    "addAuditMatrix: imported module '{s}' pins .target; leave .target unset or use make_imports when cross_targets is non-empty",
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

    var local_clones: std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module) = .empty;
    defer if (out_clones == null) local_clones.deinit(b.allocator);
    const clones = out_clones orelse &local_clones;

    var np_it = needs_profile.keyIterator();
    while (np_it.next()) |orig_ptr| {
        const orig = orig_ptr.*;
        if (existing_clones) |shared| {
            if (shared.contains(orig)) continue;
        }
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
            const child = (if (existing_clones) |shared| shared.get(orig_child) else null) orelse
                clones.get(orig_child) orelse
                orig_child;
            cloned.addImport(entry.key_ptr.*, child);
        }
        if (direct_needs_profile.contains(orig)) {
            cloned.addImport("sinebar_audit_options", profile_mod);
        }
    }

    const result = b.allocator.alloc(std.Build.Module.Import, imports.len) catch @panic("OOM");
    for (imports, 0..) |imp, i| {
        if (std.mem.eql(u8, imp.name, "sinebar_audit_options")) {
            result[i] = .{ .name = imp.name, .module = profile_mod };
        } else {
            const resolved = (if (existing_clones) |shared| shared.get(imp.module) else null) orelse
                clones.get(imp.module) orelse
                imp.module;
            result[i] = .{
                .name = imp.name,
                .module = resolved,
            };
        }
    }
    return result;
}

fn combineMatrixImports(
    b: *std.Build,
    static_imports: []const std.Build.Module.Import,
    leg_imports: []const std.Build.Module.Import,
) []const std.Build.Module.Import {
    if (leg_imports.len == 0) return static_imports;
    if (static_imports.len == 0) return leg_imports;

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

    const combined = b.allocator.alloc(
        std.Build.Module.Import,
        static_imports.len + leg_imports.len,
    ) catch @panic("OOM");
    @memcpy(combined[0..static_imports.len], static_imports);
    @memcpy(combined[static_imports.len..], leg_imports);
    return combined;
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

    const profile_options = b.addOptions();
    profile_options.addOption(AuditProfile, "audit_profile", opts.profile);
    const profile_mod = profile_options.createModule();

    var static_clones: std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module) = .empty;
    defer static_clones.deinit(b.allocator);

    const static_imports = prepareMatrixImports(
        b,
        opts.imports,
        opts.cross_targets.len > 0,
        null,
        null,
        profile_mod,
        null,
        &static_clones,
    );

    for (opts.modes) |mode| {
        const leg_imports = if (opts.make_imports) |make_fn|
            prepareMatrixImports(
                b,
                make_fn(b, opts.target, mode),
                false,
                opts.target,
                mode,
                profile_mod,
                &static_clones,
                null,
            )
        else
            &[_]std.Build.Module.Import{};
        const combined_imports = combineMatrixImports(b, static_imports, leg_imports);

        const mod = b.createModule(.{
            .root_source_file = opts.root_source_file,
            .target = opts.target,
            .optimize = mode,
            .link_libc = opts.link_libc,
            .imports = combined_imports,
        });
        if (opts.configure_module) |configure_fn| {
            configure_fn(b, mod, opts.target, mode);
        }
        mod.addImport("sinebar_audit_options", profile_mod);

        const tests = b.addTest(.{
            .name = b.fmt("{s}-{s}", .{ opts.name, optimizeSuffix(mode) }),
            .root_module = mod,
            .filters = opts.filters,
        });
        const run_tests = b.addRunArtifact(tests);
        parent_step.dependOn(&run_tests.step);
    }

    for (opts.cross_targets, 0..) |query, idx| {
        const cross_target = b.resolveTargetQuery(query);
        const leg_imports = if (opts.make_imports) |make_fn|
            prepareMatrixImports(
                b,
                make_fn(b, cross_target, opts.cross_optimize),
                false,
                cross_target,
                opts.cross_optimize,
                profile_mod,
                &static_clones,
                null,
            )
        else
            &[_]std.Build.Module.Import{};
        const combined_imports = combineMatrixImports(b, static_imports, leg_imports);

        const cross_mod = b.createModule(.{
            .root_source_file = opts.root_source_file,
            .target = cross_target,
            .optimize = opts.cross_optimize,
            .link_libc = opts.link_libc,
            .imports = combined_imports,
        });
        if (opts.configure_module) |configure_fn| {
            configure_fn(b, cross_mod, cross_target, opts.cross_optimize);
        }
        cross_mod.addImport("sinebar_audit_options", profile_mod);

        const cross_tests = b.addTest(.{
            .name = b.fmt("{s}-cross-{d}", .{ opts.name, idx }),
            .root_module = cross_mod,
            .filters = opts.filters,
        });
        _ = cross_tests.getEmittedBin();
        parent_step.dependOn(&cross_tests.step);
    }

    if (opts.fmt_paths.len > 0) {
        const fmt_check = b.addFmt(.{
            .paths = opts.fmt_paths,
            .check = true,
        });
        parent_step.dependOn(&fmt_check.step);
    }
}

fn isHostRunnableTarget(target: std.Build.ResolvedTarget) bool {
    return target.result.os.tag == builtin.os.tag and target.result.cpu.arch == builtin.cpu.arch;
}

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

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const profile = b.option(
        AuditProfile,
        "audit-profile",
        "Time budget profile for audit suites (smoke or deep)",
    ) orelse .smoke;

    const default_options = b.addOptions();
    default_options.addOption(AuditProfile, "audit_profile", profile);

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

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_example_alloc_tests.step);
    test_step.dependOn(&run_example_lease_tests.step);
    test_step.dependOn(&run_example_shadow_tests.step);
    test_step.dependOn(&run_example_raster_tests.step);

    const audit_step = b.step("audit", "Run Debug, ReleaseSafe, and ReleaseFast verification matrix");
    addAuditMatrix(b, audit_step, .{
        .name = "sinebar-audit",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .profile = profile,
        .fmt_paths = &.{ b.path("build.zig"), b.path("build.zig.zon"), b.path("src"), b.path("examples") },
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-alloc-store-audit",
        .root_source_file = b.path("examples/alloc_store.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .profile = profile,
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
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-lease-expiry-audit",
        .root_source_file = b.path("examples/lease_expiry.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .make_imports = makeLeaseReplayImports,
        .profile = profile,
    });
    addAuditMatrix(b, audit_step, .{
        .name = "example-raster-diff-audit",
        .root_source_file = b.path("examples/raster_diff.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .configure_module = configureRasterDiffModule,
        .profile = profile,
    });
}
