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
    /// Imported modules (and their transitive imports) must leave `.optimize` unset
    /// (and `.target` unset when `cross_targets` is non-empty) so each matrix leg
    /// inherits its own optimization mode and target.
    imports: []const std.Build.Module.Import = &.{},
    cross_targets: []const std.Target.Query = &.{},
    profile: AuditProfile = .smoke,
    fmt_paths: []const std.Build.LazyPath = &.{},
};

fn prepareMatrixImports(
    b: *std.Build,
    imports: []const std.Build.Module.Import,
    check_target: bool,
    profile_mod: *std.Build.Module,
) []const std.Build.Module.Import {
    if (imports.len == 0) return &.{};

    var clones: std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module) = .empty;
    defer clones.deinit(b.allocator);

    var needs_profile: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    defer needs_profile.deinit(b.allocator);

    var stack: std.ArrayList(std.Build.Module.Import) = .empty;
    defer stack.deinit(b.allocator);

    stack.appendSlice(b.allocator, imports) catch @panic("OOM");
    while (stack.pop()) |imp| {
        if (std.mem.eql(u8, imp.name, "sinebar_audit_options")) continue;

        if (std.mem.eql(u8, imp.name, "sinebar") or imp.module.import_table.contains("sinebar_audit_options")) {
            needs_profile.put(b.allocator, imp.module, {}) catch @panic("OOM");
        }

        const gop = clones.getOrPut(b.allocator, imp.module) catch @panic("OOM");
        if (gop.found_existing) continue;

        if (imp.module.optimize != null) {
            std.debug.panic(
                "addAuditMatrix: imported module '{s}' pins .optimize; leave .optimize unset so it inherits Debug, ReleaseSafe, and ReleaseFast matrix modes",
                .{imp.name},
            );
        }
        if (check_target and imp.module.resolved_target != null) {
            std.debug.panic(
                "addAuditMatrix: imported module '{s}' pins .target; leave .target unset when cross_targets is non-empty",
                .{imp.name},
            );
        }

        const cloned = b.allocator.create(std.Build.Module) catch @panic("OOM");
        cloned.* = imp.module.*;
        cloned.cached_graph = .{ .modules = &.{}, .names = &.{} };
        cloned.import_table = .empty;
        gop.value_ptr.* = cloned;

        var it = imp.module.import_table.iterator();
        while (it.next()) |entry| {
            stack.append(b.allocator, .{
                .name = entry.key_ptr.*,
                .module = entry.value_ptr.*,
            }) catch @panic("OOM");
        }
    }

    var clone_it = clones.iterator();
    while (clone_it.next()) |pair| {
        const orig = pair.key_ptr.*;
        const cloned = pair.value_ptr.*;
        var it = orig.import_table.iterator();
        while (it.next()) |entry| {
            if (std.mem.eql(u8, entry.key_ptr.*, "sinebar_audit_options")) continue;
            const child = clones.get(entry.value_ptr.*) orelse entry.value_ptr.*;
            cloned.addImport(entry.key_ptr.*, child);
        }
        if (needs_profile.contains(orig)) {
            cloned.addImport("sinebar_audit_options", profile_mod);
        }
    }

    const result = b.allocator.alloc(std.Build.Module.Import, imports.len) catch @panic("OOM");
    for (imports, 0..) |imp, i| {
        if (std.mem.eql(u8, imp.name, "sinebar_audit_options")) {
            result[i] = .{ .name = imp.name, .module = profile_mod };
        } else {
            result[i] = .{
                .name = imp.name,
                .module = clones.get(imp.module) orelse imp.module,
            };
        }
    }
    return result;
}

pub fn addAuditMatrix(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: AuditMatrixOptions,
) void {
    const profile_options = b.addOptions();
    profile_options.addOption(AuditProfile, "audit_profile", opts.profile);
    const profile_mod = profile_options.createModule();

    const matrix_imports = prepareMatrixImports(
        b,
        opts.imports,
        opts.cross_targets.len > 0,
        profile_mod,
    );

    const modes = [_]struct {
        mode: std.builtin.OptimizeMode,
        suffix: []const u8,
    }{
        .{ .mode = .Debug, .suffix = "debug" },
        .{ .mode = .ReleaseSafe, .suffix = "release-safe" },
        .{ .mode = .ReleaseFast, .suffix = "release-fast" },
    };

    for (modes) |entry| {
        const mod = b.createModule(.{
            .root_source_file = opts.root_source_file,
            .target = opts.target,
            .optimize = entry.mode,
            .imports = matrix_imports,
        });
        mod.addImport("sinebar_audit_options", profile_mod);

        const tests = b.addTest(.{
            .name = b.fmt("{s}-{s}", .{ opts.name, entry.suffix }),
            .root_module = mod,
        });
        const run_tests = b.addRunArtifact(tests);
        parent_step.dependOn(&run_tests.step);
    }

    for (opts.cross_targets, 0..) |query, idx| {
        const cross_mod = b.createModule(.{
            .root_source_file = opts.root_source_file,
            .target = b.resolveTargetQuery(query),
            .optimize = .ReleaseSafe,
            .imports = matrix_imports,
        });
        cross_mod.addImport("sinebar_audit_options", profile_mod);

        const cross_tests = b.addTest(.{
            .name = b.fmt("{s}-cross-{d}", .{ opts.name, idx }),
            .root_module = cross_mod,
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
    const lease_audit_modes = [_]struct {
        mode: std.builtin.OptimizeMode,
        suffix: []const u8,
    }{
        .{ .mode = .Debug, .suffix = "debug" },
        .{ .mode = .ReleaseSafe, .suffix = "release-safe" },
        .{ .mode = .ReleaseFast, .suffix = "release-fast" },
    };
    for (lease_audit_modes) |entry| {
        const mode_replay_mod = b.createModule(.{
            .root_source_file = b.path("examples/lease_expiry_replay.zig"),
            .target = target,
            .optimize = entry.mode,
            .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        });
        const mode_replay_exe = b.addExecutable(.{
            .name = b.fmt("example-lease-expiry-replay-{s}", .{entry.suffix}),
            .root_module = mode_replay_mod,
        });
        const mode_replay_opts = b.addOptions();
        mode_replay_opts.addOption(bool, "is_native_target", isHostRunnableTarget(target));
        mode_replay_opts.addOptionPath("replay_exe_path", mode_replay_exe.getEmittedBin());

        const mode_lease_mod = b.createModule(.{
            .root_source_file = b.path("examples/lease_expiry.zig"),
            .target = target,
            .optimize = entry.mode,
            .imports = &.{
                .{ .name = "sinebar", .module = sinebar_mod },
                .{ .name = "lease_replay_options", .module = mode_replay_opts.createModule() },
            },
        });
        mode_lease_mod.addOptions("sinebar_audit_options", default_options);

        const mode_lease_tests = b.addTest(.{
            .name = b.fmt("example-lease-expiry-audit-{s}", .{entry.suffix}),
            .root_module = mode_lease_mod,
        });
        const run_mode_lease_tests = b.addRunArtifact(mode_lease_tests);
        audit_step.dependOn(&run_mode_lease_tests.step);

        const mode_worker_mod = b.createModule(.{
            .root_source_file = b.path("examples/sbpp_worker.zig"),
            .target = target,
            .optimize = entry.mode,
            .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        });
        const mode_worker_exe = b.addExecutable(.{
            .name = b.fmt("example-sbpp-worker-{s}", .{entry.suffix}),
            .root_module = mode_worker_mod,
        });
        const mode_worker_opts = b.addOptions();
        mode_worker_opts.addOption(bool, "is_native_target", isHostRunnableTarget(target));
        mode_worker_opts.addOptionPath("worker_exe_path", mode_worker_exe.getEmittedBin());

        const mode_raster_mod = b.createModule(.{
            .root_source_file = b.path("examples/raster_diff.zig"),
            .target = target,
            .optimize = entry.mode,
            .imports = &.{
                .{ .name = "sinebar", .module = sinebar_mod },
                .{ .name = "sbpp_worker_options", .module = mode_worker_opts.createModule() },
            },
        });
        mode_raster_mod.addOptions("sinebar_audit_options", default_options);

        const mode_raster_tests = b.addTest(.{
            .name = b.fmt("example-raster-diff-audit-{s}", .{entry.suffix}),
            .root_module = mode_raster_mod,
        });
        const run_mode_raster_tests = b.addRunArtifact(mode_raster_tests);
        audit_step.dependOn(&run_mode_raster_tests.step);
    }
}
