const std = @import("std");

pub const AuditProfile = enum {
    smoke,
    deep,
};

pub const AuditMatrixOptions = struct {
    name: []const u8 = "sinebar-audit",
    root_source_file: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    imports: []const std.Build.Module.Import = &.{},
    cross_targets: []const std.Target.Query = &.{},
    profile: AuditProfile = .smoke,
    fmt_paths: []const std.Build.LazyPath = &.{},
};

pub fn addAuditMatrix(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: AuditMatrixOptions,
) void {
    const modes = [_]struct {
        mode: std.builtin.OptimizeMode,
        suffix: []const u8,
    }{
        .{ .mode = .Debug, .suffix = "debug" },
        .{ .mode = .ReleaseSafe, .suffix = "release-safe" },
        .{ .mode = .ReleaseFast, .suffix = "release-fast" },
    };

    const profile_options = b.addOptions();
    profile_options.addOption(AuditProfile, "audit_profile", opts.profile);

    for (modes) |entry| {
        const mod = b.createModule(.{
            .root_source_file = opts.root_source_file,
            .target = opts.target,
            .optimize = entry.mode,
            .imports = opts.imports,
        });
        mod.addOptions("sinebar_audit_options", profile_options);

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
            .imports = opts.imports,
        });
        cross_mod.addOptions("sinebar_audit_options", profile_options);

        const cross_tests = b.addTest(.{
            .name = b.fmt("{s}-cross-{d}", .{ opts.name, idx }),
            .root_module = cross_mod,
        });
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

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const profile = b.option(
        AuditProfile,
        "audit-profile",
        "Time budget profile for audit suites (smoke or deep)",
    ) orelse .smoke;

    const sinebar_mod = b.addModule("sinebar", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const unit_tests = b.addTest(.{
        .name = "sinebar-test",
        .root_module = sinebar_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    const audit_step = b.step("audit", "Run Debug, ReleaseSafe, and ReleaseFast verification matrix");
    addAuditMatrix(b, audit_step, .{
        .name = "sinebar-audit",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .profile = profile,
        .fmt_paths = &.{ b.path("build.zig"), b.path("build.zig.zon"), b.path("src") },
    });
}
