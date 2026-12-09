const std = @import("std");

pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const enable_audit = b.option(
        bool,
        "enable-audit",
        "Enable lazy Sinebar audit matrix and 32-bit non-test cross-compile checks",
    ) orelse false;

    const unit_mod = b.createModule(.{
        .root_source_file = b.path("src/plain_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    const unit_tests = b.addTest(.{
        .name = "consumer-plain-test",
        .root_module = unit_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);

    const test_step = b.step("test", "Run plain consumer tests without loading lazy Sinebar dependency");
    test_step.dependOn(&run_unit_tests.step);

    const audit_step = b.step("audit", "Run lazy Sinebar consumer smoke matrix and 32-bit non-test cross-compile");
    if (!enable_audit) {
        audit_step.dependOn(&b.addFail("consumer_smoke: pass -Denable-audit=true to run the lazy Sinebar audit step").step);
        return;
    }

    const sinebar_build = b.lazyImport(@This(), "sinebar") orelse return;
    const sinebar_dep = try b.dependencyLazy("sinebar", .{});
    const sinebar_mod = sinebar_dep.module("sinebar");

    const pure_kernel_mod = b.createModule(.{
        .root_source_file = b.path("src/pure_kernel.zig"),
    });
    sinebar_build.addNoCommentsAudit(b, audit_step, .{
        .name = "consumer-no-comments",
        .paths = &.{ b.path("src"), b.path("build.zig") },
    });

    sinebar_build.addContractAudit(b, audit_step, .{
        .name = "consumer-pure-kernel",
        .freestanding_modules = &.{.{ .name = "pure_kernel", .module = pure_kernel_mod }},
    });

    sinebar_build.addAuditMatrix(b, audit_step, .{
        .name = "consumer-smoke-audit",
        .root_source_file = b.path("src/smoke_test.zig"),
        .target = target,
        .modes = &.{ .debug, .safe },
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "pure_kernel", .module = pure_kernel_mod },
        },
        .profile = .smoke,
    });

    const x86_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86,
        .os_tag = .linux,
        .abi = .musl,
    });
    const non_test_mod = b.createModule(.{
        .root_source_file = b.path("src/non_test_lib.zig"),
        .target = x86_target,
        .optimize = .safe,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
    });
    const non_test_obj = b.addObject(.{
        .name = "consumer-non-test-x86-linux",
        .root_module = non_test_mod,
    });
    _ = non_test_obj.getEmittedBin();
    audit_step.dependOn(&non_test_obj.step);
}
