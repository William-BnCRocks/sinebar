const std = @import("std");

fn configureProbeHelper(
    b: *std.Build,
    mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) void {
    const helper = b.addExecutable(.{
        .name = b.fmt("gate-probe-helper-{t}", .{optimize}),
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/probe_helper.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const options = b.addOptions();
    options.addOptionPath("helper_exe_path", helper.getEmittedBin());
    mod.addOptions("helper_options", options);
}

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

    const commented_files = b.addWriteFiles();
    const commented_first = commented_files.add("first.zig", "// SAFETY: one\nconst a: u32 = 1;\nconst b: u32 = 2; // zig fmt: off\n");
    const commented_second = commented_files.add("second.zig", "/// three\npub const c: u32 = 3;\n");
    const no_comments_probe_step = b.step("no-comments-probe", "No-comments audits: one must list three violations, one must allow them");
    sinebar_build.addNoCommentsAudit(b, no_comments_probe_step, .{
        .name = "forbidden-comments",
        .paths = &.{ commented_first, commented_second },
    });
    sinebar_build.addNoCommentsAudit(b, no_comments_probe_step, .{
        .name = "allowed-comments",
        .paths = &.{ commented_first, commented_second },
        .allow = .{ .safety = true, .doc_comments = true, .zig_fmt = true },
    });

    const attestation_mod = sinebar_build.addAttestedContractAudit(b, audit_step, .{
        .name = "consumer-pure-kernel",
        .freestanding_modules = &.{.{ .name = "pure_kernel", .module = pure_kernel_mod }},
    });

    const impure_kernel_mod = b.createModule(.{
        .root_source_file = b.path("src/impure_kernel.zig"),
    });
    const attestation_probe_step = b.step("attestation-probe", "Contract test that must never compile because its module is not freestanding");
    const withheld_attestation_mod = sinebar_build.addAttestedContractAudit(b, attestation_probe_step, .{
        .name = "consumer-impure-kernel",
        .freestanding_modules = &.{.{ .name = "impure_kernel", .module = impure_kernel_mod }},
    });
    const attestation_probe_tests = b.addTest(.{
        .name = "attestation-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/attestation_probe.zig"),
            .target = target,
            .optimize = .debug,
            .imports = &.{
                .{ .name = "sinebar", .module = sinebar_mod },
                .{ .name = "impure_kernel", .module = impure_kernel_mod },
                .{ .name = "freestanding_attestation", .module = withheld_attestation_mod },
            },
        }),
    });
    attestation_probe_step.dependOn(&b.addRunArtifact(attestation_probe_tests).step);

    const c_abi_symbols = &.{
        "consumer_smoke_add",
        "consumer_smoke_tls_bump",
        "consumer_smoke_point_sum",
    };

    const c_abi_host_lib = b.addLibrary(.{
        .name = "consumer-c-abi-host-static",
        .linkage = .static,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_api_root.zig"),
            .target = target,
            .optimize = optimize,
            .pic = true,
            .link_libc = true,
        }),
    });
    sinebar_build.addCAbiAudit(b, audit_step, .{
        .name = "consumer-c-abi-host-header",
        .library = c_abi_host_lib,
        .header = b.path("include/demo_c_api.h"),
        .symbols = c_abi_symbols,
    });
    sinebar_build.addCAbiAudit(b, audit_step, .{
        .name = "consumer-c-abi-host-symbols",
        .library = c_abi_host_lib,
        .symbols = c_abi_symbols,
    });

    const c_abi_mutation_step = b.step("c-abi-mutation-probe", "C ABI audits that must reject mutated headers and an unlisted export");
    const header_text = @embedFile("include/demo_c_api.h");
    const header_mutations = [_]struct { name: []const u8, from: []const u8, to: []const u8 }{
        .{ .name = "wide-return", .from = "uint32_t consumer_smoke_add", .to = "uint64_t consumer_smoke_add" },
        .{ .name = "wide-parameter", .from = "consumer_smoke_add(uint32_t a", .to = "consumer_smoke_add(uint64_t a" },
        .{ .name = "wide-field", .from = "int32_t y;", .to = "int64_t y;" },
    };
    for (header_mutations) |mutation| {
        const mutated = try std.mem.replaceOwned(u8, b.allocator, header_text, mutation.from, mutation.to);
        if (std.mem.eql(u8, mutated, header_text)) return error.HeaderMutationDidNotApply;
        sinebar_build.addCAbiAudit(b, c_abi_mutation_step, .{
            .name = b.fmt("mutated-{s}", .{mutation.name}),
            .library = c_abi_host_lib,
            .header = b.addWriteFiles().add("demo_c_api.h", mutated),
            .symbols = c_abi_symbols,
        });
    }
    sinebar_build.addCAbiAudit(b, c_abi_mutation_step, .{
        .name = "unlisted-export",
        .library = c_abi_host_lib,
        .symbols = &.{ "consumer_smoke_add", "consumer_smoke_point_sum" },
    });

    const flagged_lib = b.addLibrary(.{
        .name = "consumer-c-abi-flagged-static",
        .linkage = .static,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/flagged_api.zig"),
            .target = target,
            .optimize = optimize,
            .pic = true,
            .link_libc = true,
        }),
    });
    const split_flags = [_][]const u8{
        "-std=c11",        "-Wall",             "-Wextra",
        "-Werror",         "-DFLAGGED_REMOVED", "-U",
        "FLAGGED_REMOVED", "-include",          "include/flagged_config.h",
        "-imacros",        "flagged_macros.h",  "-include",
        "flagged_order.h", "-D",
    };
    sinebar_build.addCAbiAudit(b, audit_step, .{
        .name = "consumer-c-abi-flagged",
        .library = flagged_lib,
        .header = b.path("include/flagged_api.h"),
        .symbols = &.{"flagged_level"},
        .c_flags = &(split_flags ++ .{"FLAGGED_LEVEL=1"}),
    });
    sinebar_build.addCAbiAudit(b, c_abi_mutation_step, .{
        .name = "flagged-wide",
        .library = flagged_lib,
        .header = b.path("include/flagged_api.h"),
        .symbols = &.{"flagged_level"},
        .c_flags = &(split_flags ++ .{"FLAGGED_LEVEL=2"}),
    });
    sinebar_build.addCAbiAudit(b, c_abi_mutation_step, .{
        .name = "flagged-layout",
        .library = flagged_lib,
        .header = b.path("include/flagged_api.h"),
        .symbols = &.{"flagged_level"},
        .c_flags = &(split_flags ++ .{ "FLAGGED_LEVEL=1", "-fshort-enums" }),
    });

    const arm64_linux_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .linux,
        .abi = .musl,
    });
    const c_abi_arm64_lib = b.addLibrary(.{
        .name = "consumer-c-abi-arm64-static",
        .linkage = .static,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_api_root.zig"),
            .target = arm64_linux_target,
            .optimize = .safe,
            .pic = true,
            .link_libc = true,
        }),
    });
    sinebar_build.addCAbiAudit(b, audit_step, .{
        .name = "consumer-c-abi-arm64-header",
        .library = c_abi_arm64_lib,
        .header = b.path("include/demo_c_api.h"),
        .symbols = c_abi_symbols,
    });

    sinebar_build.addAuditMatrix(b, audit_step, .{
        .name = "consumer-smoke-audit",
        .root_source_file = b.path("src/smoke_test.zig"),
        .target = target,
        .modes = &.{ .debug, .safe },
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "pure_kernel", .module = pure_kernel_mod },
            .{ .name = "freestanding_attestation", .module = attestation_mod },
        },
        .profile = .smoke,
    });

    const gate_probe_step = b.step("gate-probe", "Audit matrix whose Debug leg fails; optimized legs must never compile");
    sinebar_build.addAuditMatrix(b, gate_probe_step, .{
        .name = "gate-probe",
        .root_source_file = b.path("src/broken_debug_test.zig"),
        .target = target,
        .modes = &.{ .fast, .safe, .debug },
        .configure_module = configureProbeHelper,
    });

    const prerequisite_probe_step = b.step("prerequisite-probe", "Audit matrix whose prerequisite fails; no leg may compile");
    sinebar_build.addAuditMatrix(b, prerequisite_probe_step, .{
        .name = "prerequisite-probe",
        .root_source_file = b.path("src/plain_test.zig"),
        .target = target,
        .modes = &.{ .debug, .safe },
        .configure_module = configureProbeHelper,
        .prerequisites = &.{&b.addFail("prerequisite failed on purpose").step},
    });

    const fast_test_failure_probe_step = b.step("fast-test-failure-probe", "Fast tests that must fail: one needs an executor, one has a failing test");
    sinebar_build.addFastTest(b, fast_test_failure_probe_step, .{
        .name = "foreign-fast-test",
        .root_source_file = b.path("src/plain_test.zig"),
        .target = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi }),
    });
    sinebar_build.addFastTest(b, fast_test_failure_probe_step, .{
        .name = "failing-fast-test",
        .root_source_file = b.path("src/failing_test.zig"),
        .target = target,
    });

    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Run only tests whose name contains this text in test-fast (repeatable; no match fails)",
    ) orelse &.{};
    const test_fast_step = b.step("test-fast", "Run the Sinebar smoke tests in Debug only");
    sinebar_build.addFastTest(b, test_fast_step, .{
        .name = "consumer-test-fast",
        .root_source_file = b.path("src/smoke_test.zig"),
        .target = target,
        .filters = test_filters,
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
            .{ .name = "pure_kernel", .module = pure_kernel_mod },
            .{ .name = "freestanding_attestation", .module = attestation_mod },
        },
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
