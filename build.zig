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

    for (opts.modes) |mode| {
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
    }

    if (opts.fmt_paths.len > 0) {
        const fmt_check = b.addFmt(.{
            .paths = opts.fmt_paths,
            .check = true,
        });
        parent_step.dependOn(&fmt_check.step);
    }
}

pub const default_freestanding_targets = [_]std.Target.Query{
    .{ .cpu_arch = .x86_64, .os_tag = .freestanding, .abi = .none },
    .{ .cpu_arch = .aarch64, .os_tag = .freestanding, .abi = .none },
};

pub const ContractAuditOptions = struct {
    name: []const u8 = "sinebar-contract",
    /// Pure modules compiled against `freestanding_targets` with
    /// `comptime std.testing.refAllDecls(...)`. Each module (and its transitive
    /// imports) must leave `.target` and `.optimize` unset.
    freestanding_modules: []const std.Build.Module.Import = &.{},
    /// Freestanding targets used to compile-check `freestanding_modules`.
    /// Defaults to `x86_64-freestanding-none` and `aarch64-freestanding-none`.
    freestanding_targets: []const std.Target.Query = &default_freestanding_targets,
    /// Optimization mode used for freestanding compile-check legs.
    freestanding_optimize: std.builtin.Optimize = .safe,
};

/// Attaches compiler-native freestanding compile checks (`refAllDecls`) for every
/// module in `opts.freestanding_modules` across `opts.freestanding_targets` to
/// `parent_step`. Fails closed at configure time if any target is non-freestanding
/// or if any module pins `.target` or `.optimize`.
pub fn addContractAudit(
    b: *std.Build,
    parent_step: *std.Build.Step,
    opts: ContractAuditOptions,
) void {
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
            parent_step.dependOn(&obj.step);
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
    .{ .step_name = "test-poisons", .source_path = "src/poisons.zig", .description = "Run unit tests for src/poisons.zig" },
    .{ .step_name = "test-hash", .source_path = "src/hash.zig", .description = "Run unit tests for src/hash.zig" },
    .{ .step_name = "test-trace", .source_path = "src/trace.zig", .description = "Run unit tests for src/trace.zig" },
    .{ .step_name = "test-bfs", .source_path = "src/bfs.zig", .description = "Run unit tests for src/bfs.zig" },
    .{ .step_name = "test-shrink", .source_path = "src/shrink.zig", .description = "Run unit tests for src/shrink.zig" },
    .{ .step_name = "test-shadow", .source_path = "src/shadow.zig", .description = "Run unit tests for src/shadow.zig" },
    .{ .step_name = "test-diff", .source_path = "src/diff.zig", .description = "Run unit tests for src/diff.zig" },
    .{ .step_name = "test-sbpp", .source_path = "src/sbpp.zig", .description = "Run unit tests for src/sbpp.zig" },
    .{ .step_name = "test-conformance", .source_path = "src/conformance.zig", .description = "Run unit tests for src/conformance.zig" },
    .{ .step_name = "test-contract", .source_path = "src/contract.zig", .description = "Run unit tests for src/contract.zig" },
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

    for (module_test_specs) |spec| {
        const mod_test_root = b.createModule(.{
            .root_source_file = b.path(spec.source_path),
            .target = target,
            .optimize = optimize,
        });
        mod_test_root.addOptions("sinebar_audit_options", default_options);
        const mod_tests = b.addTest(.{
            .name = spec.step_name,
            .root_module = mod_test_root,
        });
        const run_mod_tests = b.addRunArtifact(mod_tests);
        const mod_step = b.step(spec.step_name, spec.description);
        mod_step.dependOn(&run_mod_tests.step);
    }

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

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_example_alloc_tests.step);
    test_step.dependOn(&run_example_lease_tests.step);
    test_step.dependOn(&run_example_shadow_tests.step);
    test_step.dependOn(&run_example_raster_tests.step);
    test_step.dependOn(&run_example_sbpp_conformance_tests.step);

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
    };
    const default_options_mod = default_options.createModule();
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
    addContractAudit(b, check_pure_freestanding_step, .{
        .name = "sinebar-pure",
        .freestanding_modules = &pure_freestanding_imports,
    });

    const audit_boundaries_step = b.step("audit-boundaries", "Check formatting, zero external dependencies, freestanding purity, and Layer 3 hygiene ratchet");
    audit_boundaries_step.dependOn(&boundaries_fmt.step);
    audit_boundaries_step.dependOn(&run_audit_boundaries.step);
    audit_boundaries_step.dependOn(check_pure_freestanding_step);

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

    // Prove offline zero-fetch behavior when the lazy Sinebar dependency is
    // completely unavailable by reusing consumer_smoke's build.zig with an
    // unreachable lazy URL manifest inside a generated temporary package.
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

    const audit_step = b.step("audit", "Run Debug, ReleaseSafe, and ReleaseFast verification matrix");
    audit_step.dependOn(audit_boundaries_step);
    audit_step.dependOn(&consumer_audit_cmd.step);
    audit_step.dependOn(&consumer_offline_lazy_cmd.step);
    addAuditMatrix(b, audit_step, .{
        .name = "sinebar-audit",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .profile = profile,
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
    addAuditMatrix(b, audit_step, .{
        .name = "example-sbpp-conformance-audit",
        .root_source_file = b.path("examples/sbpp_conformance.zig"),
        .target = target,
        .imports = &.{.{ .name = "sinebar", .module = sinebar_mod }},
        .configure_module = configureSbppConformanceModule,
        .profile = profile,
    });
}
