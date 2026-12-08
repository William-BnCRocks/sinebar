//! Executable module contracts (`sinebar.contract`) and comptime layout assertions.
//!
//! Production modules declare behavioral and layout promises using a plain anonymous
//! struct with zero `@import("sinebar")` coupling so lazy offline builds never fetch
//! test dependencies:
//!
//! ```zig
//! pub const sinebar_contract = .{
//!     .pure_freestanding = true,
//!     .zero_alloc_step = true,
//!     .deterministic_replay = true,
//!     .max_memory_bytes = 64 * 1024,
//!     .sensitivity_audited = true,
//! };
//! ```
//!
//! ### Supported Clauses
//! - `.pure_freestanding: bool` — Module compiles cleanly on a freestanding target
//!   (`x86_64-freestanding-none` / `aarch64-freestanding-none`) with `refAllDecls`.
//!   `verifyContract` fails closed (`error.FreestandingCheckNotWired`) unless the
//!   caller certifies freestanding verification via `VerifyOptions.freestanding_verified = true`.
//! - `.zero_alloc_step: bool` — Wraps the driver allocator in a gated proxy whose
//!   allocation gate closes during `step` (catching both direct `step` allocator calls
//!   and allocations through an allocator cached during `init`/`initInPlace`, and
//!   preventing relocating `remap` during `step`). Any step allocation attempt fails
//!   closed with `error.UnexpectedStepAllocation`.
//! - `.deterministic_replay: bool` — Executes two independent cold replays
//!   (`init` -> `step` x `default_steps` -> `snapshot` -> `deinit`) and asserts
//!   `canonicalHash` (computed before teardown) and `canonicalEql` parity across
//!   self-contained snapshot values (`error.NonDeterministicReplay` on drift,
//!   `error.DriverSnapshotFailed` if a fallible `snapshot` returns an error).
//! - `.max_memory_bytes: ?usize` — Runs setup (including `initInPlace` instance storage)
//!   and step inside a heap-backed `std.heap.FixedBufferAllocator` of exact size `N`,
//!   failing with `error.MemoryBudgetExceeded` on any exhaustion (even if swallowed),
//!   recording a true high-water mark in `peak_memory_bytes`, and failing with
//!   `error.MemoryLeakDetected` if live allocations remain after `deinit`.
//! - `.sensitivity_audited: bool` — Invokes `Driver.auditSensitivity(allocator)`
//!   (accepting `bool`, `!bool`, `shadow.SensitivityReport` via `expectAllDetected`,
//!   or structured count reports with positive detected count and zero undetected)
//!   and fails with `error.SensitivityAuditFailed` on incomplete or undetected results.
//!
//! Unknown or misspelled clause names fail compilation immediately via `@compileError`.

const std = @import("std");
const hash = @import("hash.zig");

/// Maximum number of distinct types inspected by the non-recursive comptime worklist.
pub const max_type_worklist: usize = 256;

/// Validated representation of a module's `pub const sinebar_contract` declaration.
pub const ContractSpec = struct {
    pure_freestanding: bool = false,
    zero_alloc_step: bool = false,
    deterministic_replay: bool = false,
    max_memory_bytes: ?usize = null,
    sensitivity_audited: bool = false,
};

/// Options controlling `verifyContract` execution.
pub const VerifyOptions = struct {
    /// Set to `true` only when the build graph compiles the module against a
    /// freestanding target (`x86_64-freestanding-none` / `aarch64-freestanding-none`)
    /// with `refAllDecls`. When `false`, declaring `.pure_freestanding = true`
    /// fails closed with `error.FreestandingCheckNotWired`.
    freestanding_verified: bool = false,
    /// Number of `Driver.step` iterations executed per replay pass (must be > 0 when
    /// lifecycle clauses are enabled).
    default_steps: usize = 32,
};

/// Summary returned when all declared contract clauses pass.
pub const ContractReport = struct {
    spec: ContractSpec,
    steps_executed: usize = 0,
    replay_hash: ?u64 = null,
    peak_memory_bytes: usize = 0,
    freestanding_checked: bool = false,
    zero_alloc_step_checked: bool = false,
    deterministic_replay_checked: bool = false,
    max_memory_checked: bool = false,
    sensitivity_checked: bool = false,
};

/// Failure modes returned by `verifyContract`.
pub const VerifyError = error{
    InvalidVerifyOptions,
    FreestandingCheckNotWired,
    UnexpectedStepAllocation,
    MemoryBudgetExceeded,
    MemoryLeakDetected,
    DriverInitFailed,
    DriverStepFailed,
    DriverSnapshotFailed,
    NonDeterministicReplay,
    SensitivityAuditFailed,
    OutOfMemory,
};

/// Parses and validates `Module.sinebar_contract` at comptime.
/// Fails compilation on missing declaration, unknown/misspelled clause names, or invalid types.
pub fn parseContract(comptime Module: type) ContractSpec {
    if (!@hasDecl(Module, "sinebar_contract")) {
        @compileError("contract: " ++ @typeName(Module) ++ " must declare `pub const sinebar_contract = .{ ... };`");
    }
    const raw = Module.sinebar_contract;
    const raw_info = @typeInfo(@TypeOf(raw));
    if (raw_info != .@"struct") {
        @compileError("contract: " ++ @typeName(Module) ++ ".sinebar_contract must be a struct literal");
    }

    var spec: ContractSpec = .{};
    inline for (raw_info.@"struct".field_names) |field_name| {
        const val = @field(raw, field_name);
        if (comptime std.mem.eql(u8, field_name, "pure_freestanding")) {
            spec.pure_freestanding = parseBoolClause(Module, "pure_freestanding", val);
        } else if (comptime std.mem.eql(u8, field_name, "zero_alloc_step")) {
            spec.zero_alloc_step = parseBoolClause(Module, "zero_alloc_step", val);
        } else if (comptime std.mem.eql(u8, field_name, "deterministic_replay")) {
            spec.deterministic_replay = parseBoolClause(Module, "deterministic_replay", val);
        } else if (comptime std.mem.eql(u8, field_name, "sensitivity_audited")) {
            spec.sensitivity_audited = parseBoolClause(Module, "sensitivity_audited", val);
        } else if (comptime std.mem.eql(u8, field_name, "max_memory_bytes")) {
            spec.max_memory_bytes = parseMemoryBudgetClause(Module, val);
        } else {
            @compileError("contract: unknown sinebar_contract clause '" ++ field_name ++ "' on " ++ @typeName(Module));
        }
    }
    return spec;
}

fn parseBoolClause(comptime Module: type, comptime clause_name: []const u8, comptime val: anytype) bool {
    if (@TypeOf(val) != bool) {
        @compileError("contract: " ++ @typeName(Module) ++ ".sinebar_contract." ++ clause_name ++ " must be a bool");
    }
    return val;
}

fn parseMemoryBudgetClause(comptime Module: type, comptime val: anytype) ?usize {
    const ValT = @TypeOf(val);
    return switch (@typeInfo(ValT)) {
        .null => null,
        .optional => |opt| blk: {
            switch (@typeInfo(opt.child)) {
                .comptime_int, .int => {},
                else => @compileError("contract: " ++ @typeName(Module) ++ ".sinebar_contract.max_memory_bytes must be an optional positive integer or null"),
            }
            if (val == null) break :blk null;
            break :blk parsePositiveBudgetInt(Module, opt.child, val.?);
        },
        .comptime_int, .int => parsePositiveBudgetInt(Module, ValT, val),
        else => @compileError("contract: " ++ @typeName(Module) ++ ".sinebar_contract.max_memory_bytes must be a positive integer or null"),
    };
}

fn parsePositiveBudgetInt(comptime Module: type, comptime IntT: type, comptime v: IntT) usize {
    if (v <= 0) {
        @compileError("contract: " ++ @typeName(Module) ++ ".sinebar_contract.max_memory_bytes must be > 0");
    }
    if (v > std.math.maxInt(usize)) {
        @compileError("contract: " ++ @typeName(Module) ++ ".sinebar_contract.max_memory_bytes exceeds usize");
    }
    return @intCast(v);
}

const WireWorkEntry = struct { ty: type, in_packed: bool };
const base_worklist_branch_quota: u32 = 4096;

fn isPlatformOrCType(comptime T: type) bool {
    return T == usize or
        T == isize or
        T == c_char or
        T == c_short or
        T == c_ushort or
        T == c_int or
        T == c_uint or
        T == c_long or
        T == c_ulong or
        T == c_longlong or
        T == c_ulonglong or
        T == c_longdouble;
}

/// Asserts at comptime that `T` has an explicit, fixed-width wire layout with zero
/// platform-sized or target-dependent C types (`usize`/`isize`/`c_int`/etc.), zero
/// pointers/slices, zero uninitialized scalar/struct/union padding bits, and
/// equal-sized union variants. Uses a deduplicated, bounded non-recursive comptime
/// worklist (`max_type_worklist`).
pub fn assertWireLayout(comptime T: type) void {
    _ = WireLayoutCheck(T).ok;
}

fn WireLayoutCheck(comptime T: type) type {
    return struct {
        const ok: void = blk: {
            var branch_quota: u32 = base_worklist_branch_quota;
            @setEvalBranchQuota(branch_quota);
            var worklist: [max_type_worklist]WireWorkEntry = undefined;
            var len: usize = 0;
            worklist[len] = .{ .ty = T, .in_packed = false };
            len += 1;

            var idx: usize = 0;
            while (idx < len) : (idx += 1) {
                branch_quota +|= 16;
                @setEvalBranchQuota(branch_quota);
                const entry = worklist[idx];
                const Cur = entry.ty;
                if (isPlatformOrCType(Cur)) {
                    @compileError("contract.assertWireLayout: target-dependent type '" ++ @typeName(Cur) ++ "' is not allowed in wire type " ++ @typeName(T));
                }
                switch (@typeInfo(Cur)) {
                    .int => |info| {
                        if (info.bits == 0) {
                            @compileError("contract.assertWireLayout: zero-bit integer '" ++ @typeName(Cur) ++ "' is not allowed in wire type " ++ @typeName(T));
                        }
                        if (!entry.in_packed and @bitSizeOf(Cur) != @sizeOf(Cur) * 8) {
                            @compileError("contract.assertWireLayout: non-byte-exact integer '" ++ @typeName(Cur) ++ "' has implicit padding bits outside a packed container");
                        }
                    },
                    .float => |info| {
                        if (info.bits != 16 and info.bits != 32 and info.bits != 64 and info.bits != 128) {
                            @compileError("contract.assertWireLayout: unsupported float width in " ++ @typeName(Cur));
                        }
                    },
                    .bool => {
                        if (!entry.in_packed) {
                            @compileError("contract.assertWireLayout: `bool` outside a packed container has unspecified high bits; use `u8` or `packed struct`");
                        }
                    },
                    .array => |arr| {
                        pushWireEntry(&worklist, &len, &branch_quota, .{ .ty = arr.child, .in_packed = entry.in_packed });
                    },
                    .@"enum" => |en| {
                        if (isPlatformOrCType(en.tag_type)) {
                            @compileError("contract.assertWireLayout: enum '" ++ @typeName(Cur) ++ "' uses target-dependent tag type");
                        }
                        pushWireEntry(&worklist, &len, &branch_quota, .{ .ty = en.tag_type, .in_packed = entry.in_packed });
                    },
                    .@"struct" => |st| {
                        if (st.layout != .@"extern" and st.layout != .@"packed") {
                            @compileError("contract.assertWireLayout: struct '" ++ @typeName(Cur) ++ "' must be `extern` or `packed`");
                        }
                        if (st.layout == .@"packed") {
                            if (st.backing_integer) |BackT| {
                                if (isPlatformOrCType(BackT)) {
                                    @compileError("contract.assertWireLayout: packed struct '" ++ @typeName(Cur) ++ "' uses target-dependent backing integer '" ++ @typeName(BackT) ++ "'");
                                }
                            }
                            if (@bitSizeOf(Cur) == 0 or (!entry.in_packed and @bitSizeOf(Cur) != @sizeOf(Cur) * 8)) {
                                @compileError("contract.assertWireLayout: packed struct '" ++ @typeName(Cur) ++ "' must have a non-zero byte-exact bit size");
                            }
                            branch_quota +|= @as(u32, @intCast(st.field_types.len)) * 4 + 16;
                            @setEvalBranchQuota(branch_quota);
                            var field_bits: usize = 0;
                            for (st.field_types, st.field_attrs) |FieldT, attrs| {
                                if (attrs.@"comptime") continue;
                                field_bits += @bitSizeOf(FieldT);
                                pushWireEntry(&worklist, &len, &branch_quota, .{ .ty = FieldT, .in_packed = true });
                            }
                            if (field_bits != @bitSizeOf(Cur)) {
                                @compileError("contract.assertWireLayout: packed struct '" ++ @typeName(Cur) ++ "' has unmapped padding bits");
                            }
                        } else {
                            branch_quota +|= @as(u32, @intCast(st.field_types.len)) * 4 + 16;
                            @setEvalBranchQuota(branch_quota);
                            var field_bytes: usize = 0;
                            for (st.field_types, st.field_attrs) |FieldT, attrs| {
                                if (attrs.@"comptime") continue;
                                field_bytes += @sizeOf(FieldT);
                                pushWireEntry(&worklist, &len, &branch_quota, .{ .ty = FieldT, .in_packed = false });
                            }
                            if (field_bytes != @sizeOf(Cur)) {
                                @compileError("contract.assertWireLayout: extern struct '" ++ @typeName(Cur) ++ "' contains implicit padding bytes");
                            }
                        }
                    },
                    .@"union" => |un| {
                        if (un.layout != .@"extern" and un.layout != .@"packed") {
                            @compileError("contract.assertWireLayout: union '" ++ @typeName(Cur) ++ "' must be `extern` or `packed`");
                        }
                        if (un.tag_type != null) {
                            @compileError("contract.assertWireLayout: tagged union '" ++ @typeName(Cur) ++ "' has compiler-managed tag layout; use explicit tag + extern union");
                        }
                        const child_packed = un.layout == .@"packed";
                        if (child_packed and (@bitSizeOf(Cur) == 0 or (!entry.in_packed and @bitSizeOf(Cur) != @sizeOf(Cur) * 8))) {
                            @compileError("contract.assertWireLayout: packed union '" ++ @typeName(Cur) ++ "' has implicit padding bits outside a packed container");
                        }
                        branch_quota +|= @as(u32, @intCast(un.field_types.len)) * 4 + 16;
                        @setEvalBranchQuota(branch_quota);
                        for (un.field_types) |FieldT| {
                            if (child_packed) {
                                if (@bitSizeOf(FieldT) != @bitSizeOf(Cur)) {
                                    @compileError("contract.assertWireLayout: packed union '" ++ @typeName(Cur) ++ "' has mismatched variant bit widths");
                                }
                            } else if (@sizeOf(FieldT) != @sizeOf(Cur)) {
                                @compileError("contract.assertWireLayout: extern union '" ++ @typeName(Cur) ++ "' has mismatched variant byte sizes (uninitialized trailing bytes)");
                            }
                            pushWireEntry(&worklist, &len, &branch_quota, .{ .ty = FieldT, .in_packed = child_packed });
                        }
                    },
                    else => {
                        @compileError("contract.assertWireLayout: unsupported non-wire type '" ++ @typeName(Cur) ++ "' inside " ++ @typeName(T));
                    },
                }
            }
            break :blk {};
        };
    };
}

fn pushWireEntry(
    comptime worklist: *[max_type_worklist]WireWorkEntry,
    comptime len: *usize,
    comptime branch_quota: *u32,
    comptime item: WireWorkEntry,
) void {
    comptime {
        branch_quota.* +|= @as(u32, @intCast(len.*)) + 16;
        @setEvalBranchQuota(branch_quota.*);
        var i: usize = 0;
        while (i < len.*) : (i += 1) {
            if (worklist[i].ty == item.ty and worklist[i].in_packed == item.in_packed) return;
        }
        if (len.* >= max_type_worklist) {
            @compileError("contract.assertWireLayout: distinct type graph exceeds max_type_worklist");
        }
        worklist[len.*] = item;
        len.* += 1;
    }
}

/// Asserts at comptime that `T` is eligible for padding-free canonical hashing and equality.
pub fn assertCanonicalState(comptime T: type) void {
    comptime {
        if (!hash.isCanonicalType(T)) {
            @compileError("contract.assertCanonicalState: type '" ++ @typeName(T) ++ "' is not canonically hashable (contains raw pointers/slices without canonicalView)");
        }
    }
}

/// Asserts at comptime that `@sizeOf(T) <= max_bytes` and that `T` contains no runtime
/// pointers or slices (protecting stack ceilings and bounded state invariants). Uses a
/// deduplicated, bounded non-recursive comptime worklist (`max_type_worklist`).
pub fn assertBoundedType(comptime T: type, comptime max_bytes: usize) void {
    comptime {
        if (@sizeOf(T) > max_bytes) {
            @compileError(std.fmt.comptimePrint(
                "contract.assertBoundedType: @sizeOf({s}) is {d} bytes, exceeding limit {d}",
                .{ @typeName(T), @sizeOf(T), max_bytes },
            ));
        }
        assertNoRuntimePointers(T, "contract.assertBoundedType");
    }
}

fn assertNoRuntimePointers(comptime T: type, comptime context: []const u8) void {
    _ = NoRuntimePointersCheck(T, context).ok;
}

fn NoRuntimePointersCheck(comptime T: type, comptime context: []const u8) type {
    return struct {
        const ok: void = blk: {
            var branch_quota: u32 = base_worklist_branch_quota;
            @setEvalBranchQuota(branch_quota);
            var worklist: [max_type_worklist]type = undefined;
            var len: usize = 0;
            worklist[len] = T;
            len += 1;

            var idx: usize = 0;
            while (idx < len) : (idx += 1) {
                branch_quota +|= 16;
                @setEvalBranchQuota(branch_quota);
                const Cur = worklist[idx];
                switch (@typeInfo(Cur)) {
                    .pointer => {
                        @compileError(context ++ ": pointer/slice type '" ++ @typeName(Cur) ++ "' is not allowed inside " ++ @typeName(T));
                    },
                    .array => |arr| pushBoundedType(&worklist, &len, &branch_quota, arr.child, context),
                    .vector => |vec| pushBoundedType(&worklist, &len, &branch_quota, vec.child, context),
                    .optional => |opt| pushBoundedType(&worklist, &len, &branch_quota, opt.child, context),
                    .error_union => |eu| pushBoundedType(&worklist, &len, &branch_quota, eu.payload, context),
                    .@"struct" => |st| {
                        branch_quota +|= @as(u32, @intCast(st.field_types.len)) * 4 + 16;
                        @setEvalBranchQuota(branch_quota);
                        for (st.field_types, st.field_attrs) |FieldT, attrs| {
                            if (attrs.@"comptime") continue;
                            pushBoundedType(&worklist, &len, &branch_quota, FieldT, context);
                        }
                    },
                    .@"union" => |un| {
                        branch_quota +|= @as(u32, @intCast(un.field_types.len)) * 4 + 16;
                        @setEvalBranchQuota(branch_quota);
                        for (un.field_types) |FieldT| {
                            pushBoundedType(&worklist, &len, &branch_quota, FieldT, context);
                        }
                    },
                    else => {},
                }
            }
            break :blk {};
        };
    };
}

fn pushBoundedType(
    comptime worklist: *[max_type_worklist]type,
    comptime len: *usize,
    comptime branch_quota: *u32,
    comptime ty: type,
    comptime context: []const u8,
) void {
    comptime {
        branch_quota.* +|= @as(u32, @intCast(len.*)) + 16;
        @setEvalBranchQuota(branch_quota.*);
        var i: usize = 0;
        while (i < len.*) : (i += 1) {
            if (worklist[i] == ty) return;
        }
        if (len.* >= max_type_worklist) {
            @compileError(context ++ ": distinct type graph exceeds max_type_worklist");
        }
        worklist[len.*] = ty;
        len.* += 1;
    }
}

/// Gated, leak-tracking, high-water-mark allocator proxy used during `verifyContract`.
/// - Closes the allocation gate during `step` when `.zero_alloc_step = true` (catching
///   both direct `step` allocator use and cached setup allocators, and preventing
///   relocating `remap` during `step`).
/// - Guards fixed-buffer requests against `len > fba_budget` overflow panics, records
///   `budget_exhausted` even if the driver swallows `OutOfMemory`, and tracks the
///   high-water mark in `peak_fba_bytes`.
/// - Tracks live allocations so `FixedBufferAllocator` and arena runs still catch leaks
///   after `deinit`.
const ContractAllocator = struct {
    backing: std.mem.Allocator,
    fba: ?*std.heap.FixedBufferAllocator = null,
    fba_budget: usize = 0,
    peak_fba_bytes: usize = 0,
    budget_exhausted: bool = false,
    allow_alloc: bool = true,
    step_alloc_attempted: bool = false,
    live_allocations: usize = 0,

    fn allocator(self: *ContractAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    fn recordPeak(self: *ContractAllocator) void {
        if (self.fba) |f| {
            self.peak_fba_bytes = @max(self.peak_fba_bytes, f.end_index);
        }
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *ContractAllocator = @ptrCast(@alignCast(ctx));
        if (!self.allow_alloc) {
            self.step_alloc_attempted = true;
            return null;
        }
        if (self.fba != null and len > self.fba_budget) {
            self.budget_exhausted = true;
            return null;
        }
        const ptr = self.backing.rawAlloc(len, alignment, ret_addr) orelse {
            if (self.fba != null) self.budget_exhausted = true;
            return null;
        };
        self.live_allocations += 1;
        self.recordPeak();
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *ContractAllocator = @ptrCast(@alignCast(ctx));
        if (!self.allow_alloc and new_len > memory.len) {
            self.step_alloc_attempted = true;
            return false;
        }
        if (self.fba != null and new_len > self.fba_budget) {
            self.budget_exhausted = true;
            return false;
        }
        const ok = self.backing.rawResize(memory, alignment, new_len, ret_addr);
        if (ok) self.recordPeak();
        return ok;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *ContractAllocator = @ptrCast(@alignCast(ctx));
        if (!self.allow_alloc) {
            if (new_len > memory.len) {
                self.step_alloc_attempted = true;
                return null;
            }
            // Permit only non-relocating in-place shrinks while step gate is closed.
            return if (self.backing.rawResize(memory, alignment, new_len, ret_addr)) memory.ptr else null;
        }
        if (self.fba != null and new_len > self.fba_budget) {
            self.budget_exhausted = true;
            return null;
        }
        // Returning null from rawRemap is a normal realloc signal to fall back to rawAlloc;
        // do not mark budget_exhausted here so valid reallocs that succeed via rawAlloc pass.
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.recordPeak();
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *ContractAllocator = @ptrCast(@alignCast(ctx));
        if (self.live_allocations > 0) {
            self.live_allocations -= 1;
        }
        self.backing.rawFree(memory, alignment, ret_addr);
    }
};

/// Executes all clauses declared in `Module.sinebar_contract` against `Driver`.
///
/// `Driver` may provide:
/// - `pub const Instance = ...;` (optional; inferred from `init` return type if omitted)
/// - `pub fn init(allocator: std.mem.Allocator) !Instance` (or `Instance`), OR
///   `pub fn initInPlace(out: *Instance, allocator: std.mem.Allocator) !void` (heap-allocated
///   via the gated setup allocator to respect 1 MiB thread stack ceilings and `max_memory_bytes`)
/// - `pub fn deinit(self: *Instance, allocator: std.mem.Allocator) void` or `pub fn deinit(self: *Instance) void` (optional)
/// - `pub fn step(self: *Instance, step_index: usize, allocator: std.mem.Allocator) !void`
///   (or `step(self: *Instance, step_index: usize) !void` / `void`)
/// - `pub fn snapshot(self: *const Instance) SnapshotState` (or `!SnapshotState`; required when
///   `.deterministic_replay = true`; `SnapshotState` must be a self-contained canonical value)
/// - `pub fn auditSensitivity(allocator: std.mem.Allocator) !bool` (or `shadow.SensitivityReport`
///   with `expectAllDetected`, or a structured report with positive detected count and zero
///   undetected; required when `.sensitivity_audited = true`)
pub fn verifyContract(
    comptime Module: type,
    comptime Driver: type,
    allocator: std.mem.Allocator,
    options: VerifyOptions,
) VerifyError!ContractReport {
    const spec = comptime parseContract(Module);
    var report: ContractReport = .{ .spec = spec };

    if (spec.pure_freestanding) {
        if (!options.freestanding_verified) {
            return error.FreestandingCheckNotWired;
        }
        report.freestanding_checked = true;
    }

    const needs_lifecycle_run = spec.zero_alloc_step or spec.deterministic_replay or spec.max_memory_bytes != null;
    if (needs_lifecycle_run) {
        if (options.default_steps == 0) {
            return error.InvalidVerifyOptions;
        }
        if (spec.deterministic_replay) {
            const run_a = try executeDriverRun(Driver, spec, allocator, options.default_steps);
            const run_b = try executeDriverRun(Driver, spec, allocator, options.default_steps);
            if (run_a.hash != run_b.hash or !hash.canonicalEql(run_a.snapshot, run_b.snapshot)) {
                return error.NonDeterministicReplay;
            }
            report.replay_hash = run_a.hash;
            report.steps_executed = options.default_steps * 2;
            report.peak_memory_bytes = @max(run_a.peak_bytes, run_b.peak_bytes);
            report.deterministic_replay_checked = true;
        } else {
            const run = try executeDriverRun(Driver, spec, allocator, options.default_steps);
            report.steps_executed = options.default_steps;
            report.peak_memory_bytes = run.peak_bytes;
        }
        if (spec.zero_alloc_step) report.zero_alloc_step_checked = true;
        if (spec.max_memory_bytes != null) report.max_memory_checked = true;
    }

    if (spec.sensitivity_audited) {
        try runSensitivityClause(Driver, allocator);
        report.sensitivity_checked = true;
    }

    return report;
}

fn DriverInstanceType(comptime Driver: type) type {
    if (@hasDecl(Driver, "Instance")) {
        return Driver.Instance;
    }
    if (@hasDecl(Driver, "init")) {
        const fn_info = @typeInfo(@TypeOf(Driver.init)).@"fn";
        const RetT = fn_info.return_type.?;
        return switch (@typeInfo(RetT)) {
            .error_union => |eu| eu.payload,
            else => RetT,
        };
    }
    @compileError("contract: driver " ++ @typeName(Driver) ++ " must declare `pub const Instance` or `pub fn init(...)`");
}

fn SnapshotType(comptime Driver: type, comptime require_snapshot: bool) type {
    if (!require_snapshot) return void;
    if (!@hasDecl(Driver, "snapshot")) {
        @compileError("contract: driver " ++ @typeName(Driver) ++ " must declare `pub fn snapshot(self: *const Instance) State` for `.deterministic_replay = true`");
    }
    const fn_info = @typeInfo(@TypeOf(Driver.snapshot)).@"fn";
    const RetT = fn_info.return_type.?;
    const SnapT = switch (@typeInfo(RetT)) {
        .error_union => |eu| eu.payload,
        else => RetT,
    };
    assertCanonicalState(SnapT);
    assertNoRuntimePointers(SnapT, "contract.deterministic_replay snapshot");
    return SnapT;
}

fn callSnapshot(
    comptime Driver: type,
    comptime SnapT: type,
    instance_ptr: anytype,
) VerifyError!SnapT {
    const fn_info = @typeInfo(@TypeOf(Driver.snapshot)).@"fn";
    const RetT = fn_info.return_type.?;
    if (@typeInfo(RetT) == .error_union) {
        return Driver.snapshot(instance_ptr) catch return error.DriverSnapshotFailed;
    }
    return Driver.snapshot(instance_ptr);
}

fn executeDriverRun(
    comptime Driver: type,
    comptime spec: ContractSpec,
    allocator: std.mem.Allocator,
    steps: usize,
) VerifyError!struct {
    snapshot: SnapshotType(Driver, spec.deterministic_replay),
    hash: u64,
    peak_bytes: usize,
} {
    const Instance = DriverInstanceType(Driver);
    const SnapT = SnapshotType(Driver, spec.deterministic_replay);
    const use_fba = spec.max_memory_bytes != null;
    const budget = spec.max_memory_bytes orelse 0;

    var fba_buf: []u8 = &.{};
    if (use_fba) {
        fba_buf = try allocator.alloc(u8, budget);
    }
    defer if (use_fba) allocator.free(fba_buf);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    var fba = std.heap.FixedBufferAllocator.init(fba_buf);
    var proxy = ContractAllocator{
        .backing = if (use_fba) fba.allocator() else arena.allocator(),
        .fba = if (use_fba) &fba else null,
        .fba_budget = budget,
    };
    const gated_alloc = proxy.allocator();

    var snap: SnapT = undefined;
    var snap_hash: u64 = 0;

    {
        const use_in_place = comptime @hasDecl(Driver, "initInPlace");
        if (use_in_place) {
            const instance_ptr = gated_alloc.create(Instance) catch {
                return if (use_fba) error.MemoryBudgetExceeded else error.OutOfMemory;
            };
            defer gated_alloc.destroy(instance_ptr);

            callInitInPlace(Driver, instance_ptr, gated_alloc, use_fba) catch |err| {
                if (use_fba and proxy.budget_exhausted) return error.MemoryBudgetExceeded;
                return err;
            };
            defer {
                proxy.allow_alloc = true;
                callDeinit(Driver, instance_ptr, gated_alloc);
            }
            if (use_fba and proxy.budget_exhausted) return error.MemoryBudgetExceeded;

            if (spec.zero_alloc_step) proxy.allow_alloc = false;
            defer proxy.allow_alloc = true;

            for (0..steps) |step_idx| {
                const step_res = callStep(Driver, instance_ptr, step_idx, gated_alloc, spec.zero_alloc_step, use_fba);
                if (spec.zero_alloc_step and proxy.step_alloc_attempted) {
                    return error.UnexpectedStepAllocation;
                }
                if (use_fba and proxy.budget_exhausted) {
                    return error.MemoryBudgetExceeded;
                }
                try step_res;
            }

            proxy.allow_alloc = true;
            if (spec.deterministic_replay) {
                const snap_res = callSnapshot(Driver, SnapT, instance_ptr);
                if (use_fba and proxy.budget_exhausted) return error.MemoryBudgetExceeded;
                snap = try snap_res;
                snap_hash = hash.canonicalHash(snap);
            } else {
                snap = {};
            }
        } else {
            var instance = callInit(Driver, Instance, gated_alloc, use_fba) catch |err| {
                if (use_fba and proxy.budget_exhausted) return error.MemoryBudgetExceeded;
                return err;
            };
            defer {
                proxy.allow_alloc = true;
                callDeinit(Driver, &instance, gated_alloc);
            }
            if (use_fba and proxy.budget_exhausted) return error.MemoryBudgetExceeded;

            if (spec.zero_alloc_step) proxy.allow_alloc = false;
            defer proxy.allow_alloc = true;

            for (0..steps) |step_idx| {
                const step_res = callStep(Driver, &instance, step_idx, gated_alloc, spec.zero_alloc_step, use_fba);
                if (spec.zero_alloc_step and proxy.step_alloc_attempted) {
                    return error.UnexpectedStepAllocation;
                }
                if (use_fba and proxy.budget_exhausted) {
                    return error.MemoryBudgetExceeded;
                }
                try step_res;
            }

            proxy.allow_alloc = true;
            if (spec.deterministic_replay) {
                const snap_res = callSnapshot(Driver, SnapT, &instance);
                if (use_fba and proxy.budget_exhausted) return error.MemoryBudgetExceeded;
                snap = try snap_res;
                snap_hash = hash.canonicalHash(snap);
            } else {
                snap = {};
            }
        }
    }

    if (use_fba and proxy.budget_exhausted) {
        return error.MemoryBudgetExceeded;
    }
    if (proxy.live_allocations != 0) {
        return error.MemoryLeakDetected;
    }

    return .{
        .snapshot = snap,
        .hash = snap_hash,
        .peak_bytes = if (use_fba) proxy.peak_fba_bytes else 0,
    };
}

fn callInit(
    comptime Driver: type,
    comptime Instance: type,
    alloc: std.mem.Allocator,
    use_fba: bool,
) VerifyError!Instance {
    if (!@hasDecl(Driver, "init")) {
        @compileError("contract: driver " ++ @typeName(Driver) ++ " must declare `init` or `initInPlace`");
    }
    const fn_info = @typeInfo(@TypeOf(Driver.init)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_eu = @typeInfo(RetT) == .error_union;
    if (fn_info.param_types.len == 0) {
        if (!is_eu) return Driver.init();
        return Driver.init() catch |err| mapInitError(err, use_fba);
    } else if (fn_info.param_types.len == 1) {
        if (!is_eu) return Driver.init(alloc);
        return Driver.init(alloc) catch |err| mapInitError(err, use_fba);
    } else {
        @compileError("contract: " ++ @typeName(Driver) ++ ".init must accept 0 or 1 (Allocator) parameters");
    }
}

fn callInitInPlace(
    comptime Driver: type,
    out_ptr: anytype,
    alloc: std.mem.Allocator,
    use_fba: bool,
) VerifyError!void {
    const fn_info = @typeInfo(@TypeOf(Driver.initInPlace)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_eu = @typeInfo(RetT) == .error_union;
    if (fn_info.param_types.len == 1) {
        if (!is_eu) {
            Driver.initInPlace(out_ptr);
            return;
        }
        Driver.initInPlace(out_ptr) catch |err| return mapInitError(err, use_fba);
    } else if (fn_info.param_types.len == 2) {
        if (!is_eu) {
            Driver.initInPlace(out_ptr, alloc);
            return;
        }
        Driver.initInPlace(out_ptr, alloc) catch |err| return mapInitError(err, use_fba);
    } else {
        @compileError("contract: " ++ @typeName(Driver) ++ ".initInPlace must accept 1 (*Instance) or 2 (*Instance, Allocator) parameters");
    }
}

fn mapInitError(err: anyerror, use_fba: bool) VerifyError {
    return switch (err) {
        error.OutOfMemory => if (use_fba) error.MemoryBudgetExceeded else error.OutOfMemory,
        else => error.DriverInitFailed,
    };
}

fn callDeinit(comptime Driver: type, instance_ptr: anytype, alloc: std.mem.Allocator) void {
    if (!@hasDecl(Driver, "deinit")) return;
    const fn_info = @typeInfo(@TypeOf(Driver.deinit)).@"fn";
    if (fn_info.param_types.len == 1) {
        Driver.deinit(instance_ptr);
    } else if (fn_info.param_types.len == 2) {
        Driver.deinit(instance_ptr, alloc);
    } else {
        @compileError("contract: " ++ @typeName(Driver) ++ ".deinit must accept 1 (*Instance) or 2 (*Instance, Allocator) parameters");
    }
}

fn callStep(
    comptime Driver: type,
    instance_ptr: anytype,
    step_idx: usize,
    alloc: std.mem.Allocator,
    zero_alloc_step: bool,
    use_fba: bool,
) VerifyError!void {
    if (!@hasDecl(Driver, "step")) {
        @compileError("contract: driver " ++ @typeName(Driver) ++ " must declare `pub fn step(...)`");
    }
    const fn_info = @typeInfo(@TypeOf(Driver.step)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_eu = @typeInfo(RetT) == .error_union;
    if (fn_info.param_types.len == 2) {
        if (!is_eu) {
            Driver.step(instance_ptr, step_idx);
            return;
        }
        Driver.step(instance_ptr, step_idx) catch |err| return mapStepError(err, zero_alloc_step, use_fba);
    } else if (fn_info.param_types.len == 3) {
        if (!is_eu) {
            Driver.step(instance_ptr, step_idx, alloc);
            return;
        }
        Driver.step(instance_ptr, step_idx, alloc) catch |err| return mapStepError(err, zero_alloc_step, use_fba);
    } else {
        @compileError("contract: " ++ @typeName(Driver) ++ ".step must accept 2 (*Instance, usize) or 3 (*Instance, usize, Allocator) parameters");
    }
}

fn mapStepError(err: anyerror, zero_alloc_step: bool, use_fba: bool) VerifyError {
    return switch (err) {
        error.OutOfMemory => {
            if (zero_alloc_step) return error.UnexpectedStepAllocation;
            if (use_fba) return error.MemoryBudgetExceeded;
            return error.OutOfMemory;
        },
        else => error.DriverStepFailed,
    };
}

fn runSensitivityClause(comptime Driver: type, allocator: std.mem.Allocator) VerifyError!void {
    if (!@hasDecl(Driver, "auditSensitivity")) {
        @compileError("contract: driver " ++ @typeName(Driver) ++ " must declare `pub fn auditSensitivity(allocator)` for `.sensitivity_audited = true`");
    }
    const fn_info = @typeInfo(@TypeOf(Driver.auditSensitivity)).@"fn";
    const RetT = fn_info.return_type.?;
    const is_eu = @typeInfo(RetT) == .error_union;
    const res = if (is_eu)
        Driver.auditSensitivity(allocator) catch return error.SensitivityAuditFailed
    else
        Driver.auditSensitivity(allocator);

    const PayloadT = @TypeOf(res);
    if (PayloadT == bool) {
        if (!res) return error.SensitivityAuditFailed;
    } else if (@typeInfo(PayloadT) == .@"struct" and @hasDecl(PayloadT, "expectAllDetected")) {
        res.expectAllDetected() catch return error.SensitivityAuditFailed;
    } else if (@typeInfo(PayloadT) == .@"struct" and
        @hasField(PayloadT, "detected_fields") and
        @hasField(PayloadT, "undetected_fields"))
    {
        if (@hasField(PayloadT, "baseline_passed") and !res.baseline_passed) return error.SensitivityAuditFailed;
        if (@hasField(PayloadT, "incomplete") and res.incomplete) return error.SensitivityAuditFailed;
        if (res.undetected_fields != 0 or res.detected_fields == 0) return error.SensitivityAuditFailed;
    } else if (@typeInfo(PayloadT) == .@"struct" and
        @hasField(PayloadT, "detected_count") and
        @hasField(PayloadT, "undetected_count"))
    {
        if (@hasField(PayloadT, "baseline_passed") and !res.baseline_passed) return error.SensitivityAuditFailed;
        if (@hasField(PayloadT, "incomplete") and res.incomplete) return error.SensitivityAuditFailed;
        if (res.undetected_count != 0 or res.detected_count == 0) return error.SensitivityAuditFailed;
    } else {
        @compileError("contract: " ++ @typeName(Driver) ++ ".auditSensitivity must return bool, !bool, shadow.SensitivityReport (with expectAllDetected), or a struct with both detected and undetected field counts");
    }
}

// ============================================================================
// Tests
// ============================================================================

test "contract: parseContract reads plain anonymous struct without sinebar import" {
    const PureMod = struct {
        pub const sinebar_contract = .{
            .pure_freestanding = true,
            .zero_alloc_step = true,
            .deterministic_replay = true,
            .max_memory_bytes = 4096,
            .sensitivity_audited = true,
        };
    };
    const NullBudgetMod = struct {
        pub const sinebar_contract = .{
            .max_memory_bytes = @as(?usize, null),
        };
    };

    const spec = comptime parseContract(PureMod);
    try std.testing.expect(spec.pure_freestanding);
    try std.testing.expect(spec.zero_alloc_step);
    try std.testing.expect(spec.deterministic_replay);
    try std.testing.expectEqual(@as(?usize, 4096), spec.max_memory_bytes);
    try std.testing.expect(spec.sensitivity_audited);
    try std.testing.expectEqual(@as(?usize, null), (comptime parseContract(NullBudgetMod)).max_memory_bytes);
}

test "contract: assertWireLayout, assertCanonicalState, and assertBoundedType accept valid types" {
    const WireKind = enum(u8) { ping = 1, pong = 2 };
    const WireFlags = packed struct(u8) {
        ack: bool,
        fin: bool,
        reserved: u6,
    };
    const WireWord = packed union(u16) {
        raw: u16,
        halves: packed struct(u16) { lo: u8, hi: u8 },
    };
    const WireHeader = extern struct {
        magic: [4]u8,
        kind: WireKind,
        flags: WireFlags,
        word: WireWord,
        seq: u64,
    };
    const BoundedState = struct {
        counter: u64,
        slots: [8]u32,
        vec: @Vector(4, u32),
        active: bool,
    };
    const BoundedWithComptime = struct {
        comptime tag: []const u8 = "ok",
        inner: BoundedState,
    };

    assertWireLayout(WireHeader);
    assertCanonicalState(BoundedState);
    assertBoundedType(BoundedState, 128);
    assertBoundedType(BoundedWithComptime, 128);
}

test "contract: verifyContract passes conforming module with separate setup vs step budgets" {
    const ConformingMod = struct {
        pub const sinebar_contract = .{
            .pure_freestanding = true,
            .zero_alloc_step = true,
            .deterministic_replay = true,
            .max_memory_bytes = 1024,
            .sensitivity_audited = true,
        };
    };

    const Driver = struct {
        pub const Instance = struct {
            buf: []u8,
            acc: u64 = 0,
        };
        pub fn init(alloc: std.mem.Allocator) !Instance {
            const buf = try alloc.alloc(u8, 64);
            @memset(buf, 0);
            return .{ .buf = buf, .acc = 0 };
        }
        pub fn deinit(self: *Instance, alloc: std.mem.Allocator) void {
            alloc.free(self.buf);
        }
        pub fn step(self: *Instance, idx: usize, _: std.mem.Allocator) !void {
            self.buf[idx % self.buf.len] +%= 1;
            self.acc +%= @as(u64, idx) *% 31 +% 7;
        }
        pub fn snapshot(self: *const Instance) struct { acc: u64, first: u8 } {
            return .{ .acc = self.acc, .first = self.buf[0] };
        }
        pub fn auditSensitivity(_: std.mem.Allocator) !bool {
            return true;
        }
    };

    const report = try verifyContract(ConformingMod, Driver, std.testing.allocator, .{
        .freestanding_verified = true,
        .default_steps = 16,
    });
    try std.testing.expect(report.freestanding_checked);
    try std.testing.expect(report.zero_alloc_step_checked);
    try std.testing.expect(report.deterministic_replay_checked);
    try std.testing.expect(report.max_memory_checked);
    try std.testing.expect(report.sensitivity_checked);
    try std.testing.expectEqual(@as(usize, 32), report.steps_executed);
    try std.testing.expect(report.replay_hash != null);
    try std.testing.expect(report.peak_memory_bytes >= 64);
}

test "contract: verifyContract supports initInPlace and charges instance size to max_memory_bytes" {
    const LargeMod = struct {
        pub const sinebar_contract = .{
            .zero_alloc_step = true,
            .deterministic_replay = true,
            .max_memory_bytes = 24 * 1024,
        };
    };
    const TooSmallBudgetMod = struct {
        pub const sinebar_contract = .{
            .max_memory_bytes = 1024,
        };
    };

    const LargeDriver = struct {
        pub const Instance = struct {
            scratch: [16 * 1024]u8,
            sum: u64,
        };
        pub fn initInPlace(out: *Instance, _: std.mem.Allocator) !void {
            @memset(&out.scratch, 0);
            out.sum = 0;
        }
        pub fn step(self: *Instance, idx: usize, _: std.mem.Allocator) !void {
            const slot = idx % self.scratch.len;
            self.scratch[slot] +%= 3;
            self.sum +%= self.scratch[slot];
        }
        pub fn snapshot(self: *const Instance) u64 {
            return self.sum;
        }
    };

    const report = try verifyContract(LargeMod, LargeDriver, std.testing.allocator, .{ .default_steps = 8 });
    try std.testing.expect(report.zero_alloc_step_checked);
    try std.testing.expect(report.deterministic_replay_checked);
    try std.testing.expect(report.peak_memory_bytes >= @sizeOf(LargeDriver.Instance));

    try std.testing.expectError(
        error.MemoryBudgetExceeded,
        verifyContract(TooSmallBudgetMod, LargeDriver, std.testing.allocator, .{ .default_steps = 4 }),
    );
}

test "contract: zero_alloc_step catches swallowed or remapped step allocations and reopens gate for snapshot" {
    const Mod = struct {
        pub const sinebar_contract = .{ .zero_alloc_step = true };
    };
    const CachedAllocDriver = struct {
        pub const Instance = struct {
            saved_alloc: std.mem.Allocator,
            count: usize = 0,
        };
        pub fn init(alloc: std.mem.Allocator) !Instance {
            return .{ .saved_alloc = alloc };
        }
        pub fn step(self: *Instance, _: usize, _: std.mem.Allocator) !void {
            const tmp = self.saved_alloc.alloc(u8, 16) catch return;
            defer self.saved_alloc.free(tmp);
            self.count += tmp.len;
        }
    };
    try std.testing.expectError(
        error.UnexpectedStepAllocation,
        verifyContract(Mod, CachedAllocDriver, std.testing.allocator, .{ .default_steps = 4 }),
    );

    const TranslatedErrDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) !Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize, alloc: std.mem.Allocator) error{CannotProgress}!void {
            const tmp = alloc.alloc(u8, 8) catch return error.CannotProgress;
            alloc.free(tmp);
        }
    };
    try std.testing.expectError(
        error.UnexpectedStepAllocation,
        verifyContract(Mod, TranslatedErrDriver, std.testing.allocator, .{ .default_steps = 2 }),
    );

    const ReplayMod = struct {
        pub const sinebar_contract = .{
            .zero_alloc_step = true,
            .deterministic_replay = true,
        };
    };
    const AllocSnapshotDriver = struct {
        pub const Instance = struct {
            alloc: std.mem.Allocator,
            acc: u64 = 0,
        };
        pub fn init(alloc: std.mem.Allocator) !Instance {
            return .{ .alloc = alloc, .acc = 0 };
        }
        pub fn step(self: *Instance, idx: usize, _: std.mem.Allocator) !void {
            self.acc +%= idx + 1;
        }
        pub fn snapshot(self: *const Instance) !u64 {
            const scratch = try self.alloc.alloc(u8, 16);
            defer self.alloc.free(scratch);
            return self.acc;
        }
    };
    const rep = try verifyContract(ReplayMod, AllocSnapshotDriver, std.testing.allocator, .{ .default_steps = 4 });
    try std.testing.expect(rep.deterministic_replay_checked);
}

test "contract: max_memory_bytes tracks high-water peak, catches swallowed OOM, and handles huge requests" {
    const Mod = struct {
        pub const sinebar_contract = .{ .max_memory_bytes = 256 };
    };
    const HighWaterDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) !Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize, alloc: std.mem.Allocator) !void {
            const tmp = try alloc.alloc(u8, 96);
            alloc.free(tmp);
        }
    };
    const rep = try verifyContract(Mod, HighWaterDriver, std.testing.allocator, .{ .default_steps = 2 });
    try std.testing.expect(rep.peak_memory_bytes >= 96);

    const SwallowedOomDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) !Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize, alloc: std.mem.Allocator) !void {
            _ = alloc.alloc(u8, 512) catch return;
        }
    };
    try std.testing.expectError(
        error.MemoryBudgetExceeded,
        verifyContract(Mod, SwallowedOomDriver, std.testing.allocator, .{ .default_steps = 2 }),
    );

    const HugeReqDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) !Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize, alloc: std.mem.Allocator) !void {
            _ = alloc.alloc(u8, std.math.maxInt(usize) - 8) catch return;
        }
    };
    try std.testing.expectError(
        error.MemoryBudgetExceeded,
        verifyContract(Mod, HugeReqDriver, std.testing.allocator, .{ .default_steps = 1 }),
    );
}

test "contract: max_memory_bytes FBA still detects leaks after deinit" {
    const Mod = struct {
        pub const sinebar_contract = .{ .max_memory_bytes = 512 };
    };
    const LeakingDriver = struct {
        pub const Instance = struct { leaked: []u8 };
        pub fn init(alloc: std.mem.Allocator) !Instance {
            return .{ .leaked = try alloc.alloc(u8, 32) };
        }
        pub fn step(_: *Instance, _: usize, _: std.mem.Allocator) !void {}
    };
    try std.testing.expectError(
        error.MemoryLeakDetected,
        verifyContract(Mod, LeakingDriver, std.testing.allocator, .{ .default_steps = 2 }),
    );
}

test "contract: non-OOM driver errors and fallible snapshot errors fail distinctly" {
    const Mod = struct {
        pub const sinebar_contract = .{ .zero_alloc_step = true };
    };
    const FailingStepDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) !Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize, _: std.mem.Allocator) error{InvariantBroken}!void {
            return error.InvariantBroken;
        }
    };
    try std.testing.expectError(
        error.DriverStepFailed,
        verifyContract(Mod, FailingStepDriver, std.testing.allocator, .{ .default_steps = 2 }),
    );

    const ReplayMod = struct {
        pub const sinebar_contract = .{ .deterministic_replay = true };
    };
    const FailingSnapDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize) void {}
        pub fn snapshot(_: *const Instance) error{SnapshotBroken}!u64 {
            return error.SnapshotBroken;
        }
    };
    try std.testing.expectError(
        error.DriverSnapshotFailed,
        verifyContract(ReplayMod, FailingSnapDriver, std.testing.allocator, .{ .default_steps = 2 }),
    );
}

test "contract: sensitivity clause accepts shadow.SensitivityReport shape and rejects vacuous audits" {
    const shadow = @import("shadow.zig");
    const SensMod = struct {
        pub const sinebar_contract = .{ .sensitivity_audited = true };
    };
    const SampleState = struct { a: u8, b: u8 };

    const PassingReportDriver = struct {
        pub fn auditSensitivity(_: std.mem.Allocator) shadow.SensitivityReport(SampleState) {
            return .{
                .baseline_passed = true,
                .incomplete = false,
                .total_fields = 2,
                .checked_fields = 2,
                .detected_fields = 2,
                .undetected_fields = 0,
                .all_detected = true,
            };
        }
    };
    const ok = try verifyContract(SensMod, PassingReportDriver, std.testing.allocator, .{});
    try std.testing.expect(ok.sensitivity_checked);

    const IncompleteReportDriver = struct {
        pub fn auditSensitivity(_: std.mem.Allocator) shadow.SensitivityReport(SampleState) {
            return .{
                .baseline_passed = true,
                .incomplete = true,
                .total_fields = 2,
                .checked_fields = 0,
                .detected_fields = 0,
                .undetected_fields = 0,
                .all_detected = false,
            };
        }
    };
    try std.testing.expectError(
        error.SensitivityAuditFailed,
        verifyContract(SensMod, IncompleteReportDriver, std.testing.allocator, .{}),
    );
}

test "contract: fails closed on default_steps == 0, unwired freestanding, and non-determinism" {
    const FreeMod = struct {
        pub const sinebar_contract = .{ .pure_freestanding = true };
    };
    try std.testing.expectError(
        error.FreestandingCheckNotWired,
        verifyContract(FreeMod, struct {}, std.testing.allocator, .{ .freestanding_verified = false }),
    );

    const ZeroStepMod = struct {
        pub const sinebar_contract = .{ .zero_alloc_step = true };
    };
    const OkDriver = struct {
        pub const Instance = struct {};
        pub fn init(_: std.mem.Allocator) Instance {
            return .{};
        }
        pub fn step(_: *Instance, _: usize) void {}
    };
    try std.testing.expectError(
        error.InvalidVerifyOptions,
        verifyContract(ZeroStepMod, OkDriver, std.testing.allocator, .{ .default_steps = 0 }),
    );

    const DriftMod = struct {
        pub const sinebar_contract = .{ .deterministic_replay = true };
    };
    const DriftDriver = struct {
        var run_counter: u64 = 0;
        pub const Instance = struct { id: u64 };
        pub fn init(_: std.mem.Allocator) !Instance {
            run_counter += 1;
            return .{ .id = run_counter };
        }
        pub fn step(self: *Instance, idx: usize, _: std.mem.Allocator) !void {
            self.id +%= idx;
        }
        pub fn snapshot(self: *const Instance) u64 {
            return self.id;
        }
    };
    try std.testing.expectError(
        error.NonDeterministicReplay,
        verifyContract(DriftMod, DriftDriver, std.testing.allocator, .{ .default_steps = 4 }),
    );
}

test "contract: deinit runs when init or initInPlace succeeds after swallowed FBA exhaustion" {
    const Mod = struct {
        pub const sinebar_contract = .{ .max_memory_bytes = 64 };
    };

    const InitSwallowDriver = struct {
        var deinit_called: bool = false;
        pub const Instance = struct { ok: bool };
        pub fn init(allocator: std.mem.Allocator) Instance {
            _ = allocator.alloc(u8, 128) catch {};
            return .{ .ok = true };
        }
        pub fn deinit(_: *Instance) void {
            deinit_called = true;
        }
        pub fn step(_: *Instance, _: usize) void {}
    };
    InitSwallowDriver.deinit_called = false;
    try std.testing.expectError(
        error.MemoryBudgetExceeded,
        verifyContract(Mod, InitSwallowDriver, std.testing.allocator, .{ .default_steps = 1 }),
    );
    try std.testing.expect(InitSwallowDriver.deinit_called);

    const InPlaceSwallowDriver = struct {
        var deinit_called: bool = false;
        pub const Instance = struct { ok: bool };
        pub fn initInPlace(out: *Instance, allocator: std.mem.Allocator) void {
            _ = allocator.alloc(u8, 128) catch {};
            out.* = .{ .ok = true };
        }
        pub fn deinit(_: *Instance) void {
            deinit_called = true;
        }
        pub fn step(_: *Instance, _: usize) void {}
    };
    InPlaceSwallowDriver.deinit_called = false;
    try std.testing.expectError(
        error.MemoryBudgetExceeded,
        verifyContract(Mod, InPlaceSwallowDriver, std.testing.allocator, .{ .default_steps = 1 }),
    );
    try std.testing.expect(InPlaceSwallowDriver.deinit_called);

    const InitFailDriver = struct {
        var deinit_called: bool = false;
        pub const Instance = struct { ok: bool };
        pub fn init(allocator: std.mem.Allocator) !Instance {
            _ = try allocator.alloc(u8, 128);
            return .{ .ok = true };
        }
        pub fn deinit(_: *Instance) void {
            deinit_called = true;
        }
        pub fn step(_: *Instance, _: usize) void {}
    };
    InitFailDriver.deinit_called = false;
    try std.testing.expectError(
        error.MemoryBudgetExceeded,
        verifyContract(Mod, InitFailDriver, std.testing.allocator, .{ .default_steps = 1 }),
    );
    try std.testing.expect(!InitFailDriver.deinit_called);
}

const TestMultiVariantWireFrame = extern struct {
    const Header = extern struct {
        opcode: u16,
        flags: u16,
        seq: u32,
        timestamp_ns: u64,
    };
    const V0 = extern struct { a: u64, b: u64, c: [16]u8 };
    const V1 = extern struct { x: f32, y: f32, z: f32, w: f32, pad: [16]u8 };
    const V2 = extern struct { id: u32, kind: u32, tag: u64, payload: [16]u8 };
    const V3 = extern struct { lo: u64, hi: u64, crc: u32, len: u32, ext: u64 };
    const V4 = extern struct { raw: [32]u8 };
    const V5 = extern struct { a: u16, b: u16, c: u32, d: [24]u8 };
    const V6 = extern struct { v: [4]f64 };
    const V7 = extern struct { k: [8]u32 };
    const V8 = extern struct { m: [16]u16 };
    const V9 = extern struct { p: i64, q: i64, r: i64, s: i64 };
    const V10 = extern struct { u: u8, v: u8, w: u16, x: u32, y: [24]u8 };
    const V11 = extern struct { a: i32, b: i32, c: i32, d: i32, e: [16]u8 };
    const V12 = extern struct { f: f64, g: u64, h: [16]u8 };
    const V13 = extern struct { s0: u32, s1: u32, s2: u32, s3: u32, s4: u32, s5: u32, s6: u32, s7: u32 };
    const V14 = extern struct { b0: u64, b1: u64, b2: u64, b3: u64 };
    const V15 = extern struct { d0: u16, d1: u16, d2: u16, d3: u16, rest: [24]u8 };

    const Payload = extern union {
        v0: V0,
        v1: V1,
        v2: V2,
        v3: V3,
        v4: V4,
        v5: V5,
        v6: V6,
        v7: V7,
        v8: V8,
        v9: V9,
        v10: V10,
        v11: V11,
        v12: V12,
        v13: V13,
        v14: V14,
        v15: V15,
    };

    header: Header,
    payload: Payload,
};

test "contract: assertWireLayout handles multi-variant extern union without caller branch quota" {
    comptime assertWireLayout(TestMultiVariantWireFrame);
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(TestMultiVariantWireFrame));
}

test "contract: assertBoundedType handles multi-variant extern union without caller branch quota" {
    comptime assertBoundedType(TestMultiVariantWireFrame, 64);
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(TestMultiVariantWireFrame));
}

fn DenseWireVariant(comptime id: usize) type {
    return extern struct {
        pub const variant_id = id;
        b0: u8,
        b1: u8,
        b2: u8,
        b3: u8,
        b4: u8,
        b5: u8,
        b6: u8,
        b7: u8,
        b8: u8,
        b9: u8,
        b10: u8,
        b11: u8,
        b12: u8,
        b13: u8,
        b14: u8,
        b15: u8,
        b16: u8,
        b17: u8,
        b18: u8,
        b19: u8,
        b20: u8,
        b21: u8,
        b22: u8,
        b23: u8,
    };
}

const DenseMultiVariantUnion = blk: {
    @setEvalBranchQuota(20_000);
    const count = 128;
    var names: [count][:0]const u8 = undefined;
    var types: [count]type = undefined;
    var attrs: [count]std.builtin.Type.Union.FieldAttributes = undefined;
    for (0..count) |i| {
        names[i] = std.fmt.comptimePrint("v{d}", .{i}) ++ "";
        types[i] = DenseWireVariant(i);
        attrs[i] = .{};
    }
    break :blk @Union(.@"extern", null, &names, &types, &attrs);
};

test "contract: assertWireLayout handles dense 128-variant extern union without caller branch quota" {
    comptime assertWireLayout(DenseMultiVariantUnion);
    try std.testing.expect(DenseWireVariant(0) != DenseWireVariant(1));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(DenseMultiVariantUnion));
}

test "contract: assertBoundedType handles dense 128-variant extern union without caller branch quota" {
    comptime assertBoundedType(DenseMultiVariantUnion, 64);
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(DenseMultiVariantUnion));
}

test "contract: paired assertWireLayout and assertBoundedType in one comptime block handle dense 128-variant union" {
    comptime {
        assertWireLayout(DenseMultiVariantUnion);
        assertBoundedType(DenseMultiVariantUnion, 64);
    }
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(DenseMultiVariantUnion));
}
