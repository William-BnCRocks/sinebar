const std = @import("std");
const sinebar = @import("sinebar");

pub const width: usize = 8;
pub const height: usize = 8;
pub const pixel_count: usize = width * height;

pub const RectOp = struct {
    x0: u8,
    y0: u8,
    x1: u8,
    y1: u8,
    alpha: f32,
    intensity: f32,
};

fn sanitizeChannel(v: f32) f32 {
    if (!std.math.isFinite(v)) return 0.0;
    return std.math.clamp(v, 0.0, 1.0);
}

/// Full-frame reference software rasterizer using direct alpha-over blending.
pub fn rasterizeFullFrame(op: RectOp) [pixel_count]f32 {
    var fb: [pixel_count]f32 = @splat(0.25);
    const a = sanitizeChannel(op.alpha);
    const src = sanitizeChannel(op.intensity);
    const x_start = @min(@as(usize, op.x0), width);
    const x_end = @min(@as(usize, op.x1), width);
    const y_start = @min(@as(usize, op.y0), height);
    const y_end = @min(@as(usize, op.y1), height);
    if (x_start >= x_end or y_start >= y_end) return fb;

    for (y_start..y_end) |y| {
        for (x_start..x_end) |x| {
            const idx = y * width + x;
            const dst = fb[idx];
            fb[idx] = src * a + dst * (1.0 - a);
        }
    }
    return fb;
}

/// Tiled candidate rasterizer (4x4 tiles) using the same cancellation-free
/// `src * a + dst * (1 - a)` blend as the reference full-frame rasterizer.
pub fn rasterizeTiled(op: RectOp) [pixel_count]f32 {
    var fb: [pixel_count]f32 = @splat(0.25);
    const a = sanitizeChannel(op.alpha);
    const src = sanitizeChannel(op.intensity);
    const x_start = @min(@as(usize, op.x0), width);
    const x_end = @min(@as(usize, op.x1), width);
    const y_start = @min(@as(usize, op.y0), height);
    const y_end = @min(@as(usize, op.y1), height);
    if (x_start >= x_end or y_start >= y_end) return fb;

    const tile_size: usize = 4;
    var ty: usize = 0;
    while (ty < height) : (ty += tile_size) {
        var tx: usize = 0;
        while (tx < width) : (tx += tile_size) {
            const rx0 = @max(tx, x_start);
            const rx1 = @min(tx + tile_size, x_end);
            const ry0 = @max(ty, y_start);
            const ry1 = @min(ty + tile_size, y_end);
            if (rx0 >= rx1 or ry0 >= ry1) continue;
            for (ry0..ry1) |y| {
                for (rx0..rx1) |x| {
                    const idx = y * width + x;
                    const dst = fb[idx];
                    fb[idx] = src * a + dst * (1.0 - a);
                }
            }
        }
    }
    return fb;
}

/// Naive `dst + a * (src - dst)` candidate demonstrating catastrophic
/// cancellation when `alpha == 1.0` and `intensity == 2^-28`.
pub fn rasterizeNaiveCancel(op: RectOp) [pixel_count]f32 {
    var fb: [pixel_count]f32 = @splat(0.25);
    const a = sanitizeChannel(op.alpha);
    const src = sanitizeChannel(op.intensity);
    const x_start = @min(@as(usize, op.x0), width);
    const x_end = @min(@as(usize, op.x1), width);
    const y_start = @min(@as(usize, op.y0), height);
    const y_end = @min(@as(usize, op.y1), height);
    if (x_start >= x_end or y_start >= y_end) return fb;

    for (y_start..y_end) |y| {
        for (x_start..x_end) |x| {
            const idx = y * width + x;
            const dst = fb[idx];
            fb[idx] = dst + a * (src - dst);
        }
    }
    return fb;
}

/// Quantized 8-bit integer rasterizer (bit-exact across full-frame vs tiled).
pub fn rasterizeFullFrameU8(op: RectOp) [pixel_count]u8 {
    var fb: [pixel_count]u8 = @splat(64);
    const a: u16 = @intFromFloat(@round(sanitizeChannel(op.alpha) * 255.0));
    const src: u16 = @intFromFloat(@round(sanitizeChannel(op.intensity) * 255.0));
    const x_start = @min(@as(usize, op.x0), width);
    const x_end = @min(@as(usize, op.x1), width);
    const y_start = @min(@as(usize, op.y0), height);
    const y_end = @min(@as(usize, op.y1), height);
    if (x_start >= x_end or y_start >= y_end) return fb;

    for (y_start..y_end) |y| {
        for (x_start..x_end) |x| {
            const idx = y * width + x;
            const dst: u16 = fb[idx];
            fb[idx] = @intCast((src * a + dst * (255 - a) + 127) / 255);
        }
    }
    return fb;
}

pub fn rasterizeTiledU8(op: RectOp) [pixel_count]u8 {
    var fb: [pixel_count]u8 = @splat(64);
    const a: u16 = @intFromFloat(@round(sanitizeChannel(op.alpha) * 255.0));
    const src: u16 = @intFromFloat(@round(sanitizeChannel(op.intensity) * 255.0));
    const x_start = @min(@as(usize, op.x0), width);
    const x_end = @min(@as(usize, op.x1), width);
    const y_start = @min(@as(usize, op.y0), height);
    const y_end = @min(@as(usize, op.y1), height);
    if (x_start >= x_end or y_start >= y_end) return fb;

    const tile_size: usize = 4;
    var ty: usize = 0;
    while (ty < height) : (ty += tile_size) {
        var tx: usize = 0;
        while (tx < width) : (tx += tile_size) {
            const rx0 = @max(tx, x_start);
            const rx1 = @min(tx + tile_size, x_end);
            const ry0 = @max(ty, y_start);
            const ry1 = @min(ty + tile_size, y_end);
            if (rx0 >= rx1 or ry0 >= ry1) continue;
            for (ry0..ry1) |y| {
                for (rx0..rx1) |x| {
                    const idx = y * width + x;
                    const dst: u16 = fb[idx];
                    fb[idx] = @intCast((src * a + dst * (255 - a) + 127) / 255);
                }
            }
        }
    }
    return fb;
}

/// Shared action type used by the out-of-process SBPP worker example.
pub const WorkerAction = union(enum) {
    noop,
    arm: u16,
    trigger: u16,
    accumulate: u32,
};

test "in-process DifferentialOracle verifies bit-exact and ULP-bounded rasterizer parity over poison inputs" {
    var prng = std.Random.SplitMix64.init(0x517e_d1ff_0001);
    var inputs: [64]RectOp = undefined;
    for (&inputs) |*op| {
        var raw: [16]u8 = undefined;
        for (&raw) |*b| b.* = @truncate(prng.next());
        var cur = sinebar.poisons.ByteCursor.init(&raw);
        op.* = .{
            .x0 = cur.nextU8() % 10,
            .y0 = cur.nextU8() % 10,
            .x1 = cur.nextU8() % 10,
            .y1 = cur.nextU8() % 10,
            .alpha = sinebar.poisons.decodeF32(&cur),
            .intensity = sinebar.poisons.decodeF32(&cur),
        };
    }

    // 1. Bit-exact integer rasterizer parity across hostile/poison inputs.
    const U8Oracle = sinebar.DifferentialOracle(RectOp, [pixel_count]u8);
    const u8_res = U8Oracle.compareBatch(&inputs, rasterizeFullFrameU8, rasterizeTiledU8, .bit_exact);
    try std.testing.expect(u8_res.passed);
    try std.testing.expectEqual(inputs.len, u8_res.compared_count);

    // 2. ULP-bounded float blend parity (<= 2 ULPs across hostile/poison inputs).
    const F32Oracle = sinebar.DifferentialOracle(RectOp, [pixel_count]f32);
    const f32_res = F32Oracle.compareBatch(
        &inputs,
        rasterizeFullFrame,
        rasterizeTiled,
        .{ .ulp = .{ .max_ulps = 2 } },
    );
    try std.testing.expect(f32_res.passed);
    try std.testing.expect(f32_res.max_ulp_observed <= 2);

    // 3. Deliberate 4-ULP pixel bug is caught by compareSlices under max_ulps = 2.
    const ref_frame = rasterizeFullFrame(.{ .x0 = 1, .y0 = 1, .x1 = 6, .y1 = 6, .alpha = 0.5, .intensity = 0.75 });
    var buggy_frame = ref_frame;
    buggy_frame[19] = @bitCast(@as(u32, @bitCast(buggy_frame[19])) + 4);
    const slice_res = sinebar.diff.compareSlices(f32, &ref_frame, &buggy_frame, .{ .ulp = .{ .max_ulps = 2 } });
    try std.testing.expect(!slice_res.passed);
    try std.testing.expectEqual(@as(?usize, 19), slice_res.mismatch_index);
    try std.testing.expectEqual(@as(u64, 4), slice_res.max_ulp_observed);

    // 4. Deterministic boundary case: alpha=1, intensity=2^-28.
    //    rasterizeTiled matches rasterizeFullFrame; naive `dst + a * (src - dst)`
    //    catastrophically cancels to 0.0 and is caught by DifferentialOracle.
    const boundary = RectOp{
        .x0 = 0,
        .y0 = 0,
        .x1 = 1,
        .y1 = 1,
        .alpha = 1.0,
        .intensity = std.math.ldexp(@as(f32, 1.0), -28),
    };
    const boundary_ok = F32Oracle.compareBatch(&.{boundary}, rasterizeFullFrame, rasterizeTiled, .{ .ulp = .{ .max_ulps = 2 } });
    try std.testing.expect(boundary_ok.passed);
    const boundary_bug = F32Oracle.compareBatch(&.{boundary}, rasterizeFullFrame, rasterizeNaiveCancel, .{ .ulp = .{ .max_ulps = 2 } });
    try std.testing.expect(!boundary_bug.passed);
}

test "out-of-process SBPP driver catches and shrinks crashes, watchdog hangs, startup errors, invariant fails, and digest mismatches" {
    const opts = @import("sbpp_worker_options");
    if (!opts.is_native_target) return;

    const Driver = sinebar.SbppDriver(WorkerAction);
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // Build a 24-step trace where step 7 arms the worker (val == 42) and step 19 triggers it.
    var trace_steps: [24]Driver.Step = undefined;
    for (&trace_steps, 0..) |*s, i| {
        s.* = .{ .action = .{ .accumulate = @intCast(i + 1) } };
    }
    trace_steps[7] = .{ .action = .{ .arm = 42 } };
    trace_steps[19] = .{ .action = .{ .trigger = 9 } };

    // 1. Catches and shrinks a child crash (works identically in Debug, ReleaseSafe, and ReleaseFast).
    {
        const crash_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=crash-on-trigger" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        var crash_res = try Driver.runTrace(io, allocator, &trace_steps, crash_cfg, false);
        defer crash_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.crash, crash_res.status);
        try std.testing.expectEqual(@as(?usize, 19), crash_res.failed_step_index);
        try std.testing.expect(crash_res.ack_received);

        var shrunk = try Driver.shrinkChildFailure(
            io,
            allocator,
            &trace_steps,
            crash_res.signature(),
            crash_cfg,
            .{ .max_evals = 256 },
        );
        defer shrunk.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), shrunk.shrunk_len);
        try std.testing.expectEqual(sinebar.FailureKind.crash, shrunk.signature.failure_kind);
        try std.testing.expectEqual(WorkerAction{ .arm = 42 }, shrunk.steps[0].action);
        try std.testing.expectEqual(WorkerAction{ .trigger = 0 }, shrunk.steps[1].action);
    }

    // 2. Catches and shrinks a child hang/livelock via the per-step watchdog.
    {
        var short_hang_trace = [_]Driver.Step{
            .{ .action = .noop },
            .{ .action = .{ .arm = 42 } },
            .{ .action = .{ .accumulate = 7 } },
            .{ .action = .{ .trigger = 5 } },
            .{ .action = .noop },
        };
        const hang_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=hang-on-trigger" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 120,
        };
        var hang_res = try Driver.runTrace(io, allocator, &short_hang_trace, hang_cfg, false);
        defer hang_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.timeout, hang_res.status);
        try std.testing.expectEqual(@as(?usize, 3), hang_res.failed_step_index);
        try std.testing.expect(hang_res.ack_received);

        var shrunk_hang = try Driver.shrinkChildFailure(
            io,
            allocator,
            &short_hang_trace,
            hang_res.signature(),
            hang_cfg,
            .{ .max_evals = 64 },
        );
        defer shrunk_hang.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), shrunk_hang.shrunk_len);
        try std.testing.expectEqual(sinebar.FailureKind.timeout, shrunk_hang.signature.failure_kind);
        try std.testing.expectEqual(WorkerAction{ .arm = 42 }, shrunk_hang.steps[0].action);
        try std.testing.expectEqual(WorkerAction{ .trigger = 0 }, shrunk_hang.steps[1].action);
    }

    // 3. Distinguishes child startup_error (bad HELLO magic & schema mismatch) from runtime crashes.
    {
        const bad_hello_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=bad-hello" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        var bh_res = try Driver.runTrace(io, allocator, &trace_steps, bad_hello_cfg, false);
        defer bh_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.startup_error, bh_res.status);
        try std.testing.expectEqualStrings("bad_hello_magic", bh_res.error_detail);
        try std.testing.expectEqual(sinebar.FailureKind.startup_error, bh_res.signature().?.failure_kind);

        const bad_schema_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=bad-schema" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        var bs_res = try Driver.runTrace(io, allocator, &trace_steps, bad_schema_cfg, false);
        defer bs_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.startup_error, bs_res.status);
        try std.testing.expectEqualStrings("schema_hash_mismatch", bs_res.error_detail);
        try std.testing.expect(!bh_res.signature().?.eql(bs_res.signature().?));
    }

    // 4. Catches and shrinks two child binaries that both exit 0 while emitting different STEP_RESULT digests.
    {
        const ref_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=healthy" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        const cand_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=divergent-digest" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };

        var diff_res = try Driver.compareChildren(io, allocator, &trace_steps, ref_cfg, cand_cfg);
        defer diff_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppDiffStatus.digest_mismatch, diff_res.status);
        try std.testing.expectEqual(@as(?usize, 19), diff_res.failed_step_index);
        try std.testing.expect(diff_res.ref_result.status == .passed);
        try std.testing.expect(diff_res.cand_result.status == .passed);
        try std.testing.expect(diff_res.ref_digest.?.observable_digest != diff_res.cand_digest.?.observable_digest);

        var shrunk_diff = try Driver.shrinkCrossBinaryFailure(
            io,
            allocator,
            &trace_steps,
            diff_res.signature(),
            ref_cfg,
            cand_cfg,
            .{ .max_evals = 256 },
        );
        defer shrunk_diff.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), shrunk_diff.shrunk_len);
        try std.testing.expectEqual(sinebar.FailureKind.digest_mismatch, shrunk_diff.signature.failure_kind);
    }

    // 5. Catches child-reported invariant_fail in STEP_RESULT.
    {
        const inv_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=invariant-fail" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        var inv_res = try Driver.runTrace(io, allocator, &trace_steps, inv_cfg, false);
        defer inv_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.invariant_fail, inv_res.status);
        try std.testing.expectEqual(@as(?usize, 19), inv_res.failed_step_index);
        try std.testing.expect(inv_res.ack_received);
        try std.testing.expectEqual(sinebar.FailureKind.invariant_violation, inv_res.signature().?.failure_kind);
    }

    // 6. Catches outcome_mismatch, startup_timeout, shutdown_timeout, and nonzero_exit_on_shutdown.
    {
        const ref_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=healthy" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        const out_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=divergent-outcome" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        var om_res = try Driver.compareChildren(io, allocator, &trace_steps, ref_cfg, out_cfg);
        defer om_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppDiffStatus.outcome_mismatch, om_res.status);
        try std.testing.expectEqual(@as(?usize, 19), om_res.failed_step_index);
        try std.testing.expectEqualStrings("ok", om_res.signature().?.expected_error_code);
        try std.testing.expectEqualStrings("expected_err", om_res.signature().?.error_code);

        const st_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=startup-hang" },
            .startup_timeout_ms = 100,
            .step_timeout_ms = 5_000,
        };
        var st_res = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, st_cfg, false);
        defer st_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.startup_error, st_res.status);
        try std.testing.expectEqualStrings("startup_timeout", st_res.error_detail);

        const sh_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=shutdown-hang" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 100,
        };
        var sh_res = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, sh_cfg, false);
        defer sh_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.timeout, sh_res.status);
        try std.testing.expectEqualStrings("shutdown_timeout", sh_res.error_detail);

        const nz_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=shutdown-nonzero" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 5_000,
        };
        var nz_res = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, nz_cfg, false);
        defer nz_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.crash, nz_res.status);
        try std.testing.expectEqualStrings("nonzero_exit_on_shutdown", nz_res.error_detail);
        try std.testing.expectEqualStrings("sbpp_shutdown_crash", nz_res.signature().?.failed_invariant_id);

        // Empty-trace shutdown failures report null failed_step_index and ack_received = false.
        var empty_nz = try Driver.runTrace(io, allocator, &.{}, nz_cfg, false);
        defer empty_nz.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.crash, empty_nz.status);
        try std.testing.expectEqual(@as(?usize, null), empty_nz.failed_step_index);
        try std.testing.expect(!empty_nz.ack_received);
        try std.testing.expectEqualStrings("nonzero_exit_on_shutdown", empty_nz.error_detail);

        var empty_sh = try Driver.runTrace(io, allocator, &.{}, sh_cfg, false);
        defer empty_sh.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.timeout, empty_sh.status);
        try std.testing.expectEqual(@as(?usize, null), empty_sh.failed_step_index);
        try std.testing.expect(!empty_sh.ack_received);
        try std.testing.expectEqualStrings("shutdown_timeout", empty_sh.error_detail);

        // Worker closes stdout early and then hangs during teardown -> bounded shutdown_timeout.
        const close_hang_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=close-stdout-then-hang" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 120,
        };
        var ch_res = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, close_hang_cfg, false);
        defer ch_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.timeout, ch_res.status);
        try std.testing.expectEqualStrings("shutdown_timeout", ch_res.error_detail);

        // Worker spawns a helper inheriting stdout and hangs -> parent pipe read times out
        // on deadline without waiting for the inherited helper to exit.
        const gc_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=grandchild-hold-stdout" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 120,
        };
        const gc_trace = [_]Driver.Step{
            .{ .action = .{ .arm = 42 } },
            .{ .action = .{ .trigger = 1 } },
        };
        const t0 = std.Io.Clock.awake.now(io);
        var gc_res = try Driver.runTrace(io, allocator, &gc_trace, gc_cfg, false);
        const elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - t0.nanoseconds;
        defer gc_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.timeout, gc_res.status);
        try std.testing.expectEqual(@as(?usize, 1), gc_res.failed_step_index);
        try std.testing.expect(gc_res.ack_received);
        try std.testing.expectEqualStrings("step_timeout", gc_res.error_detail);
        try std.testing.expect(elapsed_ns < 1_500 * std.time.ns_per_ms);

        // Clean exit (0) before ACK_START or STEP_RESULT is classified as protocol_error, not crash.
        const eof_ack_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=exit-before-ack" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 500,
        };
        var eof_ack_res = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, eof_ack_cfg, false);
        defer eof_ack_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.protocol_error, eof_ack_res.status);
        try std.testing.expect(!eof_ack_res.ack_received);

        const eof_res_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=exit-before-result" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 500,
        };
        var eof_res_out = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, eof_res_cfg, false);
        defer eof_res_out.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.protocol_error, eof_res_out.status);
        try std.testing.expect(eof_res_out.ack_received);
        try std.testing.expectEqualStrings("unexpected_eof_before_result", eof_res_out.error_detail);

        // Nonzero exit 256 on Windows (low byte 0) must still fail as crash with full exit code preserved.
        const exit256_cfg: sinebar.SbppChildConfig = .{
            .argv = &.{ opts.worker_exe_path, "--mode=shutdown-exit-256" },
            .startup_timeout_ms = 5_000,
            .step_timeout_ms = 500,
        };
        var exit256_res = try Driver.runTrace(io, allocator, &.{.{ .action = .noop }}, exit256_cfg, false);
        defer exit256_res.deinit(allocator);
        try std.testing.expectEqual(sinebar.SbppRunStatus.crash, exit256_res.status);
        try std.testing.expectEqualStrings("nonzero_exit_on_shutdown", exit256_res.error_detail);
        if (@import("builtin").os.tag == .windows) {
            try std.testing.expectEqual(@as(std.process.Child.Term, .{ .unknown = 256 }), exit256_res.term.?);
            try std.testing.expectEqualStrings("exit_nonzero_wide", exit256_res.signature().?.error_code);
        }
    }
}
