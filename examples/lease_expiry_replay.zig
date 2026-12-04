const std = @import("std");
const sinebar = @import("sinebar");
const lease = @import("lease_expiry.zig");

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) {
        std.debug.print("usage: {s} <trace.sbtr> <expected_step_index>\n", .{if (args.len > 0) args[0] else "lease_expiry_replay"});
        return error.InvalidArguments;
    }

    const trace_path = args[1];
    const expected_step = try std.fmt.parseUnsigned(usize, args[2], 10);

    const sbtr_bytes = try std.Io.Dir.cwd().readFileAlloc(
        init.io,
        trace_path,
        init.gpa,
        .limited(1024 * 1024),
    );
    defer init.gpa.free(sbtr_bytes);

    const decoded_steps = try sinebar.trace.decodeTrace(lease.LeaseAction, init.gpa, sbtr_bytes);
    defer init.gpa.free(decoded_steps);

    const SafetyModel = lease.LeaseModel(.seeded_safety_violation);
    const replay = sinebar.bfs.replayTrace(SafetyModel, lease.LeaseAction, decoded_steps, .{});
    if (replay.status != .safety_violation) {
        std.debug.print("expected safety_violation, got {s}\n", .{@tagName(replay.status)});
        return error.UnexpectedReplayStatus;
    }
    const inv_name = replay.failed_invariant orelse return error.MissingFailedInvariant;
    if (!std.mem.eql(u8, inv_name, "inv_single_lease_owner")) {
        std.debug.print("expected inv_single_lease_owner, got {s}\n", .{inv_name});
        return error.UnexpectedInvariant;
    }
    if (replay.failed_step_index != expected_step) {
        std.debug.print("expected failed_step_index={d}, got {?d}\n", .{ expected_step, replay.failed_step_index });
        return error.UnexpectedStepIndex;
    }

    // Replay both fault_plan and action against the concrete LeaseCoordinator SUT,
    // verifying every action is accepted and the first concrete invariant violation
    // occurs at expected_step.
    var sim_env = sinebar.Env.init(.{
        .backing_allocator = init.gpa,
        .initial_mono_ns = 0,
        .initial_wall_ns = 1_000,
    });
    var sut = lease.LeaseCoordinator.init(.seeded_safety_violation);
    var first_concrete_fail_step: ?usize = null;
    var first_concrete_fail_inv: ?[]const u8 = null;

    for (decoded_steps, 0..) |step_entry, idx| {
        sim_env.beginStep(step_entry.fault_plan);
        defer _ = sim_env.endStep();

        if (!sut.step(&sim_env, step_entry.action)) {
            std.debug.print("concrete LeaseCoordinator rejected action at step {d}\n", .{idx});
            return error.ConcreteStepRejected;
        }
        const projected = sut.projectToModel(sim_env.clock);
        if (first_concrete_fail_step == null) {
            if (sinebar.bfs.checkStateInvariants(SafetyModel, &projected)) |failed_inv| {
                first_concrete_fail_step = idx;
                first_concrete_fail_inv = failed_inv;
            }
        }
    }

    if (first_concrete_fail_step != expected_step) {
        std.debug.print(
            "expected concrete first violation at step {d}, got {?d}\n",
            .{ expected_step, first_concrete_fail_step },
        );
        return error.UnexpectedConcreteStepIndex;
    }
    if (first_concrete_fail_inv == null or !std.mem.eql(u8, first_concrete_fail_inv.?, "inv_single_lease_owner")) {
        std.debug.print(
            "expected concrete first violation inv_single_lease_owner, got {?s}\n",
            .{first_concrete_fail_inv},
        );
        return error.UnexpectedConcreteInvariant;
    }

    const final_projected = sut.projectToModel(sim_env.clock);
    if (SafetyModel.inv_single_lease_owner(&final_projected)) {
        std.debug.print("final concrete state unexpectedly satisfied inv_single_lease_owner\n", .{});
        return error.ExpectedConcreteViolation;
    }
}
