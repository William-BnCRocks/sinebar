const std = @import("std");
const sinebar = @import("sinebar");

const Action = union(enum) {
    add: u16,
    idle,
};

const Model = struct {
    pub const State = struct { total: u32 = 0 };

    pub fn init() State {
        return .{};
    }

    pub fn step(state: *State, action: Action) void {
        switch (action) {
            .add => |v| state.total += v,
            .idle => {},
        }
    }
};

const BuggySut = struct {
    total: u32 = 0,

    pub fn init() BuggySut {
        return .{};
    }

    pub fn step(self: *BuggySut, action: Action) void {
        switch (action) {
            .add => |v| self.total += v,
            .idle => {},
        }
        if (self.total >= 20) self.total += 1;
    }

    pub fn projectToModel(self: *const BuggySut) Model.State {
        return .{ .total = self.total };
    }
};

fn nextStep(_: void, prng: *std.Random.SplitMix64, _: usize) sinebar.TraceStep(Action) {
    const roll = prng.next();
    return .init(if (roll % 3 == 0) .idle else .{ .add = @intCast(roll % 9) });
}

pub fn main(init: std.process.Init) !void {
    var result = try sinebar.verifyHarness(Model, BuggySut, Model, BuggySut, Action, init.gpa, .{
        .name = "default_config_failure",
        .shadow_config = .{ .backing_allocator = init.gpa },
    }, {}, nextStep);
    defer result.deinit(init.gpa);
    result.expectSurvived() catch std.process.exit(3);
}
