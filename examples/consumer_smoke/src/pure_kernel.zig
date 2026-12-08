//! Zero-coupling pure kernel used by consumer_smoke to prove that
//! `sinebar.addContractAudit` and `sinebar.verifyContract` work with
//! zero `@import("sinebar")` in production modules.

pub const sinebar_contract = .{
    .pure_freestanding = true,
    .zero_alloc_step = true,
    .deterministic_replay = true,
    .max_memory_bytes = 256,
};

pub const Counter = struct {
    acc: u64 = 0,

    pub fn init() Counter {
        return .{ .acc = 0 };
    }

    pub fn advance(self: *Counter, step_idx: usize) void {
        self.acc +%= @as(u64, step_idx) *% 17 +% 3;
    }
};

pub var abi_revision: u32 = 1;
