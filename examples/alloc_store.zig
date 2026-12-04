const std = @import("std");
const sinebar = @import("sinebar");

/// Generic allocator-backed key-value store with a bounded byte budget and
/// transactional `put` rollback under multi-allocation OOMs.
pub const BoundedKvStore = struct {
    pub const Entry = struct {
        key: []u8,
        value: []u8,
    };

    allocator: std.mem.Allocator,
    entries: std.ArrayListUnmanaged(Entry) = .empty,
    live_payload_bytes: usize = 0,
    max_payload_bytes: usize,
    oom_rollbacks: usize = 0,

    pub fn init(allocator: std.mem.Allocator, max_payload_bytes: usize) BoundedKvStore {
        return .{
            .allocator = allocator,
            .max_payload_bytes = max_payload_bytes,
        };
    }

    pub fn deinit(self: *BoundedKvStore) void {
        for (self.entries.items) |entry| {
            self.allocator.free(entry.key);
            self.allocator.free(entry.value);
        }
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    /// Inserts or replaces `key -> value` atomically. Performs up to 3 allocations
    /// (backing slice growth, cloned key, cloned value); if any allocation fails,
    /// frees partial allocations and leaves existing entries and byte accounting intact.
    pub fn put(self: *BoundedKvStore, key: []const u8, value: []const u8) !void {
        const entry_bytes = std.math.add(usize, key.len, value.len) catch return error.PayloadTooLarge;
        if (entry_bytes > self.max_payload_bytes) return error.PayloadTooLarge;

        if (self.findIndex(key)) |idx| {
            const old = self.entries.items[idx];
            const old_bytes = old.key.len + old.value.len;
            const base_bytes = self.live_payload_bytes - old_bytes;
            if (entry_bytes > self.max_payload_bytes - base_bytes) {
                return error.BudgetExceeded;
            }

            const new_val = self.allocator.dupe(u8, value) catch |err| {
                self.oom_rollbacks += 1;
                return err;
            };
            self.allocator.free(old.value);
            self.entries.items[idx].value = new_val;
            self.live_payload_bytes = base_bytes + entry_bytes;
            return;
        }

        if (entry_bytes > self.max_payload_bytes - self.live_payload_bytes) {
            return error.BudgetExceeded;
        }

        self.entries.ensureUnusedCapacity(self.allocator, 1) catch |err| {
            self.oom_rollbacks += 1;
            return err;
        };

        const key_copy = self.allocator.dupe(u8, key) catch |err| {
            self.oom_rollbacks += 1;
            return err;
        };
        errdefer self.allocator.free(key_copy);

        const val_copy = self.allocator.dupe(u8, value) catch |err| {
            self.oom_rollbacks += 1;
            return err;
        };

        self.entries.appendAssumeCapacity(.{
            .key = key_copy,
            .value = val_copy,
        });
        self.live_payload_bytes += entry_bytes;
    }

    pub fn get(self: BoundedKvStore, key: []const u8) ?[]const u8 {
        const idx = self.findIndex(key) orelse return null;
        return self.entries.items[idx].value;
    }

    pub fn remove(self: *BoundedKvStore, key: []const u8) bool {
        const idx = self.findIndex(key) orelse return false;
        const removed = self.entries.orderedRemove(idx);
        self.live_payload_bytes -= removed.key.len + removed.value.len;
        self.allocator.free(removed.key);
        self.allocator.free(removed.value);
        return true;
    }

    pub fn verifyInvariant(self: BoundedKvStore) !void {
        var sum: usize = 0;
        for (self.entries.items) |entry| {
            sum += entry.key.len + entry.value.len;
        }
        try std.testing.expectEqual(sum, self.live_payload_bytes);
        try std.testing.expect(self.live_payload_bytes <= self.max_payload_bytes);
    }

    fn findIndex(self: BoundedKvStore, key: []const u8) ?usize {
        for (self.entries.items, 0..) |entry, i| {
            if (std.mem.eql(u8, entry.key, key)) return i;
        }
        return null;
    }
};

fn checkStoreWorkload(allocator: std.mem.Allocator) !void {
    var store = BoundedKvStore.init(allocator, 256);
    defer store.deinit();

    try store.put("alpha", "one");
    try store.verifyInvariant();

    try store.put("beta", "two-hundred");
    try store.verifyInvariant();

    // Replace existing key
    try store.put("alpha", "updated-alpha-payload");
    try store.verifyInvariant();

    try std.testing.expectEqualStrings("updated-alpha-payload", store.get("alpha").?);
    try std.testing.expect(store.remove("beta"));
    try store.verifyInvariant();
}

test "alloc_store passes std.testing.checkAllAllocationFailures" {
    try sinebar.env.checkAllAllocationFailures(
        std.testing.allocator,
        checkStoreWorkload,
        .{},
    );
}

test "alloc_store step-scoped OOM preserves pre-step state and odometer counts" {
    var env = sinebar.Env.init(.{
        .seed = 0x4110_c570_7e00_0001,
        .backing_allocator = std.testing.allocator,
    });

    var store = BoundedKvStore.init(env.allocator(), 128);
    defer store.deinit();

    // Step 0: clean insert
    env.beginStep(.none);
    try store.put("k1", "v1");
    const odo0 = env.endStep();
    try std.testing.expect(odo0.alloc_ops >= 3);
    try store.verifyInvariant();

    // Step 1: fail on the 2nd allocation inside put("k2", "v2")
    env.beginStep(sinebar.env.StepFaultPlan.withOom(1));
    try std.testing.expectError(error.OutOfMemory, store.put("k2", "v2"));
    const odo1 = env.endStep();
    try std.testing.expect(odo1.reachedAlloc(1));
    try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
    try std.testing.expectEqualStrings("v1", store.get("k1").?);
    try std.testing.expect(store.get("k2") == null);
    try store.verifyInvariant();

    // Step 2: subsequent step succeeds cleanly once OOM is disarmed
    env.beginStep(.none);
    try store.put("k2", "v2");
    _ = env.endStep();
    try std.testing.expectEqualStrings("v2", store.get("k2").?);
    try store.verifyInvariant();
}
