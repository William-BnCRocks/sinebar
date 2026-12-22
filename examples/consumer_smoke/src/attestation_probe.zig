const std = @import("std");
const sinebar = @import("sinebar");
const impure_kernel = @import("impure_kernel");
const attestation = @import("freestanding_attestation");

test "a kernel that needs an operating system cannot be attested" {
    _ = try sinebar.verifyAttestedContract(impure_kernel, struct {}, attestation, std.testing.allocator, .{});
}
