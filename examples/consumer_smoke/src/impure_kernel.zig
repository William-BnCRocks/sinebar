const builtin = @import("builtin");

pub const sinebar_contract = .{ .pure_freestanding = true };

comptime {
    if (builtin.os.tag == .freestanding) @compileError("impure_kernel cannot build without an operating system");
}
