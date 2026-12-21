const std = @import("std");
const builtin = @import("builtin");
const helper_options = @import("helper_options");

test "broken in Debug only" {
    try std.testing.expect(helper_options.helper_exe_path.len > 0);
    try std.testing.expect(builtin.mode != .debug);
}
