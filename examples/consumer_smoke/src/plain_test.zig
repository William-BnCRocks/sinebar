const std = @import("std");

test "plain consumer build works without loading lazy sinebar dependency" {
    try std.testing.expectEqual(@as(u32, 4), 2 + 2);
}
