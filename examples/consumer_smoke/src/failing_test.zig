const std = @import("std");

test "fails so its output can be checked" {
    try std.testing.expectEqualStrings("wanted", "received");
}
