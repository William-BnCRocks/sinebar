const std = @import("std");

pub const version = "0.0.0";
pub const sbtr_magic: [4]u8 = "SBTR".*;
pub const sbtr_format_version: u16 = 1;
pub const sbpp_magic: [4]u8 = "SBPP".*;
pub const sbpp_protocol_version: u16 = 1;

test "protocol constants" {
    try std.testing.expectEqualSlices(u8, "SBTR", &sbtr_magic);
    try std.testing.expectEqual(@as(u16, 1), sbtr_format_version);
    try std.testing.expectEqualSlices(u8, "SBPP", &sbpp_magic);
    try std.testing.expectEqual(@as(u16, 1), sbpp_protocol_version);
}

test {
    std.testing.refAllDecls(@This());
}
