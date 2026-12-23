const std = @import("std");
const sinebar = @import("sinebar");

const Account = struct {
    balance: i32 = 0,
    held: i32 = 0,

    fn deposit(self: *Account, amount: u8) void {
        self.balance += amount;
    }

    fn canHold(self: *const Account, amount: u8) bool {
        return self.balance >= amount;
    }

    fn hold(self: *Account, amount: u8) void {
        self.held += amount;
    }

    fn capture(self: *Account) void {
        self.balance -= self.held;
        self.held = 0;
    }

    fn neverOverdrawn(self: *const Account) bool {
        return self.balance >= 0;
    }

    fn isSmall(self: *const Account) bool {
        return self.balance < 100;
    }
};

const Action = union(enum) {
    deposit: u8,
    hold: u8,
    capture,
};

const AccountModel = sinebar.verify.model(.{
    .name = "account_holds",
    .State = Account,
    .Action = Action,
    .init = Account{},
    .actions = [_]Action{ .{ .deposit = 1 }, .{ .deposit = 5 }, .{ .hold = 1 }, .{ .hold = 5 }, .capture },
    .transitions = .{
        .deposit = Account.deposit,
        .hold = .{ .requires = Account.canHold, .apply = Account.hold },
        .capture = Account.capture,
    },
    .invariants = .{
        .never_overdrawn = Account.neverOverdrawn,
        .balance_is_small = Account.isSmall,
    },
});

pub fn main(init: std.process.Init) !void {
    var buffer: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const out = &stdout.interface;

    var searched = try sinebar.verify.verify(AccountModel, init.gpa, .{});
    defer searched.deinit(init.gpa);
    try searched.writeSummary(out);

    var walked = try sinebar.verify.verifyWalks(AccountModel, init.gpa, .{ .seed = 1 });
    defer walked.deinit(init.gpa);
    try walked.writeSummary(out);

    if (walked.counterexample) |*found| {
        try out.writeAll("sbtr_base64: ");
        try found.writeSbtrBase64(out);
        try out.writeByte('\n');
    }
    try out.flush();
}
