const std = @import("std");

pub fn clear(a: std.mem.Allocator, cfg: anytype) void {
    if (cfg.server_hostname) |old| a.free(old);
    if (cfg.ca_pem) |old| a.free(old);
    cfg.server_hostname = null;
    cfg.ca_pem = null;
    cfg.pinned_sha256 = null;
}

/// The FFI client owns both optional strings. Allocate before swapping so
/// invalid input and OOM leave the previous policy unchanged.
pub fn configure(a: std.mem.Allocator, cfg: anytype, host: []const u8, ca: []const u8, hex: []const u8) !void {
    if (host.len == 0 or (ca.len == 0) == (hex.len == 0)) return error.InvalidTrust;
    var pin: ?[32]u8 = null;
    if (hex.len != 0) {
        if (hex.len != 64) return error.InvalidTrust;
        var digest: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&digest, hex) catch return error.InvalidTrust;
        pin = digest;
    }
    const name = try a.dupe(u8, host);
    errdefer a.free(name);
    const pem = if (ca.len != 0) try a.dupe(u8, ca) else null;
    clear(a, cfg);
    cfg.server_hostname = name;
    cfg.ca_pem = pem;
    cfg.pinned_sha256 = pin;
    cfg.verify_certificate = true;
}

const Config = struct {
    ca_pem: ?[]const u8 = null,
    server_hostname: ?[]const u8 = null,
    pinned_sha256: ?[32]u8 = null,
    verify_certificate: bool = false,
};

test "checked trust owns copies and replaces CA, pin and hostname together" {
    const a = std.testing.allocator;
    var cfg: Config = .{};
    defer clear(a, &cfg);
    var ca = "bundle".*;
    try configure(a, &cfg, "one.test", &ca, "");
    ca[0] = 'x';
    try std.testing.expectEqualStrings("bundle", cfg.ca_pem.?);
    try configure(a, &cfg, "two.test", "", "ab" ** 32);
    try std.testing.expect(cfg.ca_pem == null and cfg.verify_certificate);
    try std.testing.expectEqual([_]u8{0xab} ** 32, cfg.pinned_sha256.?);
    try std.testing.expectError(error.InvalidTrust, configure(a, &cfg, "bad", "", ""));
    try std.testing.expectError(error.InvalidTrust, configure(a, &cfg, "bad", "", "gg" ** 32));
    try std.testing.expectEqualStrings("two.test", cfg.server_hostname.?);
    try configure(a, &cfg, "three.test", "bundle3", "");
    try std.testing.expect(cfg.pinned_sha256 == null);
}
