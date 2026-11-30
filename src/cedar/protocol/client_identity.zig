//! What the client reports about itself to the server.
//!
//! The SoftEther server shows these values in its session window ("Client ...
//! (Reported)" fields). The Android host fills them via
//! `softether_set_client_identity()`; the local socket address is captured by
//! the TLS layer right after connect.

/// Local IPv4 address of the socket that talks to the server, network byte order.
pub var local_ipv4: u32 = 0;
/// Local TCP port of that socket, host byte order.
pub var local_port: u16 = 0;

var hostname_buf: [64]u8 = undefined;
var hostname_len: usize = 0;

var os_name_buf: [32]u8 = undefined;
var os_name_len: usize = 0;

var os_ver_buf: [64]u8 = undefined;
var os_ver_len: usize = 0;

fn copyInto(dst: []u8, src: []const u8) usize {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return n;
}

pub fn setHostname(s: []const u8) void {
    hostname_len = copyInto(&hostname_buf, s);
}

pub fn setOs(name: []const u8, version: []const u8) void {
    os_name_len = copyInto(&os_name_buf, name);
    os_ver_len = copyInto(&os_ver_buf, version);
}

pub fn hostname() ?[]const u8 {
    return if (hostname_len == 0) null else hostname_buf[0..hostname_len];
}

pub fn osName() ?[]const u8 {
    return if (os_name_len == 0) null else os_name_buf[0..os_name_len];
}

pub fn osVersion() ?[]const u8 {
    return if (os_ver_len == 0) null else os_ver_buf[0..os_ver_len];
}
