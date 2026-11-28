//! Shared helpers for keeping private files out of a public Git history.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const cmd = @import("git/cmd.zig");
pub const hooks = @import("git/hooks.zig");
pub const Manifest = @import("git/Manifest.zig");
pub const Repo = @import("git/Repo.zig");
pub const sync = @import("git/sync.zig");

pub fn containsString(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

/// The list must be sorted in byte order, as `git ls-files` prints it.
pub fn containsSorted(list: []const []const u8, needle: []const u8) bool {
    return std.sort.binarySearch([]const u8, list, needle, struct {
        fn order(target: []const u8, item: []const u8) std.math.Order {
            return std.mem.order(u8, target, item);
        }
    }.order) != null;
}

/// Releases each owned string and then the list that holds them.
pub fn freeList(gpa: Allocator, list: []const []u8) void {
    for (list) |item| gpa.free(item);
    gpa.free(list);
}

test "containsSorted finds endpoints and misses gaps" {
    const testing = std.testing;
    const items = [_][]const u8{ "a.txt", "docs/guide.md", "z.txt" };
    try testing.expect(containsSorted(&items, "a.txt"));
    try testing.expect(containsSorted(&items, "docs/guide.md"));
    try testing.expect(containsSorted(&items, "z.txt"));
    try testing.expect(!containsSorted(&items, "0.txt"));
    try testing.expect(!containsSorted(&items, "b.txt"));
    try testing.expect(!containsSorted(&items, "zz.txt"));
    try testing.expect(!containsSorted(&.{}, "a.txt"));
}
