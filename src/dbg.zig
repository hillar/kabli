const std = @import("std");
const policy = @import("policy.zig");
test "dbg" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: policy.PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "write_file", .decision = "ask" },
    } };
    var p = try policy.Policy.init(a, c, false);
    for ([_][]const u8{ "/repo/.gitignore", "/repo/src/main.rs", "/repo/.github/workflows/ci.yml", "/home/u/.kabli-backup/s.jsonl", "/home/u/other/s.jsonl" }) |ok| {
        const v = p.checkToolVerdict("write_file", "/repo", &.{ok});
        std.debug.print("PATH {s} -> {any} reason={any}\n", .{ ok, v.decision, v.reason });
    }
}
