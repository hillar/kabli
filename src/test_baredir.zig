const std = @import("std");
const testing = std.testing;
const policy = @import("policy.zig");
const Policy = policy.Policy;

test "bare-dir path is denied by the RULE, not just by exec default" {
    // The workspace root here is `/tmp`, never `/root`: `/root` is host-special
    // — absent on macOS (a real home lives at `/var/root`), present-but-`0700`
    // on Linux — so on the CI runner an unprivileged process cannot even traverse
    // into it and the symlink trap fails CLOSED (realPath -> EACCES), denying for
    // `.oom_deny` before the rule loop ever runs. `/tmp` is traversable on both
    // OSes, so the gate reaches the lexical rule path this test is actually about.
    // A deny glob written as `/tmp/v12-spec/*` must also deny the bare
    // directory `/tmp/v12-spec` itself, for the tool the rule names: a
    // grep that names the directory walks every file inside it. The
    // subtree-prefix hit (underGlobDirPrefix) is what covers the bare dir;
    // exec's unmatched default would deny it anyway, so this test asserts
    // the REASON is rule_deny — otherwise removing the prefix hit would
    // leave the test green for the wrong reason.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: policy.PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "grep", .path = "/tmp/v12-spec/*", .decision = "deny" },
    } };
    var pol = try Policy.init(a, cfg, false);
    _ = pol.forExec(true);
    const file = pol.checkToolVerdict("grep", "/tmp", &.{"/tmp/v12-spec/TASK.md"});
    const dir = pol.checkToolVerdict("grep", "/tmp", &.{"/tmp/v12-spec"});
    try testing.expectEqual(policy.Decision.deny, file.decision);
    try testing.expectEqual(policy.Decision.deny, dir.decision);
    // both denied by the matched deny rule, named at the site
    try testing.expect(dir.reason != null and dir.reason.? == .rule_deny);
    try testing.expect(file.reason != null and file.reason.? == .rule_deny);
}

test "a tool-scoped deny rule does not cover a different tool (scope, not glob)" {
    // The rule above names grep. Another file tool that reads the same bare
    // dir is NOT covered by it — in a non-exec posture it falls to the ask
    // / yolo default (exec masks nothing here because this test is not exec).
    // This is a documented boundary: "deny /dir/*" is tool-scoped, not a
    // global path ban. A blanket path deny would be a separate behavior.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: policy.PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "grep", .path = "/tmp/v12-spec/*", .decision = "deny" },
    } };
    var pol = try Policy.init(a, cfg, false);
    // NOT exec, not yolo: unmatched file tool asks
    const rf = pol.checkToolVerdict("read_file", "/tmp", &.{"/tmp/v12-spec/TASK.md"});
    try testing.expectEqual(policy.Decision.ask, rf.decision);
}
