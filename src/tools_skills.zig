//! blurb: list_skills and read_skill.
//! tools_skills.zig — list_skills and
//! read_skill over the engine's skills list. list_skills needs no gate (no
//! file touched); read_skill gates its path like any file-tool read.

const std = @import("std");
const Allocator = std.mem.Allocator;
const engine = @import("engine.zig");
const wire = @import("wire.zig");
const skills_mod = @import("skills.zig");
const fs = @import("tools_fs.zig");
const agent = @import("agent.zig");

/// format_list (pure, testable).
pub fn formatList(a: Allocator, list: []const skills_mod.SkillMeta) ![]const u8 {
    if (list.len == 0) return "no skills installed";
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, "skills:\n");
    for (list) |sk| {
        try out.appendSlice(a, "- ");
        try out.appendSlice(a, sk.name);
        try out.appendSlice(a, " — ");
        try out.appendSlice(a, sk.desc);
        try out.append(a, '\n');
    }
    return out.toOwnedSlice(a);
}

/// cap_body — char cap with a marker, frontmatter stripped.
/// Char count, not bytes: the cap promises characters.
pub fn capBody(a: Allocator, text: []const u8, max_chars: usize) ![]const u8 {
    const body = skills_mod.stripFrontmatter(text);
    var count: usize = 0;
    var i: usize = 0;
    while (i < body.len) : (i += std.unicode.utf8ByteSequenceLength(body[i]) catch 1) {
        count += 1;
        if (count > max_chars) break;
    }
    if (count <= max_chars) return a.dupe(u8, body);
    // cut at the max_chars-th char boundary:
    var cut: usize = 0;
    var n: usize = 0;
    while (n < max_chars and cut < body.len) : (n += 1) {
        cut += std.unicode.utf8ByteSequenceLength(body[cut]) catch 1;
    }
    return a.print("{s}... [skill truncated]", .{body[0..cut]});
}

pub const ListSkills = struct {
    pub fn tool() engine.Tool {
        return .{ .ptr = undefined, .nameFn = n, .descriptionFn = d, .schemaFn = s, .runFn = r, .parallelSafeFn = isSafe };
    }
    fn isSafe(_: *anyopaque) bool {
        return true;
    }
    fn n(_: *anyopaque) []const u8 {
        return "list_skills";
    }
    fn d(_: *anyopaque) []const u8 {
        return "List available skill names and purposes.";
    }
    fn s(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{}}");
    }
    fn r(_: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        _ = args;
        const out = try formatList(alloc, eng.ctx.skills);
        // plain ok: the dispatcher's splice applies if the list
        // ever exceeds result_max_chars (list_skills has no own cap)
        return engine.ToolResult.okResult(out);
    }
};

pub const ReadSkill = struct {
    pub fn tool() engine.Tool {
        return .{ .ptr = undefined, .nameFn = n, .descriptionFn = d, .schemaFn = sc, .runFn = rn, .parallelSafeFn = isSafe };
    }
    fn isSafe(_: *anyopaque) bool {
        return true;
    }
    fn n(_: *anyopaque) []const u8 {
        return "read_skill";
    }
    fn d(_: *anyopaque) []const u8 {
        return "Load a skill body by name (see list_skills).";
    }
    fn sc(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"}},\"required\":[\"name\"]}");
    }
    fn rn(_: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
            return engine.ToolResult.errResult("read_skill: bad args");
        defer parsed.deinit();
        const name: []const u8 = if (parsed.value == .object) blk: {
            const v = parsed.value.object.get("name") orelse break :blk "";
            break :blk if (v == .string) v.string else "";
        } else "";
        var meta: ?skills_mod.SkillMeta = null;
        for (eng.ctx.skills) |sk| {
            if (std.mem.eql(u8, sk.name, name)) {
                meta = sk;
                break;
            }
        }
        const m = meta orelse return engine.ToolResult.errResult(try alloc.print("unknown skill `{s}` (see list_skills)", .{name}));
        const label = try alloc.print("read_skill {s}", .{name});
        if (try eng.gateTool(alloc, "read_skill", label, &.{m.path})) |blocked| return blocked;
        const r = fs.readNofollow(alloc, m.path, eng.ctx.tuning.read_max_file_bytes) catch |e|
            // the OS text rides in the message
            return engine.ToolResult.errResult(try alloc.print("read_skill {s}: {s}", .{ name, @import("tools_fs.zig").errnoText(e) }));
        if (r.over) return engine.ToolResult.errResult(try alloc.print(
            "read_skill {s}: the read hit the [tuning] read_max_file_bytes limit of {d} before it ended",
            .{ name, eng.ctx.tuning.read_max_file_bytes },
        ));
        const body = try capBody(alloc, r.bytes, eng.ctx.tuning.skill_max_chars);
        // self_capped: skill bodies are their own disclosure;
        // a second splice would hide the middle of a playbook.
        return engine.ToolResult.selfCappedOk(body);
    }
};

test "formatList: empty says so, entries render name — desc" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("no skills installed", try formatList(a, &.{}));
    const s1 = skills_mod.SkillMeta{ .name = @constCast("one"), .desc = @constCast("first"), .path = @constCast("/x/one/SKILL.md") };
    const out = try formatList(a, &.{s1});
    try std.testing.expect(std.mem.indexOf(u8, out, "- one — first") != null);
}

test "capBody: strips frontmatter, caps by chars with the marker" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = "---\nname: x\ndescription: d\n---\n0123456789abcdefghij\n";
    const small = try capBody(a, t, 5);
    try std.testing.expectEqualStrings("01234... [skill truncated]", small);
    const big = try capBody(a, t, 1000);
    try std.testing.expect(std.mem.startsWith(u8, big, "0123456789"));
}

test "read_skill: gate + caps over a real skill file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "SKILL.md", .data = "---\nname: demo-skill\ndescription: demo\ncase: one\n---\nbody line\n" });
    const sres = try skills_mod.loadSkills(a, &.{try tmp.dir.realPathFileAlloc(std.testing.io, ".", a)});
    switch (sres) {
        .err => return error.TestUnexpectedResult,
        .ok => |list| {
            var totals = wire.Totals{};
            var usage: ?wire.Usage = null;
            var eng = engine.Engine{ .alloc = a, .io = std.testing.io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = "/tmp", .skills = list } };
            const res = try ReadSkill.tool().run("{\"name\":\"demo-skill\"}", &eng, a);
            try std.testing.expect(res.ok);
            try std.testing.expect(std.mem.indexOf(u8, res.content, "body line") != null);
            try std.testing.expect(res.self_capped);
            const miss = try ReadSkill.tool().run("{\"name\":\"nope\"}", &eng, a);
            try std.testing.expect(!miss.ok);
            try std.testing.expect(std.mem.indexOf(u8, miss.content, "unknown skill") != null);
        },
    }
}
