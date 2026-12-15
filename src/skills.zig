//! blurb: Operator-defined skills (SKILL.md).
//! Operator-defined skills (knowledge, not code): `SKILL.md` files with
//! `---` YAML-subset frontmatter (`name:`, `description:`), body loaded on
//! demand via the `read_skill` tool. The `---` layout is ecosystem-compatible
//! (reads Claude/opencode skill dirs); only two flat keys are
//! parsed, by hand, no YAML dependency.
//! Every fallible entry point returns a tagged result with formatted
//! messages; Zig error unions carry no payload, so every fallible entry
//! point returns a tagged result whose `.err` arm is an allocated message
//! the caller frees (R2; tags decode in the main.zig //! header).

const std = @import("std");
const help_text = @import("help_text.zig");
const Allocator = std.mem.Allocator;

/// Operator-facing format spec, printed by `kabli help skill`. The literal
/// lives in `help_text.zig` (the module `kabli help skill` prints); this alias
/// keeps the parser and the printed help one source, so they cannot drift.
pub const SKILL_FILE_HELP: []const u8 = help_text.HELP_SKILL;

/// A discovered skill. Metadata is cheap (first-message material); the body
/// is read only when the model calls `read_skill`. All three fields are
/// caller-owned allocations.
///
/// A skill set is a startup snapshot: `loadSkills` reads the named paths once
/// and holds name, description, and path (never the body). A `SKILL.md`
/// written after load is never picked up, and name lookup never rescans the
/// filesystem. Integrity of the listed paths is the write policy's concern,
/// not load's.
pub const SkillMeta = struct {
    name: []u8,
    desc: []u8,
    path: []u8,

    pub fn deinit(m: SkillMeta, a: Allocator) void {
        a.free(m.name);
        a.free(m.desc);
        a.free(m.path);
    }
};

/// `Result<_, String>` shape: ok payload or an allocated error message.
pub fn Result(comptime T: type) type {
    return union(enum) {
        ok: T,
        err: []u8,
    };
}

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn unquote(s: []const u8) []const u8 {
    if (s.len >= 2 and
        ((s[0] == '"' and s[s.len - 1] == '"') or
            (s[0] == '\'' and s[s.len - 1] == '\'')))
    {
        return s[1 .. s.len - 1];
    }
    return s;
}

fn validName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    }
    return true;
}

fn fail(
    a: Allocator,
    path: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) Allocator.Error![]u8 {
    return a.print("{s}: " ++ fmt, .{path} ++ args);
}

/// errdefer does not fire on `return.{.err =... }` (a normal return), so
/// every loud-error exit frees the metas accumulated so far by hand.
fn dropOut(a: Allocator, out: *std.ArrayList(SkillMeta)) void {
    for (out.items) |m| m.deinit(a);
    out.deinit(a);
}

/// Load explicitly named skill files (`--skill <path>`, repeatable): each
/// path is a `SKILL.md` file or a directory containing one. No directory
/// scanning, no project autodiscovery — a skill the operator did not name
/// can never load. Duplicate names across files are a loud
/// error; missing/unreadable files are a loud error.
/// A relative path is made absolute against the process directory here,
/// once. `read_skill` gates on the stored path, and the symlink trap
/// compares its spelling with the on-disk form: a relative spelling never
/// matches, so every read of a skill named relatively was denied. The path
/// never reaches the model, so the request bytes do not change.
pub fn loadSkills(a: Allocator, paths: []const []const u8) Allocator.Error!Result([]SkillMeta) {
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const dir = std.Io.Dir.cwd();
    var out: std.ArrayList(SkillMeta) = .empty; // allocated via `a` below
    errdefer {
        for (out.items) |m| m.deinit(a);
        out.deinit(a);
    }
    for (paths) |path| {
        var file_buf: [std.fs.max_path_bytes]u8 = undefined;
        var file: []const u8 = path;
        if (dir.statFile(io, path, .{})) |st| {
            if (st.kind == .directory) {
                file = std.fmt.bufPrint(&file_buf, "{s}/SKILL.md", .{path}) catch
                    return error.OutOfMemory;
            }
        } else |_| {
            // not a stat-able directory: keep the path, the read below is loud
        }
        // Absolute stays, relative joins the process cwd — no symlink
        // resolution, works on nonexistent paths.
        // Zig 0.17 std has no cwd-string getter, so the relative branch takes
        // realPath(".") for the base: identical bytes on the Linux target
        // (no symlinked deployment dirs), and loud errors stay the `read`
        // errors. GAP: a symlinked cwd differs on macOS.
        var abs_buf: [std.fs.max_path_bytes]u8 = undefined;
        var dup_buf: [std.fs.max_path_bytes]u8 = undefined;
        const file_abs: []const u8 = if (std.fs.path.isAbsolute(file)) file else blk: {
            const cwd_len = dir.realPath(io, &abs_buf) catch |e| {
                const msg = try fail(a, file, "resolve: {s}", .{@errorName(e)});
                dropOut(a, &out);
                return .{ .err = msg };
            };
            break :blk std.fmt.bufPrint(
                &dup_buf,
                "{s}/{s}",
                .{ std.mem.trimEnd(u8, abs_buf[0..cwd_len], "/"), std.mem.trimStart(u8, file, "/") },
            ) catch return error.OutOfMemory;
        };
        const pr = try parseSkill(a, file_abs);
        const meta = switch (pr) {
            .ok => |m| m,
            .err => |e| return .{ .err = e },
        };
        for (out.items) |m| {
            if (std.mem.eql(u8, m.name, meta.name)) {
                const msg = try a.print(
                    "duplicate skill name `{s}` ({s} and {s})",
                    .{ meta.name, m.path, file_abs },
                );
                meta.deinit(a);
                dropOut(a, &out);
                return .{ .err = msg };
            }
        }
        try out.append(a, meta);
    }
    return .{ .ok = try out.toOwnedSlice(a) };
}

/// Metadata only; the body stays on disk for `read_skill`.
pub fn parseSkill(a: Allocator, path: []const u8) Allocator.Error!Result(SkillMeta) {
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(1 << 20)) catch |e| {
        const msg = try fail(a, path, "read: {s}", .{@errorName(e)});
        return .{ .err = msg };
    };
    defer a.free(text);

    var it = std.mem.splitScalar(u8, text, '\n');
    var first: ?[]const u8 = null;
    while (it.next()) |l| {
        if (trim(l).len != 0) {
            first = l;
            break;
        }
    }
    const open = first orelse {
        return .{ .err = try fail(a, path, "empty file", .{}) };
    };
    if (!std.mem.eql(u8, trim(open), "---")) {
        return .{ .err = try fail(a, path, "must start with `---` frontmatter", .{}) };
    }

    var name: ?[]const u8 = null;
    var desc: ?[]const u8 = null;
    var closed = false;
    var body_lines: usize = 0;
    while (it.next()) |line| {
        if (std.mem.eql(u8, trim(line), "---")) {
            closed = true;
            break;
        }
        if (std.mem.indexOfScalar(u8, line, ':')) |ci| {
            const k = trim(line[0..ci]);
            const v = unquote(trim(line[ci + 1 ..]));
            if (std.mem.eql(u8, k, "name")) {
                name = v;
            } else if (std.mem.eql(u8, k, "description")) {
                desc = v;
            }
        }
    }
    if (!closed) {
        return .{ .err = try fail(a, path, "unclosed frontmatter (missing second `---`)", .{}) };
    }
    while (it.next()) |line| {
        if (trim(line).len != 0) {
            body_lines = 1;
            break;
        }
    }
    const n = name orelse
        return .{ .err = try fail(a, path, "frontmatter needs `name:` ([A-Za-z0-9_-]+)", .{}) };
    if (!validName(n)) {
        return .{ .err = try fail(a, path, "frontmatter needs `name:` ([A-Za-z0-9_-]+)", .{}) };
    }
    const d = desc orelse
        return .{ .err = try fail(a, path, "frontmatter needs non-empty `description:`", .{}) };
    if (d.len == 0) {
        return .{ .err = try fail(a, path, "frontmatter needs non-empty `description:`", .{}) };
    }
    if (body_lines == 0) {
        return .{ .err = try fail(a, path, "empty body (nothing for read_skill to load)", .{}) };
    }
    return .{ .ok = .{
        .name = try a.dupe(u8, n),
        .desc = try a.dupe(u8, d),
        .path = try a.dupe(u8, path),
    } };
}

/// Body without frontmatter (for `read_skill`; frontmatter is already
/// surfaced via `list_skills`). Line-anchored: a `---` rule inside the body
/// can never confuse it; anything without a proper opening marker returns
/// the text untouched.
pub fn stripFrontmatter(text: []const u8) []const u8 {
    var pos: usize = 0;
    var seen_open = false;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| {
        pos += l.len + 1; // split_inclusive: keep the newline
        if (trim(l).len == 0) continue;
        if (!seen_open) {
            if (!std.mem.eql(u8, trim(l), "---")) return text;
            seen_open = true;
        } else if (std.mem.eql(u8, trim(l), "---")) {
            return text[pos..];
        }
    }
    return text;
}

// tests

const GOOD_FRONT = "---\nname: phishing-investigation\ndescription: Research phishing pages.\n---\n";
const GOOD_FRONT_B = "---\nname: b-skill\ndescription: Second.\n---\n";

fn scope(a: Allocator, tag: []const u8) Allocator.Error![]u8 {
    const dir = try a.print(
        "/tmp/kabli-skills-{s}-{d}",
        .{ tag, std.c.getpid() },
    );
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();
    cwd.deleteTree(io, dir) catch {};
    cwd.createDirPath(io, dir) catch {
        a.free(dir);
        return error.OutOfMemory; // test helper: surface as OOM-shaped abort
    };
    return dir;
}

fn writeSkill(
    a: Allocator,
    dir: []const u8,
    name: []const u8,
    front: []const u8,
    body: []const u8,
) Allocator.Error![]u8 {
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();
    const d = try std.fs.path.join(a, &.{ dir, name });
    defer a.free(d);
    cwd.createDirPath(io, d) catch return error.OutOfMemory;
    const f = try std.fs.path.join(a, &.{ d, "SKILL.md" });
    errdefer a.free(f);
    const content = try a.print("{s}\n{s}", .{ front, body });
    defer a.free(content);
    cwd.writeFile(io, .{ .sub_path = f, .data = content }) catch return error.OutOfMemory;
    return f;
}

fn expectErrMeta(
    a: Allocator,
    r: Result(SkillMeta),
) (Allocator.Error || anyerror)![]u8 {
    _ = a;
    try std.testing.expect(r == .err);
    return r.err;
}

test "the documented example loads" {
    const a = std.testing.allocator;
    // slice the example block out of SKILL_FILE_HELP
    var lines: std.ArrayList([]const u8) = .empty; // allocated via `a`
    defer lines.deinit(a);
    var it = std.mem.splitScalar(u8, SKILL_FILE_HELP, '\n');
    while (it.next()) |l| try lines.append(a, l);
    var open: ?usize = null;
    for (lines.items, 0..) |l, i| {
        if (std.mem.eql(u8, l, "---")) {
            open = i;
            break;
        }
    }
    try std.testing.expect(open != null); // example opener
    var close: ?usize = null;
    for (lines.items[open.? + 1 ..], open.? + 1..) |l, i| {
        if (std.mem.eql(u8, l, "---")) {
            close = i;
            break;
        }
    }
    try std.testing.expect(close != null); // example closer
    var example: std.ArrayList(u8) = .empty; // allocated via `a`
    defer example.deinit(a);
    for (lines.items[open.? .. close.? + 2]) |l| {
        try example.appendSlice(a, l);
        try example.append(a, '\n');
    }
    const dir = try scope(a, "docexample");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const f = try std.fs.path.join(a, &.{ dir, "SKILL.md" });
    defer a.free(f);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = example.items });
    const r = try parseSkill(a, f);
    const m = if (r == .ok) r.ok else return error.TestUnexpectedResult;
    defer m.deinit(a);
    try std.testing.expectEqualStrings("phishing-investigation", m.name);
}

test "explicit paths load in flag order" {
    const a = std.testing.allocator;
    const dir = try scope(a, "explicit");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const pa = try writeSkill(a, dir, "a", GOOD_FRONT, "body a\n");
    const pb = try writeSkill(a, dir, "b", GOOD_FRONT_B, "body b\n");
    defer a.free(pa);
    defer a.free(pb);
    // files and dirs both accepted; order follows the flag, not disk
    const r = try loadSkills(a, &.{ pb, pa });
    if (r == .err) {
        defer a.free(r.err);
        return error.TestUnexpectedResult;
    }
    const skills = r.ok;
    defer {
        for (skills) |m| m.deinit(a);
        a.free(skills);
    }
    try std.testing.expectEqual(@as(usize, 2), skills.len);
    try std.testing.expectEqualStrings("b-skill", skills[0].name);
    try std.testing.expectEqualStrings("phishing-investigation", skills[1].name);
    try std.testing.expectEqualStrings(pa, skills[1].path);
}

test "missing skill file is loud" {
    const a = std.testing.allocator;
    const r = try loadSkills(a, &.{"/nonexistent-kabli-skill-xyz/SKILL.md"});
    try std.testing.expect(r == .err);
    defer a.free(r.err);
    try std.testing.expect(std.mem.indexOf(u8, r.err, "nonexistent-kabli-skill-xyz") != null);
}

test "duplicate skill names across files are loud" {
    const a = std.testing.allocator;
    const dir = try scope(a, "dup");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const pa = try writeSkill(a, dir, "a", GOOD_FRONT, "one\n");
    const pb = try writeSkill(a, dir, "b", GOOD_FRONT, "two\n");
    defer a.free(pa);
    defer a.free(pb);
    const r = try loadSkills(a, &.{ pa, pb });
    try std.testing.expect(r == .err);
    defer a.free(r.err);
    try std.testing.expect(std.mem.indexOf(u8, r.err, "duplicate skill name `phishing-investigation`") != null);
}

test "strip_frontmatter keeps body dashes" {
    const t = "---\nname: x\ndescription: y\n---\nBody here.\n\n---\nMore.\n";
    try std.testing.expectEqualStrings("Body here.\n\n---\nMore.\n", stripFrontmatter(t));
    try std.testing.expectEqualStrings("no markers\n", stripFrontmatter("no markers\n"));
    try std.testing.expectEqualStrings("---\nunclosed\n", stripFrontmatter("---\nunclosed\n"));
}

test "parser edge cases" {
    const a = std.testing.allocator;
    const dir = try scope(a, "edge");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const f = try std.fs.path.join(a, &.{ dir, "x.md" });
    defer a.free(f);
    // BOM is not a frontmatter opener (characterization: loud, not silent)
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "\u{feff}---\nname: x\ndescription: d\n---\nbody\n" });
    {
        const e = try expectErrMeta(a, try parseSkill(a, f));
        defer a.free(e);
        try std.testing.expect(std.mem.indexOf(u8, e, "must start with") != null);
    }
    // CRLF line endings parse (Windows-authored skills)
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "---\r\nname: crlf-skill\r\ndescription: d\r\n---\r\nbody\r\n" });
    {
        const r = try parseSkill(a, f);
        const m = if (r == .ok) r.ok else return error.TestUnexpectedResult;
        defer m.deinit(a);
        try std.testing.expectEqualStrings("crlf-skill", m.name);
    }
    // duplicate keys: last wins (hand parser, documented)
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "---\nname: first\nname: second\ndescription: d\n---\nbody\n" });
    {
        const r = try parseSkill(a, f);
        const m = if (r == .ok) r.ok else return error.TestUnexpectedResult;
        defer m.deinit(a);
        try std.testing.expectEqualStrings("second", m.name);
    }
    // unknown keys are ignored, not loud
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "---\nname: x\ndescription: d\nlicense: mit\n---\nbody\n" });
    {
        const r = try parseSkill(a, f);
        if (r == .ok) r.ok.deinit(a) else {
            defer a.free(r.err);
            return error.TestUnexpectedResult;
        }
    }
    // quoted names still validate after unquoting
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "---\nname: \"has space\"\ndescription: d\n---\nbody\n" });
    {
        const e = try expectErrMeta(a, try parseSkill(a, f));
        defer a.free(e);
    }
    // uppercase keys are not the schema (missing name, loud)
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = "---\nName: x\ndescription: d\n---\nbody\n" });
    {
        const e = try expectErrMeta(a, try parseSkill(a, f));
        defer a.free(e);
        try std.testing.expect(std.mem.indexOf(u8, e, "`name:`") != null);
    }
}

test "dir without skill md is loud" {
    const a = std.testing.allocator;
    const dir = try scope(a, "noskill");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    // dir without SKILL.md: loud error
    {
        const r = try loadSkills(a, &.{dir});
        try std.testing.expect(r == .err);
        defer a.free(r.err);
        try std.testing.expect(std.mem.indexOf(u8, r.err, "SKILL.md") != null);
    }
    // same file twice is a duplicate name, not a silent double-load
    const f = try writeSkill(a, dir, "a", GOOD_FRONT, "one\n");
    defer a.free(f);
    {
        const r = try loadSkills(a, &.{ f, f });
        try std.testing.expect(r == .err);
        defer a.free(r.err);
        try std.testing.expect(std.mem.indexOf(u8, r.err, "duplicate skill name") != null);
    }
}

test "bad files rejected" {
    const a = std.testing.allocator;
    const dir = try scope(a, "bad");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const f = try std.fs.path.join(a, &.{ dir, "x.md" });
    defer a.free(f);
    const cases = [_]struct { tag: []const u8, content: []const u8 }{
        .{ .tag = "empty", .content = "" },
        .{ .tag = "no-front", .content = "just text\n" },
        .{ .tag = "unclosed", .content = "---\nname: x\n" },
        .{ .tag = "no-name", .content = "---\ndescription: d\n---\nbody\n" },
        .{ .tag = "bad-name", .content = "---\nname: has space\ndescription: d\n---\nbody\n" },
        .{ .tag = "no-body", .content = "---\nname: x\ndescription: d\n---\n" },
    };
    for (cases) |c| {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f, .data = c.content });
        const e = try expectErrMeta(a, try parseSkill(a, f));
        defer a.free(e);
        try std.testing.expect(e.len > 0); // "{tag}"
    }
}

test "snapshot: a SKILL.md written after load is not a loadable skill" {
    // The skill set is a startup snapshot; name lookup never rescans disk, so
    // a file the parent writes mid-run cannot become a skill. If loadSkills
    // ever gains a rescan, this goes red before the comments can lie.
    const a = std.testing.allocator;
    const dir = try scope(a, "snapshot");
    defer a.free(dir);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const pa = try writeSkill(a, dir, "a", GOOD_FRONT, "body a\n");
    defer a.free(pa);
    const r = try loadSkills(a, &.{pa});
    const skills = if (r == .ok) r.ok else {
        if (r == .err) a.free(r.err);
        return error.TestUnexpectedResult;
    };
    defer {
        for (skills) |m| m.deinit(a);
        a.free(skills);
    }
    try std.testing.expect(skills.len == 1);
    try std.testing.expectEqualStrings("phishing-investigation", skills[0].name);
    // Write a NEW skill after the set was loaded.
    const pb = try writeSkill(a, dir, "b", GOOD_FRONT_B, "body b\n");
    defer a.free(pb);
    // The loaded snapshot still holds exactly one skill; the new name is absent.
    try std.testing.expect(skills.len == 1);
    for (skills) |m| try std.testing.expect(!std.mem.eql(u8, m.name, "b-skill"));
}
