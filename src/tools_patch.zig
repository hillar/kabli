//! blurb: Patch parsing and application.
//! tools_patch.zig — Op/HL types,
//! parse_patch, safe_join, find_all, apply_ops.
//! Shape notes:
//! Fallible ops → error unions + a caller-owned error message buffer
//! (E4; tags decode in the main.zig //! header: Zig errors carry no payload); every
//! bail site returns PatchError with the message text.
//! `Op`/`HL` own Strings → slices into the caller's patch text where the
//! code only trimmed/copied (R1); `parse_patch` results are valid as
//! long as `input` is. apply_ops copies what it writes.
//! Grammar note: the parser never silently reinterprets malformed input as
//! valid input — a rejected patch is recoverable, a patch applied at an
//! unintended location may not be. Unknown `*** ` lines are errors (only a
//! blank line between operations is skipped), and a hunk line must start
//! with ` `, `+`, `-` or `@@`. `*** End of File` closes the final hunk of
//! an `Update File` and anchors its match at the file's last line; nothing
//! may follow it but blank lines and the operation's terminator. `@@ <hint>`
//! text is ignored.

const std = @import("std");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;
const engine = @import("engine.zig");

pub const PatchError = error{
    MissingBegin,
    MissingEnd,
    NoOps,
    AddLineNeedsPlus,
    MoveToUnsupported,
    UnexpectedLine,
    OutOfMemory,
};

/// Op
pub const Op = union(enum) {
    add: struct { path: []const u8, lines: []const []const u8 },
    delete: struct { path: []const u8 },
    update: struct { path: []const u8, hunks: []const Hunk },
};

/// HL
pub const HL = union(enum) {
    ctx: []const u8,
    del: []const u8,
    add: []const u8,
};

/// Hunk
pub const Hunk = struct {
    lines: []const HL = &.{},
    eof: bool = false,

    pub fn isEmpty(self: *const Hunk) bool {
        return self.lines.len == 0;
    }
    /// ordered context+removal lines the patch must match in the file
    pub fn needle(self: *const Hunk, a: std.mem.Allocator) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        for (self.lines) |l| switch (l) {
            .ctx, .del => try out.append(a, if (l == .ctx) l.ctx else l.del),
            .add => {},
        };
        return out.toOwnedSlice(a);
    }
    /// ordered context+addition lines that replace the needle
    pub fn replacement(self: *const Hunk, a: std.mem.Allocator) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        for (self.lines) |l| switch (l) {
            .ctx, .add => try out.append(a, if (l == .ctx) l.ctx else l.add),
            .del => {},
        };
        return out.toOwnedSlice(a);
    }
};

/// head_str — needed by the Add File error message.
fn headStr(s: []const u8, max: usize) []const u8 {
    var e = @min(s.len, max);
    while (e > 0 and !std.unicode.utf8ValidateSlice(s[e - 1 .. e])) e -= 1;
    return s[0..e];
}

/// parse_patch. `input` must outlive the result; all
/// slices in the ops point into it. Allocation is only for the op/hunk/line
/// arrays. `err_msg` receives the bail! text when an error is returned.
pub fn parsePatch(
    a: std.mem.Allocator,
    input: []const u8,
    err_msg: *std.ArrayList(u8),
) PatchError![]Op {
    var ops: std.ArrayList(Op) = .empty;
    errdefer ops.deinit(a);

    var it = std.mem.splitScalar(u8, input, '\n');
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(a);
    while (it.next()) |l| lines.append(a, l) catch return error.OutOfMemory;

    // skip preamble
    var i: usize = 0;
    var in_patch = false;
    while (i < lines.items.len) : (i += 1) {
        if (std.mem.startsWith(u8, std.mem.trim(u8, lines.items[i], " \t\r"), "*** Begin Patch")) {
            in_patch = true;
            i += 1;
            break;
        }
    }
    if (!in_patch) {
        err_msg.appendSlice(a, "missing `*** Begin Patch` — emit the exact patch format") catch return error.OutOfMemory;
        return error.MissingBegin;
    }

    var ended = false;
    while (i < lines.items.len) {
        const line = lines.items[i];
        i += 1;
        const t = std.mem.trim(u8, line, " \t\r");
        if (std.mem.eql(u8, t, "*** End Patch")) {
            ended = true;
            break;
        }
        if (std.mem.startsWith(u8, line, "*** Add File: ")) {
            const path = std.mem.trim(u8, line["*** Add File: ".len..], " \t\r");
            var content: std.ArrayList([]const u8) = .empty;
            errdefer content.deinit(a);
            while (i < lines.items.len and !std.mem.startsWith(u8, lines.items[i], "*** ")) {
                const l = lines.items[i];
                if (std.mem.startsWith(u8, l, "+")) {
                    content.append(a, l[1..]) catch return error.OutOfMemory;
                } else if (l.len == 0) {
                    content.append(a, "") catch return error.OutOfMemory;
                } else {
                    err_msg.clearRetainingCapacity();
                    err_msg.print(
                        a,
                        "Add File {s}: line {d} must start with `+` (got `{s}`)",
                        .{ path, content.items.len + 1, headStr(l, 60) },
                    ) catch return error.OutOfMemory;
                    return error.AddLineNeedsPlus;
                }
                i += 1;
            }
            const lines_owned = content.toOwnedSlice(a) catch return error.OutOfMemory;
            // round-5: an append OOM after the move orphans the owned
            // slice — the errdefer content.deinit sees an.empty list
            ops.append(a, .{ .add = .{ .path = path, .lines = lines_owned } }) catch {
                a.free(lines_owned);
                return error.OutOfMemory;
            };
        } else if (std.mem.startsWith(u8, line, "*** Delete File: ")) {
            const path = std.mem.trim(u8, line["*** Delete File: ".len..], " \t\r");
            ops.append(a, .{ .delete = .{ .path = path } }) catch return error.OutOfMemory;
        } else if (std.mem.startsWith(u8, line, "*** Update File: ")) {
            const path = std.mem.trim(u8, line["*** Update File: ".len..], " \t\r");
            var hunks: std.ArrayList(Hunk) = .empty;
            errdefer hunks.deinit(a);
            var cur: std.ArrayList(HL) = .empty;
            errdefer cur.deinit(a);
            // The EOF marker closes the final hunk of this Update File: after it
            // only blank lines and the operation's own terminators are legal, so
            // no hunk can follow an EOF-anchored one.
            const HunkState = enum { normal, after_eof };
            var hstate: HunkState = .normal;
            while (i < lines.items.len and
                !std.mem.startsWith(u8, lines.items[i], "*** Add File") and
                !std.mem.startsWith(u8, lines.items[i], "*** Delete File") and
                !std.mem.startsWith(u8, lines.items[i], "*** Update File") and
                !std.mem.eql(u8, std.mem.trim(u8, lines.items[i], " \t\r"), "*** End Patch"))
            {
                const l = lines.items[i];
                i += 1;
                const lt = std.mem.trim(u8, l, " \t\r");
                if (hstate == .after_eof) {
                    if (lt.len == 0) continue;
                    err_msg.clearRetainingCapacity();
                    err_msg.print(
                        a,
                        "`*** End of File` must end the update — got `{s}` after it",
                        .{headStr(l, 60)},
                    ) catch return error.OutOfMemory;
                    return error.UnexpectedLine;
                }
                if (std.mem.eql(u8, lt, "*** End of File")) {
                    if (cur.items.len == 0) {
                        err_msg.clearRetainingCapacity();
                        err_msg.appendSlice(a, "`*** End of File` with no hunk lines before it") catch return error.OutOfMemory;
                        return error.UnexpectedLine;
                    }
                    hunks.append(a, .{ .lines = cur.toOwnedSlice(a) catch return error.OutOfMemory, .eof = true }) catch return error.OutOfMemory;
                    cur = .empty;
                    hstate = .after_eof;
                    continue;
                }
                if (std.mem.startsWith(u8, l, "@@")) {
                    // text after @@ (function hint) is ignored — drifts too often
                    if (cur.items.len != 0) {
                        hunks.append(a, .{ .lines = cur.toOwnedSlice(a) catch return error.OutOfMemory }) catch return error.OutOfMemory;
                        cur = .empty;
                    }
                    continue;
                }
                if (std.mem.startsWith(u8, l, "*** Move to")) {
                    err_msg.clearRetainingCapacity();
                    err_msg.appendSlice(a, "`*** Move to` not supported by kabli v1 — use Delete File + Add File") catch return error.OutOfMemory;
                    return error.MoveToUnsupported;
                }
                if (std.mem.startsWith(u8, l, "-")) {
                    cur.append(a, .{ .del = l[1..] }) catch return error.OutOfMemory;
                } else if (std.mem.startsWith(u8, l, "+")) {
                    cur.append(a, .{ .add = l[1..] }) catch return error.OutOfMemory;
                } else if (std.mem.startsWith(u8, l, " ")) {
                    cur.append(a, .{ .ctx = l[1..] }) catch return error.OutOfMemory;
                } else if (l.len == 0) {
                    cur.append(a, .{ .ctx = "" }) catch return error.OutOfMemory;
                } else {
                    // a line with no -/+ prefix and no @@ header is not a
                    // valid hunk line: reject rather than reinterpret it
                    err_msg.clearRetainingCapacity();
                    err_msg.print(
                        a,
                        "update {s}: unexpected line `{s}` — hunk lines start with ` `, `+`, `-` or `@@`",
                        .{ path, headStr(l, 60) },
                    ) catch return error.OutOfMemory;
                    return error.UnexpectedLine;
                }
            }
            if (cur.items.len != 0) {
                hunks.append(a, .{ .lines = cur.toOwnedSlice(a) catch return error.OutOfMemory }) catch return error.OutOfMemory;
            } else {
                cur.deinit(a);
            }
            const hunks_owned = hunks.toOwnedSlice(a) catch return error.OutOfMemory;
            // round-5: same orphan shape as the add branch — an append OOM
            // after the move must free the owned hunk array (each hunk's
            // own lines slices die with the caller's arena per the contract)
            ops.append(a, .{ .update = .{ .path = path, .hunks = hunks_owned } }) catch {
                a.free(hunks_owned);
                return error.OutOfMemory;
            };
        } else {
            // A blank line between operations is formatting and is skipped.
            // Any other line — including an unknown `*** ` construct such as
            // `*** End of File` outside an Update File — is rejected, never
            // silently dropped: a rejected patch is recoverable, a silently
            // misread one may not be.
            if (t.len == 0) continue;
            err_msg.clearRetainingCapacity();
            err_msg.print(
                a,
                "unexpected line `{s}` outside a file operation — expected `*** Update File`, `*** Add File`, `*** Delete File` or `*** End Patch`",
                .{headStr(line, 60)},
            ) catch return error.OutOfMemory;
            return error.UnexpectedLine;
        }
    }
    // A patch that stops without its terminator was cut short — by the model
    // stopping early or by a transport that dropped the tail. Applying what
    // happens to parse would land half of an edit as if it were the whole.
    if (!ended) {
        err_msg.appendSlice(a, "missing `*** End Patch` — the patch looks cut off; resend it complete") catch return error.OutOfMemory;
        return error.MissingEnd;
    }
    if (ops.items.len == 0) {
        err_msg.appendSlice(a, "patch contained no file operations") catch return error.OutOfMemory;
        return error.NoOps;
    }
    return ops.toOwnedSlice(a);
}

/// find_all
pub fn findAll(
    a: std.mem.Allocator,
    lines: []const []const u8,
    needle: []const []const u8,
    from: usize,
) ![]usize {
    var out: std.ArrayList(usize) = .empty;
    errdefer out.deinit(a);
    if (needle.len == 0) {
        // pure addition: single defined position at the cursor
        try out.append(a, @min(from, lines.len));
        return out.toOwnedSlice(a);
    }
    if (needle.len > lines.len) return out.toOwnedSlice(a);
    var s: usize = from;
    while (s + needle.len <= lines.len) : (s += 1) {
        var ok = true;
        for (needle, 0..) |n, k| {
            if (!std.mem.eql(u8, lines[s + k], n)) {
                ok = false;
                break;
            }
        }
        if (ok) try out.append(a, s);
    }
    return out.toOwnedSlice(a);
}

/// safe_join. Returns the joined path allocated in `a`.
/// Purely lexical — no canonicalize, no filesystem read.
pub fn safeJoin(
    a: std.mem.Allocator,
    root: []const u8,
    path: []const u8,
    err_msg: *std.ArrayList(u8),
) ![]const u8 {
    const escape = "patch path `{s}` escapes the working directory — use a path inside it, relative or cwd-prefixed";
    // `root` may arrive with a trailing slash ("/" is the exec fallback
    // when the process cwd is unreadable, and an operator may pass
    // "/tmp/work/"); strip it so the component-separator check below
    // compares like with like (r11 ku leg: root="/" + absolute path
    // rejected every in-root target — "use a path inside it" advice the
    // tool then refused to accept).
    // "/" (the exec fallback, and any operator spelling) and "/x/" both
    // mean the same root: normalize the trailing separator away, then
    // match components against the normalized form.
    const root_n = std.mem.trimEnd(u8, root, "/");
    var rel: []const u8 = path;
    if (std.fs.path.isAbsolute(path)) {
        // component-wise prefix match: a sibling prefix like `/mnt/wsx`
        // against root `/mnt/ws` still rejects
        if (std.mem.startsWith(u8, path, root_n) and
            (path.len == root_n.len or path[root_n.len] == '/'))
        {
            rel = std.mem.trim(u8, path[root_n.len..], "/");
        } else {
            err_msg.print(a, escape, .{path}) catch return error.OutOfMemory;
            return error.OutOfMemory;
        }
    }
    // `..` is rejected on the REMAINDER, so it catches both
    // `../../etc/passwd` and `/mnt/ws/../etc/passwd`.
    var cit = std.mem.tokenizeScalar(u8, rel, '/');
    while (cit.next()) |c| {
        if (std.mem.eql(u8, c, "..")) {
            err_msg.print(a, escape, .{path}) catch return error.OutOfMemory;
            return error.OutOfMemory;
        }
    }
    // A patch target must name something inside the root, not the root itself.
    if (rel.len == 0) {
        err_msg.print(a, "patch path `{s}` names no file", .{path}) catch return error.OutOfMemory;
        return error.OutOfMemory;
    }
    // When root is "/" the trimmed form is empty; joining "" with rel drops
    // the separator and yields a relative path that resolves under the
    // process cwd, not "/". Keep the result absolute in that case.
    if (root_n.len == 0) return a.print("/{s}", .{rel});
    return std.fs.path.join(a, &.{ root_n, rel });
}

test "a patch without end patch is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const cut = "*** Begin Patch\n*** Update File: a.txt\n@@\n-old\n+new\n";
    try std.testing.expectError(error.MissingEnd, parsePatch(a, cut, &msg));
    try std.testing.expect(std.mem.indexOf(u8, msg.items, "*** End Patch") != null);
    const full = try a.print("{s}*** End Patch\n", .{cut});
    _ = try parsePatch(a, full, &msg);
}

test "add file lines must carry a plus" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const bad = "*** Begin Patch\n*** Add File: n.txt\n+ok\nforgot the plus\n*** End Patch\n";
    try std.testing.expectError(error.AddLineNeedsPlus, parsePatch(a, bad, &msg));
    try std.testing.expect(std.mem.indexOf(u8, msg.items, "must start with `+`") != null);
    // a `+` line that itself starts with `***` is fine: it is content
    const ok = "*** Begin Patch\n*** Add File: n.md\n+# t\n++*** not a marker\n*** End Patch\n";
    const ops = try parsePatch(a, ok, &msg);
    try std.testing.expectEqualStrings("# t", ops[0].add.lines[0]);
    try std.testing.expectEqualStrings("+*** not a marker", ops[0].add.lines[1]);
}

test "end of file marker closes the hunk and is not content" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n" ++
        "*** Update File: a.txt\n@@\n old\n-replace me\n+new\n*** End of File\n*** End Patch\n";
    const ops = try parsePatch(a, input, &msg);
    try std.testing.expectEqual(@as(usize, 1), ops.len);
    const h = ops[0].update.hunks[0];
    try std.testing.expect(h.eof);
    const nd = try h.needle(a);
    try std.testing.expectEqual(@as(usize, 2), nd.len);
    try std.testing.expectEqualStrings("old", nd[0]);
    try std.testing.expectEqualStrings("replace me", nd[1]);
}

test "end of file marker needs a preceding hunk" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n*** Update File: a.txt\n@@\n*** End of File\n*** End Patch\n";
    try std.testing.expectError(error.UnexpectedLine, parsePatch(a, input, &msg));
}

test "nothing may follow an end of file marker" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    // a second hunk after an EOF-marked hunk is contradictory: the first
    // claims to anchor at the file end, so no hunk can come after it
    const input =
        "*** Begin Patch\n*** Update File: a.txt\n@@\n-old\n+new\n*** End of File\n" ++
        "@@\n-more\n+less\n*** End Patch\n";
    try std.testing.expectError(error.UnexpectedLine, parsePatch(a, input, &msg));
    try std.testing.expect(std.mem.indexOf(u8, msg.items, "must end the update") != null);
    // a second marker is also not allowed
    msg.clearRetainingCapacity();
    const dup = "*** Begin Patch\n*** Update File: a.txt\n@@\n-old\n+new\n*** End of File\n*** End of File\n*** End Patch\n";
    try std.testing.expectError(error.UnexpectedLine, parsePatch(a, dup, &msg));
}

test "blank lines after the end of file marker are tolerated" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n*** Update File: a.txt\n@@\n-old\n+new\n*** End of File\n\n\n*** End Patch\n";
    const ops = try parsePatch(a, input, &msg);
    try std.testing.expect(ops[0].update.hunks[0].eof);
    // the blank lines did not become content in any hunk
    try std.testing.expectEqual(@as(usize, 1), ops[0].update.hunks.len);
    try std.testing.expectEqual(@as(usize, 2), ops[0].update.hunks[0].lines.len);
}

test "top level end of file marker is rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n*** Add File: a.txt\n+hi\n*** End of File\n*** End Patch\n";
    try std.testing.expectError(error.UnexpectedLine, parsePatch(a, input, &msg));
}

test "stray unprefixed line in an update hunk is rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n*** Update File: a.txt\n@@\n old\nforgot the prefix\n*** End Patch\n";
    try std.testing.expectError(error.UnexpectedLine, parsePatch(a, input, &msg));
    try std.testing.expect(std.mem.indexOf(u8, msg.items, "hunk lines start with") != null);
}

test "move to error names the supported alternative" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n*** Update File: a.txt\n*** Move to: b.txt\n@@\n-old\n+new\n*** End Patch\n";
    try std.testing.expectError(error.MoveToUnsupported, parsePatch(a, input, &msg));
    try std.testing.expect(std.mem.indexOf(u8, msg.items, "Delete File + Add File") != null);
}

test "parses three ops" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const input =
        "*** Begin Patch\n" ++
        "*** Add File: hello.txt\n+hello\n+world\n" ++
        "*** Update File: src/lib.rs\n@@\n-use std::io;\n+use std::io::Read;\n pub fn f() {}\n" ++
        "*** Delete File: old.txt\n*** End Patch";
    const ops = try parsePatch(a, input, &msg);
    try std.testing.expectEqual(@as(usize, 3), ops.len);
    try std.testing.expectEqualStrings("hello.txt", ops[0].add.path);
    try std.testing.expectEqualStrings("world", ops[0].add.lines[1]);
    try std.testing.expectEqualStrings("src/lib.rs", ops[1].update.path);
    try std.testing.expectEqual(@as(usize, 1), ops[1].update.hunks.len);
    const nd = try ops[1].update.hunks[0].needle(a);
    try std.testing.expectEqual(@as(usize, 2), nd.len);
    try std.testing.expectEqualStrings("use std::io;", nd[0]);
    try std.testing.expectEqualStrings("pub fn f() {}", nd[1]);
    const rp = try ops[1].update.hunks[0].replacement(a);
    try std.testing.expectEqualStrings("use std::io::Read;", rp[0]);
    try std.testing.expectEqualStrings("old.txt", ops[2].delete.path);
}

test "bad format error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    try std.testing.expectError(error.MissingBegin, parsePatch(a, "no patch here", &msg));
}

test "safe join accepts cwd-prefixed absolute path" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const got = try safeJoin(a, "/mnt/ws", "internal/upstream/x.go", &msg);
    try std.testing.expectEqualStrings("/mnt/ws/internal/upstream/x.go", got);
    const got2 = try safeJoin(a, "/mnt/ws", "/mnt/ws/internal/upstream/x.go", &msg);
    try std.testing.expectEqualStrings("/mnt/ws/internal/upstream/x.go", got2);
}

test "safe join accepts roots with trailing slashes (r11 ku)" {
    // the exec fallback cwd is "/" (process cwd unreadable) — an
    // absolute path under "/" was rejected by the separator check
    // while the error told the model to use exactly that
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const got = try safeJoin(a, "/", "/root/work/build.zig", &msg);
    // root "/" must yield an ABSOLUTE path: trimming "/" to "" and joining
    // dropped the leading separator, so the target became relative and
    // resolved under the process cwd, not "/".
    try std.testing.expectEqualStrings("/root/work/build.zig", got);
    const got2 = try safeJoin(a, "/tmp/work/", "/tmp/work/aiclient.zig", &msg);
    try std.testing.expectEqualStrings("/tmp/work/aiclient.zig", got2);
    // the escape scan and the sibling rule keep biting
    try std.testing.expectError(error.OutOfMemory, safeJoin(a, "/", "/../etc/passwd", &msg));
    try std.testing.expectError(error.OutOfMemory, safeJoin(a, "/tmp/work/", "/tmp/workx/a.zig", &msg));
    // a patch target that IS the root still names no file
    var msg2: std.ArrayList(u8) = .empty;
    try std.testing.expectError(error.OutOfMemory, safeJoin(a, "/tmp/work", "/tmp/work", &msg2));
}

test "safe join rejects escapes and siblings" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msg: std.ArrayList(u8) = .empty;
    const bads = [_][]const u8{
        "/mnt/ws/../etc/passwd",
        "/mnt/ws/internal/../../etc/passwd",
        "../../etc/passwd",
        "/mnt/wsx/x.go",
        "/etc/passwd",
        "/mnt",
        "/mnt/ws",
        "",
    };
    for (bads) |b| {
        msg.clearRetainingCapacity();
        try std.testing.expectError(error.OutOfMemory, safeJoin(a, "/mnt/ws", b, &msg));
        try std.testing.expect(msg.items.len > 0);
    }
}

// apply_ops —: two-phase fold (validation atomic), then deterministic flush order (partial trees reproducible, file by file). ----

const fs = @import("tools_fs.zig");

pub const OpResult = union(enum) { ok: []const u8, err: []const u8 };

const FileState = struct {
    path: []const u8, // root-joined full path
    rel: []const u8, // op's spelling, for the summary
    lines: []const []const u8,
    newline: bool,
    deleted: bool,
};

fn findIdx(list: []const FileState, path: []const u8) ?usize {
    for (list, 0..) |f, i| if (std.mem.eql(u8, f.path, path)) return i;
    return null;
}

fn fails(a: Allocator, comptime fmt: []const u8, args: anytype) OpResult {
    return .{ .err = a.print(fmt, args) catch return .{ .err = "out of memory" } };
}

pub fn applyOps(a: Allocator, io: std.Io, root: []const u8, ops: []const Op, read_cap: u64) !OpResult {
    // Ownership contract (round-5): `a` MUST be an arena — the per-call
    // engine arena in production. The returned.ok/.err strings are
    // allocated from `a` and consumed by the caller from the same arena,
    // so this function can never hand back a fully-freed result under a
    // non-arena allocator; the audit's "latent leak under a non-arena
    // caller" findings are contract violations, not live defects. The
    // per-hunk scratch below is still freed defensively so the function
    // stays correct even as the contract evolves.
    var files: std.ArrayList(FileState) = .empty;
    var done: std.ArrayList([]const u8) = .empty;

    for (ops) |op| {
        switch (op) {
            .add => |ad| {
                var em: std.ArrayList(u8) = .empty;
                const p = safeJoin(a, root, ad.path, &em) catch return .{ .err = em.items };
                const at = findIdx(files.items, p);
                if (at) |i| {
                    if (!files.items[i].deleted) return fails(a, "add {s}: already added or updated earlier in this patch", .{ad.path});
                    files.items[i] = .{ .path = p, .rel = ad.path, .lines = ad.lines, .newline = true, .deleted = false };
                } else {
                    if (std.Io.Dir.cwd().statFile(io, p, .{ .follow_symlinks = false }) catch null) |_| {
                        return fails(a, "add {s}: file already exists — use Update File to change it, or write_file to replace it", .{ad.path});
                    }
                    try files.append(a, .{ .path = p, .rel = ad.path, .lines = ad.lines, .newline = true, .deleted = false });
                }
                try done.append(a, try a.print("added {s}", .{ad.path}));
            },
            .delete => |dl| {
                var em: std.ArrayList(u8) = .empty;
                const p = safeJoin(a, root, dl.path, &em) catch return .{ .err = em.items };
                if (findIdx(files.items, p) == null) {
                    if (std.Io.Dir.cwd().statFile(io, p, .{ .follow_symlinks = false }) catch null) |_| {} else {
                        return fails(a, "delete {s}: no such file", .{dl.path});
                    }
                }
                if (findIdx(files.items, p)) |i| {
                    files.items[i] = .{ .path = p, .rel = dl.path, .lines = &.{}, .newline = false, .deleted = true };
                } else {
                    try files.append(a, .{ .path = p, .rel = dl.path, .lines = &.{}, .newline = false, .deleted = true });
                }
                try done.append(a, try a.print("deleted {s}", .{dl.path}));
            },
            .update => |up| {
                var em: std.ArrayList(u8) = .empty;
                const p = safeJoin(a, root, up.path, &em) catch return .{ .err = em.items };
                if (findIdx(files.items, p)) |i| {
                    if (files.items[i].deleted) return fails(a, "update {s}: file was deleted earlier in this patch", .{up.path});
                }
                var lines: std.ArrayList([]const u8) = .empty;
                var newline = true;
                if (findIdx(files.items, p)) |i| {
                    for (files.items[i].lines) |l| try lines.append(a, l);
                    newline = files.items[i].newline;
                } else {
                    // round-5: the update path had no stat guard — runRead
                    // rejects non-regular files before reading, this twin
                    // went straight to openat, so a FIFO at the path hung
                    // the whole agent on a writer-less pipe (open now
                    // nonblocks, but a regular-file check still says so
                    // with the tool's own wording)
                    const st = std.Io.Dir.cwd().statFile(io, p, .{ .follow_symlinks = false }) catch null;
                    if (st) |s| if (s.kind != .file and s.kind != .sym_link) return fails(a, "read {s}: not a regular file", .{p});
                    const r = try fs.readNofollow(a, p, read_cap);
                    if (r.over) return fails(a, "update {s}: larger than the [tuning] read_max_file_bytes limit", .{up.path});
                    if (!std.unicode.utf8ValidateSlice(r.bytes)) return fails(a, "update {s}: not valid UTF-8", .{up.path});
                    newline = std.mem.endsWith(u8, r.bytes, "\n");
                    const body = std.mem.trimEnd(u8, r.bytes, "\n");
                    var it = std.mem.splitScalar(u8, body, '\n');
                    while (it.next()) |l| try lines.append(a, l);
                }
                var cursor: usize = 0;
                for (up.hunks, 0..) |h, hi| {
                    if (h.isEmpty()) continue;
                    const needle = try h.needle(a);
                    var starts = try findAll(a, lines.items, needle, cursor);
                    if (h.eof) {
                        // `*** End of File` narrows the match to the file tail:
                        // filter to the single candidate ending at the last line.
                        // No retry-at-0 and no fallback elsewhere — an EOF-anchored
                        // hunk either matches exactly at the end or fails.
                        var eof_starts: std.ArrayList(usize) = .empty;
                        for (starts) |st| {
                            if (st + needle.len == lines.items.len) eof_starts.append(a, st) catch return error.OutOfMemory;
                        }
                        a.free(starts);
                        starts = eof_starts.toOwnedSlice(a) catch return error.OutOfMemory;
                        if (starts.len == 0) {
                            const want = try std.mem.join(a, "\\n", needle);
                            return fails(a, "update {s}: hunk {d} not found at end of file (wanted `{s}` ending at line {d})", .{ up.path, hi + 1, want, lines.items.len + 1 });
                        }
                    } else if (starts.len == 0) {
                        starts = try findAll(a, lines.items, needle, 0);
                    }
                    if (starts.len == 0) {
                        const want = try std.mem.join(a, "\\n", needle);
                        return fails(a, "update {s}: hunk {d} not found (wanted `{s}` at/after line {d})", .{ up.path, hi + 1, want, cursor + 1 });
                    }
                    if (starts.len > 1) {
                        var where_: std.ArrayList(u8) = .empty;
                        for (starts[0..@min(4, starts.len)], 0..) |st, j| {
                            if (j > 0) try where_.appendSlice(a, ", ");
                            try where_.appendSlice(a, try a.print("{d}", .{st + 1}));
                        }
                        return fails(a, "update {s}: hunk {d} is ambiguous: context matches {d} places (lines {s}); add more context lines", .{ up.path, hi + 1, starts.len, where_.items });
                    }
                    const start = starts[0];
                    if (start < cursor) return fails(a, "update {s}: hunk {d} matches before previous hunk", .{ up.path, hi + 1 });
                    const end = start + needle.len;
                    const repl = try h.replacement(a);
                    const merged = try a.alloc([]const u8, lines.items.len - needle.len + repl.len);
                    @memcpy(merged[0..start], lines.items[0..start]);
                    @memcpy(merged[start .. start + repl.len], repl);
                    @memcpy(merged[start + repl.len ..], lines.items[end..]);
                    // round-5: the replaced backing is a-owned scratch —
                    // the reassign used to abandon it (an orphan per hunk
                    // under any non-arena caller; arena absorbs it today)
                    a.free(lines.allocatedSlice());
                    lines = .fromOwnedSlice(merged);
                    a.free(needle);
                    a.free(repl);
                    a.free(starts);
                    cursor = start + repl.len;
                }
                if (findIdx(files.items, p)) |i| {
                    files.items[i] = .{ .path = p, .rel = up.path, .lines = lines.items, .newline = newline, .deleted = false };
                } else {
                    try files.append(a, .{ .path = p, .rel = up.path, .lines = lines.items, .newline = newline, .deleted = false });
                }
                try done.append(a, try a.print("updated {s}", .{up.path}));
            },
        }
    }

    std.mem.sort(FileState, files.items, {}, struct {
        fn lt(_: void, x: FileState, y: FileState) bool {
            return std.mem.order(u8, x.path, y.path) == .lt;
        }
    }.lt);

    var written: std.ArrayList([]const u8) = .empty;
    for (files.items, 0..) |f, fi| {
        // mkdir errors propagate into the same
        // flush-failure report; the OS error text names the cause.
        const res = if (f.deleted) blk: {
            break :blk std.Io.Dir.cwd().deleteFile(io, f.path);
        } else blk: {
            const body = try std.mem.join(a, "\n", f.lines);
            const full = if (f.newline) try a.print("{s}\n", .{body}) else body;
            // create missing parents AND write without following a symlink in
            // any component: a planted `link/sub/x` must not land outside.
            break :blk fs.writeNofollowSafe(io, f.path, full);
        };
        if (res) |_| {
            try written.append(a, f.path);
        } else |_| {
            var untouched: std.ArrayList(u8) = .empty;
            for (files.items[fi + 1 ..], 0..) |t, j| {
                if (j > 0) try untouched.appendSlice(a, ", ");
                try untouched.appendSlice(a, t.path);
            }
            var w: std.ArrayList(u8) = .empty;
            for (written.items, 0..) |x, j| {
                if (j > 0) try w.appendSlice(a, ", ");
                try w.appendSlice(a, x);
            }
            const why: anyerror = if (res) |_| error.Unexpected else |e| e;
            return fails(a, "flush failed at {s}: {s}\nPARTIAL: {d} of {d} files were written and the rest were NOT.\nwritten: {s}\nnot written: {s}", .{ f.path, fs.errnoText(why), written.items.len, files.items.len, w.items, untouched.items });
        }
    }
    // one line, ops joined with "; "
    return .{ .ok = try std.mem.join(a, "; ", done.items) };
}

// ApplyPatch tool — run: validate ALL paths first, one gate over the full path set, then the two-phase apply.

pub const ApplyPatch = struct {
    pub fn tool() engine.Tool {
        return .{ .ptr = undefined, .nameFn = nameOf, .descriptionFn = descOf, .schemaFn = schemaOf, .runFn = runOf };
    }
    fn nameOf(_: *anyopaque) []const u8 {
        return "apply_patch";
    }
    fn descOf(_: *anyopaque) []const u8 {
        return "Apply a codex-style multi-file patch (*** Begin Patch / *** End Patch).";
    }
    fn schemaOf(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{\"input\":{\"type\":\"string\"}},\"required\":[\"input\"]}");
    }
    fn runOf(_: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
            return engine.ToolResult.errResult("apply_patch: missing `input`");
        defer parsed.deinit();
        const input: []const u8 = if (parsed.value == .object) blk: {
            const v = parsed.value.object.get("input") orelse break :blk "";
            break :blk if (v == .string) v.string else "";
        } else "";
        if (input.len == 0) return engine.ToolResult.errResult("apply_patch: missing `input`");
        var pmsg: std.ArrayList(u8) = .empty;
        const ops = parsePatch(alloc, input, &pmsg) catch return engine.ToolResult.errResult(try alloc.print("patch parse error: {s}", .{pmsg.items}));

        // one denied path fails the WHOLE patch: collect every full path first
        var all: std.ArrayList([]const u8) = .empty;
        for (ops) |op| {
            const path: []const u8 = switch (op) {
                .add => |x| x.path,
                .delete => |x| x.path,
                .update => |x| x.path,
            };
            var em: std.ArrayList(u8) = .empty;
            const p = safeJoin(alloc, eng.ctx.cwd, path, &em) catch return engine.ToolResult.errResult(em.items);
            try all.append(alloc, p);
        }
        const label = try alloc.print("apply_patch ({d} file(s))", .{all.items.len});
        if (try eng.gateTool(alloc, "apply_patch", label, all.items)) |blocked| return blocked;

        const io = eng.io orelse return engine.ToolResult.errResult("apply_patch: io missing");
        const out = try applyOps(alloc, io, eng.ctx.cwd, ops, eng.ctx.tuning.read_max_file_bytes);
        return switch (out) {
            .ok => |s| engine.ToolResult.okResult(s),
            // every apply failure carries the prefix
            .err => |e| engine.ToolResult.errResult(try alloc.print("apply failed: {s}", .{e})),
        };
    }
};

test "applyOps: add then update, deterministic summary" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = tbuf[0..tn];
    // write a base file for the update hunk
    {
        const upath = try std.fs.path.join(a, &.{ root, "u.txt" });
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = upath, .data = "one\ntwo\nthree\n" });
    }
    const input =
        \\*** Begin Patch
        \\*** Add File: n.txt
        \\+hello
        \\*** Update File: u.txt
        \\@@
        \\-two
        \\+TWO
        \\*** End Patch
    ;
    var pmsg: std.ArrayList(u8) = .empty;
    const ops = try parsePatch(a, input, &pmsg);
    const res = try applyOps(a, std.testing.io, root, ops, 1_000_000);
    switch (res) {
        .err => |e| {
            std.debug.print("apply err: {s}\n", .{e});
            return error.TestUnexpectedResult;
        },
        .ok => |s| {
            try std.testing.expect(std.mem.indexOf(u8, s, "added n.txt") != null);
            try std.testing.expect(std.mem.indexOf(u8, s, "updated u.txt") != null);
        },
    }
    const nout = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, try std.fs.path.join(a, &.{ root, "n.txt" }), a, .limited(64));
    try std.testing.expectEqualStrings("hello\n", nout);
    const uout = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, try std.fs.path.join(a, &.{ root, "u.txt" }), a, .limited(64));
    try std.testing.expectEqualStrings("one\nTWO\nthree\n", uout);
}

// the multi-op summary joins with "; " (one line);
// apply failures carry the "apply failed: " prefix.
test "the multi op summary joins with semicolons and failures are prefixed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = tbuf[0..tn];
    const patch =
        "*** Begin Patch\n*** Add File: a.rs\n+one\n*** Add File: b.rs\n+two\n*** End Patch\n";
    var msg: std.ArrayList(u8) = .empty;
    const out = try applyOps(a, std.testing.io, root, try parsePatch(a, patch, &msg), 1 << 20);
    try std.testing.expectEqualStrings("added a.rs; added b.rs", out.ok);
}

test "applyOps refuses to add through an intermediate symlink" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var outside = std.testing.tmpDir(.{});
    defer outside.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = tbuf[0..tn];
    const outdir = try outside.dir.realPathFileAlloc(std.testing.io, ".", a);
    var ob: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
    const oz = try std.mem.printSentinel(&ob, "{s}", .{outdir}, 0);
    _ = std.c.symlinkat(oz.ptr, @intCast(tmp.dir.handle), "link");
    const patch =
        "*** Begin Patch\n*** Add File: link/sub/x.txt\n+boom\n*** End Patch\n";
    var msg: std.ArrayList(u8) = .empty;
    const res = try applyOps(a, std.testing.io, root, try parsePatch(a, patch, &msg), 1 << 20);
    try std.testing.expect(res == .err);
    // nothing landed outside
    try std.testing.expectError(error.FileNotFound, outside.dir.readFileAlloc(std.testing.io, "sub/x.txt", a, .limited(64)));
}

test "an apply failure is prefixed apply failed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = try a.dupe(u8, tbuf[0..tn]);
    // Add File over an existing file
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "x.rs", .data = "here\n" });
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = engine.Engine{ .alloc = a, .io = std.testing.io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = root } };
    const args = "{\"input\":\"*** Begin Patch\\n*** Add File: x.rs\\n+one\\n*** End Patch\\n\"}";
    const res = try ApplyPatch.tool().run(args, &eng, a);
    try std.testing.expect(!res.ok);
    try std.testing.expect(std.mem.startsWith(u8, res.content, "apply failed: "));
}

extern "c" fn mkfifo(path: [*:0]const u8, mode: c_uint) c_int;

test "applyOps update on a FIFO fails bounded (round-5)" {
    const testing = std.testing;
    // red state: the update path had NO stat guard — a named pipe at the
    // op path went straight to openat and hung the whole agent
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = tbuf[0..tn];
    const fpath = try std.fs.path.join(a, &.{ root, "pipe.fifo" });
    var fbuf: [std.fs.max_path_bytes]u8 = undefined;
    const fz = try std.mem.printSentinel(&fbuf, "{s}", .{fpath}, 0);
    try testing.expectEqual(@as(c_int, 0), mkfifo(fz.ptr, 0o666));
    const ops = [_]Op{.{ .update = .{ .path = "pipe.fifo", .hunks = &.{} } }};
    const Holder = struct {
        res: ?OpResult = null,
        done: std.atomic.Value(bool) = .init(false),
        a: std.mem.Allocator,
        root: []const u8,
        ops: []const Op,
        fn run(h: *@This()) void {
            h.res = applyOps(h.a, std.testing.io, h.root, h.ops, 1_000_000) catch null;
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{ .a = a, .root = root, .ops = &ops };
    const t = try std.Thread.spawn(.{}, Holder.run, .{&h});
    defer t.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 3000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try testing.expect(h.done.load(.monotonic)); // bounded, never parked
    const res = h.res orelse return error.TestUnexpectedResult;
    switch (res) {
        .err => |e| try testing.expect(std.mem.indexOf(u8, e, "not a regular file") != null),
        .ok => return error.TestUnexpectedResult,
    }
}

test "end of file hunk matches only at the file tail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = try a.dupe(u8, tbuf[0..tn]);
    // the same text appears at the top and at the bottom; EOF anchoring must
    // pick the bottom one, never the earlier copy
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "e.txt", .data = "tail\nmiddle\ntail\n" });
    const input =
        "*** Begin Patch\n*** Update File: e.txt\n@@\n-tail\n+TAIL\n*** End of File\n*** End Patch\n";
    var pmsg: std.ArrayList(u8) = .empty;
    const ops = try parsePatch(a, input, &pmsg);
    const res = try applyOps(a, std.testing.io, root, ops, 1_000_000);
    try std.testing.expect(res == .ok);
    const out = try tmp.dir.readFileAlloc(std.testing.io, "e.txt", a, .limited(64));
    try std.testing.expectEqualStrings("tail\nmiddle\nTAIL\n", out);
}

test "end of file hunk fails when the text is not the tail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = try a.dupe(u8, tbuf[0..tn]);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "m.txt", .data = "head\nbody\ntail\n" });
    const input =
        "*** Begin Patch\n*** Update File: m.txt\n@@\n-body\n+BODY\n*** End of File\n*** End Patch\n";
    var pmsg: std.ArrayList(u8) = .empty;
    const ops = try parsePatch(a, input, &pmsg);
    const res = try applyOps(a, std.testing.io, root, ops, 1_000_000);
    try std.testing.expect(res == .err);
    try std.testing.expect(std.mem.indexOf(u8, res.err, "end of file") != null);
    // the file is untouched
    const out = try tmp.dir.readFileAlloc(std.testing.io, "m.txt", a, .limited(64));
    try std.testing.expectEqualStrings("head\nbody\ntail\n", out);
}

test "end of file hunk on a file without trailing newline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = try a.dupe(u8, tbuf[0..tn]);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "n.txt", .data = "one\ntwo" });
    const input =
        "*** Begin Patch\n*** Update File: n.txt\n@@\n-two\n+TWO\n*** End of File\n*** End Patch\n";
    var pmsg: std.ArrayList(u8) = .empty;
    const ops = try parsePatch(a, input, &pmsg);
    const res = try applyOps(a, std.testing.io, root, ops, 1_000_000);
    try std.testing.expect(res == .ok);
    const out = try tmp.dir.readFileAlloc(std.testing.io, "n.txt", a, .limited(64));
    try std.testing.expectEqualStrings("one\nTWO", out);
}

test "end of file hunk as the last of several hunks" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const root = try a.dupe(u8, tbuf[0..tn]);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "k.txt", .data = "a\nb\nc\nd\n" });
    const input =
        "*** Begin Patch\n*** Update File: k.txt\n@@\n a\n-b\n+B\n@@\n d\n+e\n*** End of File\n*** End Patch\n";
    var pmsg: std.ArrayList(u8) = .empty;
    const ops = try parsePatch(a, input, &pmsg);
    try std.testing.expectEqual(@as(usize, 2), ops[0].update.hunks.len);
    try std.testing.expect(!ops[0].update.hunks[0].eof);
    try std.testing.expect(ops[0].update.hunks[1].eof);
    const res = try applyOps(a, std.testing.io, root, ops, 1_000_000);
    try std.testing.expect(res == .ok);
    const out = try tmp.dir.readFileAlloc(std.testing.io, "k.txt", a, .limited(64));
    try std.testing.expectEqualStrings("a\nB\nc\nd\ne\n", out);
}
