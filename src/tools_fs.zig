//! blurb: read_file, write_file, apply_patch, grep tools.
//! tools_fs.zig — read_file / write_file
//! surfaces. The gate_tool call and tuning lookups are parameterized: run
//! vtable fns take a FsCtx that the runner builds (main.zig, acp.zig) and
//! engine.Engine carries as fs_ctx. Run is synchronous (no async in Zig
//! 0.17).

const std = @import("std");
const engine = @import("engine.zig");
const wire = @import("wire.zig");
const config = @import("config.zig");

const Allocator = std.mem.Allocator;
const ToolResult = engine.ToolResult;

extern "c" fn mkfifo(path: [*:0]const u8, mode: c_uint) c_int;

/// Per-call context the runner builds and Engine carries (fs_ctx).
pub const FsCtx = struct {
    cwd: []const u8,
    tuning: config.Tuning = .{},
    /// the process io handle (production sets it; tests point it at tmpdirs)
    io: ?std.Io = null,
    /// gate_tool seam: engine.gateTool bound to this run (main wires it;
    /// null = ungated, for unit tests of the pure parts).
    gate: ?*const fn (s: ?*anyopaque, a: Allocator, tool: []const u8, label: []const u8, path: []const u8) Allocator.Error!?ToolResult = null,
    gate_ctx: ?*anyopaque = null,
};

// read_nofollow / write_nofollow — ----

/// Read a file refusing to follow a final-path symlink (Unix): the gate
/// checked the lexical path, so a link swapped in between gate and use must
/// fail loudly instead of reading elsewhere. `limit` bounds the read itself,
/// not just the size checked before it: `limit + 1` bytes is the most that
/// comes back, so the caller can tell a full read from a truncated one.
pub fn readNofollow(alloc: Allocator, path: []const u8, limit: u64) !struct { bytes: []u8, over: bool } {
    // round-5: NONBLOCK is a no-op for regular files but stops a FIFO at
    // the path from blocking the OPEN (a named pipe reached read_file or
    // a patch update op hung the whole agent waiting for a writer); the
    // WouldBlock spin below is gone with it — a nonblocking read of an
    // empty FIFO now returns a bounded error instead of burning CPU.
    const fd = try std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true }, 0);
    defer _ = std.c.close(fd);
    const cap: usize = @intCast(limit +| 1);
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);
    try buf.ensureTotalCapacity(alloc, @min(cap, 4096));
    var got: usize = 0;
    while (got < cap) {
        const want = @min(cap - got, 65536);
        try buf.ensureUnusedCapacity(alloc, want);
        const n = std.posix.read(fd, buf.unusedCapacitySlice()[0..want]) catch |e| switch (e) {
            else => return e,
        };
        if (n == 0) break;
        buf.items.len += n;
        got += n;
    }
    return .{ .bytes = try buf.toOwnedSlice(alloc), .over = got > limit };
}

/// errno-class text for the errors the file tools hit
/// (prints `{e}`, e.g. "No such file or directory (os error 2)");
/// anything else keeps the Zig error name — the text names the cause.
pub fn errnoText(e: anyerror) []const u8 {
    return switch (e) {
        error.FileNotFound => "No such file or directory (os error 2)",
        error.AccessDenied, error.PermissionDenied => "Permission denied (os error 13)",
        error.IsDir => "Is a directory (os error 21)",
        error.NotDir => "Not a directory (os error 20)",
        error.SymLinkLoop => "Too many levels of symbolic links (os error 40)",
        error.NameTooLong => "File name too long (os error 36)",
        error.FileBusy => "Text file busy (os error 26)",
        error.ReadOnlyFileSystem => "Read-only file system (os error 30)",
        error.NoSpaceLeft => "No space left on device (os error 28)",
        error.InputOutput => "Input/output error (os error 5)",
        else => @errorName(e),
    };
}

/// Write a file refusing to follow a final-path symlink (Unix): with
/// create(true) a pre-planted link fails instead of redirecting the write
/// to a victim file.
pub fn writeNofollow(io: std.Io, path: []const u8, bytes: []const u8) !void {
    _ = io; // the raw fd path is io-free (libc fd ops); io kept for call-shape symmetry
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path_z = std.mem.printSentinel(&path_buf, "{s}", .{path}, 0) catch return error.NameTooLong;
    // the OS error propagates as-is ({e} in the tool message).
    // round-5: NONBLOCK stops a pre-planted FIFO at the path from
    // blocking the open forever (regular files are unaffected).
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0o666) catch |e| {
        return e;
    };
    defer _ = std.c.close(fd);
    var off: usize = 0;
    while (off < bytes.len) {
        const n = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (n > 0) {
            off += @intCast(n);
        } else if (n < 0 and std.c.errno(n) == .INTR) {
            continue;
        } else return error.Unexpected;
    }
}

/// writeNofollowSafe — write `path` refusing to traverse a symlink in ANY
/// component, not just the last. The final O_NOFOLLOW open stops a link at
/// the target; this walk stops a link in the parent chain (`link/sub/x` with
/// `link -> /etc`), the shape a plain createDirPath + O_NOFOLLOW write let
/// through. Each intermediate directory is opened with follow_symlinks=false;
/// a missing one is created only after the level above is confirmed a real
/// directory, then reopened the same way. A symlink anywhere in the chain is
/// a hard error (SymLinkLoop / NotDir), never a redirect.
pub fn writeNofollowSafe(io: std.Io, path: []const u8, bytes: []const u8) !void {
    const is_abs = std.fs.path.isAbsolute(path);
    const comp_src = if (is_abs) path[1..] else path;
    var comps: [512][]const u8 = undefined;
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, comp_src, '/');
    while (it.next()) |c| {
        if (c.len == 0) continue;
        if (n >= comps.len) return error.NameTooLong;
        comps[n] = c;
        n += 1;
    }
    if (n == 0) return error.FileNotFound;
    const base = comps[n - 1];
    // start at the filesystem root for an absolute path, else the cwd
    var cur = if (is_abs) try std.Io.Dir.openDirAbsolute(io, "/", .{ .access_sub_paths = true }) else std.Io.Dir.cwd();
    var cur_owned = is_abs;
    defer if (cur_owned) cur.close(io);
    for (comps[0 .. n - 1]) |comp| {
        const next = cur.openDir(io, comp, .{ .access_sub_paths = true, .follow_symlinks = false }) catch |e| switch (e) {
            error.FileNotFound => blk: {
                cur.createDir(io, comp, .default_dir) catch |ce| return ce;
                break :blk cur.openDir(io, comp, .{ .access_sub_paths = true, .follow_symlinks = false }) catch |ce| return ce;
            },
            else => return e,
        };
        if (cur_owned) cur.close(io);
        cur = next;
        cur_owned = true;
    }
    if (std.mem.eql(u8, base, "..")) return error.AccessDenied;
    var file = cur.createFile(io, base, .{ .truncate = true }) catch |e| return e;
    defer file.close(io);
    try file.writeStreamingAll(io, bytes);
}

/// resolve: absolute stays, relative joins the cwd.
pub fn resolve(alloc: Allocator, cwd: []const u8, p: []const u8) ![]u8 {
    if (std.fs.path.isAbsolute(p)) return alloc.dupe(u8, p);
    return std.fs.path.join(alloc, &.{ cwd, p });
}

/// The file tools' containment rule, mirroring the patch guard
/// (tools_patch.safeJoin): a RELATIVE path must not contain a `..`
/// component — lexically it is resolved against the cwd, and a `..` either
/// escapes it outright or relies on components that may not exist; the
/// patch guard refuses any `..` in the remainder, so the file tools refuse
/// any `..` in a relative path. Absolute paths stay policy territory: the
/// gate decides there (protected paths, tool rules), as it always has.
/// Returns the operator-facing rejection text, or null when the path may
/// proceed to the gate.
pub fn escapeMsg(alloc: Allocator, path: []const u8) !?[]u8 {
    if (std.fs.path.isAbsolute(path)) return null;
    var cit = std.mem.tokenizeScalar(u8, path, '/');
    while (cit.next()) |c| {
        if (std.mem.eql(u8, c, "..")) {
            return try alloc.print(
                "file path `{s}` escapes the working directory — use a path inside it, relative or cwd-prefixed",
                .{path},
            );
        }
    }
    return null;
}

// render helpers — (pure, ported verbatim) ----

/// `{:>5}| ` — at least five padded columns, then the bar and space.
/// Six-plus-digit line numbers widen the prefix, so this is the floor.
pub const RENDER_PREFIX_BYTES: usize = 7;

/// Bytes of the `{line: >5}| ` prefix for a given 1-based line number:
/// at least 5 digit columns (zero-padded on the left), then `| `.
fn prefixWidth(line_no: usize) usize {
    var digits: usize = 1;
    var n = line_no;
    while (n >= 10) : (n /= 10) digits += 1;
    const cols = if (digits < 5) 5 else digits;
    return cols + 2; // "| "
}

/// Worst-case bytes a clipped line's marker can add, reserved from the budget.
pub const CLIP_NOTE_EST: usize = 160;

/// Clip one line to `room` bytes, appending a marker naming how much was cut.
/// Char-boundary safe; contract: result is NEVER longer than `room`.
pub fn clipLine(alloc: Allocator, line: []const u8, room: usize) ![]u8 {
    if (line.len <= room) return alloc.dupe(u8, line);
    const note = try alloc.print(
        "[+{d} bytes on this line omitted — clipped at read_max_bytes]",
        .{line.len - room},
    );
    defer alloc.free(note);
    if (room <= note.len) {
        var e = @min(room, note.len);
        while (e > 0 and !std.unicode.utf8ValidateSlice(note[0..e])) e -= 1;
        return alloc.dupe(u8, note[0..e]);
    }
    var e = room - note.len;
    while (e > 0 and !std.unicode.utf8ValidateSlice(line[0..e])) e -= 1;
    return alloc.print("{s}{s}", .{ line[0..e], note });
}

/// Render `lines[start..end]` with line numbers, honouring `byte_cap` on the
/// RENDERED bytes. ONE implementation on purpose: the cap is verified against
/// this function's real output, not a second copy of its arithmetic.
pub fn renderRange(
    alloc: Allocator,
    lines: []const []const u8,
    start: usize,
    end: usize,
    byte_cap: usize,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (lines[start..end], 0..) |l, i| {
        try out.print(alloc, "{d: >5}| ", .{start + i + 1});
        const remaining = byte_cap -| (out.items.len + 1);
        if (l.len <= remaining) {
            try out.appendSlice(alloc, l);
        } else {
            const room = remaining -| CLIP_NOTE_EST;
            if (room == 0) break;
            const clipped = try clipLine(alloc, l, room);
            defer alloc.free(clipped);
            try out.appendSlice(alloc, clipped);
        }
        try out.append(alloc, '\n');
    }
    return out.toOwnedSlice(alloc);
}

/// Largest `end` such that rendering `lines[start..end]` fits `byte_cap`.
/// Returns `(end, hit_cap)`. Widths must match the render loop byte-for-byte.
pub fn clampToByteCap(
    lines: []const []const u8,
    start: usize,
    want: usize,
    byte_cap: usize,
) struct { end: usize, hit: bool } {
    var used: usize = 0;
    for (lines[start..want], 0..) |l, i| {
        const width = prefixWidth(start + i + 1) + l.len + 1;
        if (used + width > byte_cap) {
            return .{ .end = if (i == 0) start + 1 else start + i, .hit = true };
        }
        used += width;
    }
    return .{ .end = want, .hit = false };
}

/// The line count a read will deliver. `limit: 0` is a malformed request.
pub fn effectiveLimit(asked: ?u64, max: usize) !usize {
    return switch (asked orelse max) {
        0 => error.LimitMustBeAtLeastOne,
        else => |n| @min(@as(usize, @intCast(n)), max),
    };
}

/// Advisory line appended when a read stopped short of EOF.
pub fn truncationNote(alloc: Allocator, rest: usize, next_offset: usize, byte_cap: usize) ![]u8 {
    return alloc.print(
        "... ({d} more lines — pass offset={d} to continue, or grep for the part you need; a single read renders at most {d} bytes)",
        .{ rest, next_offset, byte_cap },
    );
}

// ReadFile tool — ----

pub const ReadFile = struct {
    pub fn tool(self: *ReadFile) engine.Tool {
        return .{ .ptr = self, .nameFn = nameOf, .descriptionFn = describe, .schemaFn = schema, .runFn = run, .parallelSafeFn = isSafe };
    }
    fn isSafe(_: *anyopaque) bool {
        return true;
    }
    fn nameOf(_: *anyopaque) []const u8 {
        return "read_file";
    }
    fn describe(_: *anyopaque) []const u8 {
        return "Read a text file with line numbers (1-based offset/limit).";
    }
    fn schema(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}},\"required\":[\"path\"]}");
    }
    fn run(ptr: *anyopaque, args: []const u8, eng: *Engine, alloc: Allocator) anyerror!ToolResult {
        _ = ptr;
        const fs: *FsCtx = @ptrCast(@alignCast(eng.fs_ctx orelse return ToolResult.errResult("read_file: fs context missing")));
        return runRead(args, fs, alloc);
    }
};

const Engine = engine.Engine;

/// Body of read_file, factored so tests can drive it without a full Engine.
pub fn runRead(args: []const u8, fs: *FsCtx, alloc: Allocator) !ToolResult {
    const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
        return ToolResult.errResult("read_file: bad args");
    defer parsed.deinit();
    const path_v = parsed.value.object.get("path") orelse return ToolResult.errResult("read_file: missing `path`");
    const path = switch (path_v) {
        .string => |s| s,
        else => return ToolResult.errResult("read_file: missing `path`"),
    };
    const p = try resolve(alloc, fs.cwd, path);
    defer alloc.free(p);
    if (try escapeMsg(alloc, path)) |msg| {
        // the arena owns ToolResult.content, like every other errResult
        return ToolResult.errResult(msg);
    }
    if (fs.gate) |g| {
        const label = try alloc.print("read {s}", .{path});
        if (try g(fs.gate_ctx, alloc, "read_file", label, p)) |blocked| return blocked;
    }
    const io = fs.io orelse return error.IoMissing;
    const raw_cap: u64 = @intCast(fs.tuning.read_max_file_bytes);
    const st = std.Io.Dir.cwd().statFile(io, p, .{}) catch null;
    if (st) |s| {
        if (s.kind == .directory) {
            return ToolResult.errResult(try alloc.print(
                "{s} is a directory — read_file reads one file. List it with the shell tool (ls), or search it with grep and this path",
                .{p},
            ));
        }
        if (s.kind != .file) {
            return ToolResult.errResult(try alloc.print(
                "{s} is not a regular file — pipes, sockets, and devices have no size and stream forever; use the shell tool for those (head -c, cat, dd)",
                .{p},
            ));
        }
        if (s.size > raw_cap) {
            return ToolResult.errResult(try alloc.print(
                "read {s}: file is {d} bytes, over the [tuning] read_max_file_bytes limit of {d} — raise read_max_file_bytes, or page it with a narrower offset",
                .{ p, s.size, raw_cap },
            ));
        }
    }
    const r = readNofollow(alloc, p, raw_cap) catch |e|
        return ToolResult.errResult(try alloc.print("read {s}: {s}", .{ p, errnoText(e) }));
    defer alloc.free(r.bytes);
    if (r.over) {
        return ToolResult.errResult(try alloc.print(
            "read {s}: the read hit the [tuning] read_max_file_bytes limit of {d} before it ended — the file grew or stopped being a regular file; raise the limit, or page it with a narrower offset",
            .{ p, raw_cap },
        ));
    }
    if (!std.unicode.utf8ValidateSlice(r.bytes)) {
        return ToolResult.errResult(try alloc.print("{s} is binary — use shell tools for it", .{p}));
    }
    const offset: usize = blk: {
        const v = parsed.value.object.get("offset") orelse break :blk 1;
        const n = switch (v) {
            .integer => |i| if (i < 1) 1 else @as(usize, @intCast(i)),
            else => 1,
        };
        break :blk n;
    };
    const max = fs.tuning.read_max_lines;
    const asked: ?u64 = switch (parsed.value.object.get("limit") orelse .null) {
        // as_u64(): a negative integer is NOT a u64, so the field
        // reads as not-asked and the default applies (it is not an error)
        .integer => |i| if (i < 0) null else @as(u64, @intCast(i)),
        else => null,
    };
    const limit = effectiveLimit(asked, max) catch
        return ToolResult.errResult("read_file: `limit` must be at least 1");
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(alloc);
    var it = std.mem.splitScalar(u8, r.bytes, '\n');
    while (it.next()) |l| {
        if (it.index == null and l.len == 0) break; // trailing newline: no phantom line
        // text.lines strips a trailing \r per line, so a CRLF
        // file does not render carriage returns into the model's view
        try lines.append(alloc, if (l.len > 0 and l[l.len - 1] == '\r') l[0 .. l.len - 1] else l);
    }
    const start = offset - 1;
    if (start >= lines.items.len) {
        return ToolResult.errResult(try alloc.print("offset {d} past EOF ({d} lines)", .{ offset, lines.items.len }));
    }
    const end0 = @min(start + limit, lines.items.len);
    const byte_cap = fs.tuning.read_max_bytes;
    const c = clampToByteCap(lines.items, start, end0, byte_cap);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    {
        const rendered = try renderRange(alloc, lines.items, start, c.end, byte_cap);
        defer alloc.free(rendered);
        try out.appendSlice(alloc, rendered);
    }
    if (c.hit or c.end < lines.items.len) {
        const note = try truncationNote(alloc, lines.items.len - c.end, c.end + 1, byte_cap);
        defer alloc.free(note);
        try out.appendSlice(alloc, note);
        try out.append(alloc, '\n');
    }
    try out.print(alloc, "[read_file: lines {d}-{d} of {d} · {d} bytes rendered]", .{ start + 1, c.end, lines.items.len, out.items.len });
    return ToolResult.selfCappedOk(try alloc.dupe(u8, out.items));
}

// WriteFile tool — ----

pub const WriteFile = struct {
    pub fn tool(self: *WriteFile) engine.Tool {
        return .{ .ptr = self, .nameFn = nameOf, .descriptionFn = describe, .schemaFn = schema, .runFn = run };
    }
    fn nameOf(_: *anyopaque) []const u8 {
        return "write_file";
    }
    fn describe(_: *anyopaque) []const u8 {
        return "Create or overwrite a file with exact content.";
    }
    fn schema(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"path\",\"content\"]}");
    }
    fn run(_: *anyopaque, args: []const u8, eng: *Engine, alloc: Allocator) anyerror!ToolResult {
        const fs: *FsCtx = @ptrCast(@alignCast(eng.fs_ctx orelse return ToolResult.errResult("write_file: fs context missing")));
        return runWrite(args, fs, alloc);
    }
};

pub fn runWrite(args: []const u8, fs: *FsCtx, alloc: Allocator) !ToolResult {
    const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
        return ToolResult.errResult("write_file: bad args");
    defer parsed.deinit();
    const path = switch (parsed.value.object.get("path") orelse .null) {
        .string => |s| s,
        else => "",
    };
    const content = switch (parsed.value.object.get("content") orelse .null) {
        .string => |s| s,
        else => return ToolResult.errResult("write_file: missing `content`"),
    };
    const p = try resolve(alloc, fs.cwd, path);
    defer alloc.free(p);
    if (try escapeMsg(alloc, path)) |msg| {
        // the arena owns ToolResult.content, like every other errResult
        return ToolResult.errResult(msg);
    }
    if (fs.gate) |g| {
        const label = try alloc.print("write {s}", .{path});
        if (try g(fs.gate_ctx, alloc, "write_file", label, p)) |blocked| return blocked;
    }
    const io = fs.io orelse return error.IoMissing;
    if (std.Io.Dir.cwd().statFile(io, p, .{}) catch null) |st| {
        if (st.kind == .directory) return ToolResult.errResult(try alloc.print("{s} is a directory; write_file needs a file path — give one such as {s}/REVIEW.json", .{ p, p }));
    }
    // create missing parents AND write the file without following a symlink
    // in any component: a planted `link/sub/x` must not land outside.
    writeNofollowSafe(io, p, content) catch |e|
        return ToolResult.errResult(try alloc.print("write {s}: {s}", .{ p, errnoText(e) }));
    return ToolResult.okResult(try alloc.print("wrote {d} bytes to {s}", .{ content.len, p }));
}

// tests — ported; engine-dependent cases drive runRead/runWrite
// with a stub FsCtx

const testing = std.testing;

fn testCtx(cwd: []const u8, tuning: config.Tuning) FsCtx {
    return .{ .cwd = cwd, .tuning = tuning, .io = testing.io };
}

test "a zero limit is an error and others are capped" {
    try testing.expectError(error.LimitMustBeAtLeastOne, effectiveLimit(0, 500));
    try testing.expectEqual(@as(usize, 500), try effectiveLimit(null, 500));
    try testing.expectEqual(@as(usize, 10), try effectiveLimit(10, 500));
    try testing.expectEqual(@as(usize, 500), try effectiveLimit(std.math.maxInt(u64), 500));
}

test "an exact fit is not reported as a cut" {
    const lines = [_][]const u8{ "aaa", "bbb" };
    const exact = 2 * (RENDER_PREFIX_BYTES + 3 + 1);
    try testing.expectEqual(false, clampToByteCap(&lines, 0, 2, exact).hit);
    const short = clampToByteCap(&lines, 0, 2, exact - 1);
    try testing.expectEqual(@as(usize, 1), short.end);
    try testing.expect(short.hit);
}

test "prefix width grows past five-digit line numbers" {
    // A file with 100002 lines; reading from offset 100001 (line numbers
    // 100001, 100002) renders an 8-byte "NNNNNN| " prefix, not 7.
    const N = 100002;
    const lines = try testing.allocator.alloc([]const u8, N);
    defer testing.allocator.free(lines);
    for (lines) |*l| l.* = "aaa";
    const start = 100000; // 0-based index; line numbers are start+1.. = 100001..
    const exact = 2 * (8 + 3 + 1); // 2 * ("100001| " + "aaa" + "\n")
    try testing.expectEqual(false, clampToByteCap(lines, start, start + 2, exact).hit);
    const short = clampToByteCap(lines, start, start + 2, exact - 1);
    try testing.expect(short.hit);

    const out = try renderRange(testing.allocator, lines, start, start + 2, exact);
    defer testing.allocator.free(out);
    try testing.expect(out.len <= exact);
    try testing.expectEqualStrings("100001| aaa\n100002| aaa\n", out);
}

test "an unbounded raw limit does not overflow" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const p = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(p);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "hello" });
    const fp = try std.fs.path.join(testing.allocator, &.{ p, "f" });
    defer testing.allocator.free(fp);
    const r = try readNofollow(testing.allocator, fp, std.math.maxInt(u64));
    defer testing.allocator.free(r.bytes);
    try testing.expectEqualStrings("hello", r.bytes);
    try testing.expect(!r.over);
}

test "resolve paths" {
    const abs = try resolve(testing.allocator, "/work", "/abs/x.txt");
    defer testing.allocator.free(abs);
    try testing.expectEqualStrings("/abs/x.txt", abs);
    const rel = try resolve(testing.allocator, "/work", "rel.txt");
    defer testing.allocator.free(rel);
    try testing.expectEqualStrings("/work/rel.txt", rel);
}

test "one long line cannot defeat the render cap" {
    for ([_][]const u8{ "512", "2000", "8000", "50000" }) |cap_str| {
        const cap = try std.fmt.parseInt(usize, cap_str, 10);
        const monster = try testing.allocator.alloc(u8, cap * 10);
        defer testing.allocator.free(monster);
        @memset(monster, 'x');
        const refs = [_][]const u8{monster};
        const c = clampToByteCap(&refs, 0, 1, cap);
        try testing.expectEqual(@as(usize, 1), c.end);
        const out = try renderRange(testing.allocator, &refs, 0, c.end, cap);
        defer testing.allocator.free(out);
        try testing.expect(out.len <= cap);
        try testing.expect(std.mem.indexOf(u8, out, "omitted") != null);
    }
}

test "a clipped line is bounded for any budget including tiny" {
    for ([_][]const u8{ "0", "1", "2", "7", "40", "79", "160", "5000" }) |room_str| {
        const room = try std.fmt.parseInt(usize, room_str, 10);
        const big = try testing.allocator.alloc(u8, 10_000);
        defer testing.allocator.free(big);
        @memset(big, 'z');
        const out = try clipLine(testing.allocator, big, room);
        defer testing.allocator.free(out);
        try testing.expect(out.len <= room);
    }
    var e_buf: [10000]u8 = undefined;
    for (0..5000) |i| {
        e_buf[i * 2] = 0xc3;
        e_buf[i * 2 + 1] = 0xa9;
    }
    const e = e_buf[0..];
    const out = try clipLine(testing.allocator, e, 101);
    defer testing.allocator.free(out);
    try testing.expect(out.len <= 101);
    try testing.expect(std.unicode.utf8ValidateSlice(out));
}

test "ordinary reads are not altered by the clip path" {
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(testing.allocator);
    for (0..40) |i| {
        const s = try testing.allocator.print("let x{d} = {d};", .{ i, i });
        try lines.append(testing.allocator, s);
    }
    defer for (lines.items) |l| testing.allocator.free(l);
    const out = try renderRange(testing.allocator, lines.items, 0, lines.items.len, 50_000);
    defer testing.allocator.free(out);
    for (lines.items, 0..) |l, i| {
        const want = try testing.allocator.print("{d: >5}| {s}\n", .{ i + 1, l });
        defer testing.allocator.free(want);
        try testing.expect(std.mem.indexOf(u8, out, want) != null);
    }
    try testing.expect(std.mem.indexOf(u8, out, "omitted") == null);
}

test "byte cap is exact against real rendered output" {
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(testing.allocator);
    for (0..300) |i| {
        const s = try testing.allocator.print("row {d}", .{i});
        try lines.append(testing.allocator, s);
    }
    defer for (lines.items) |l| testing.allocator.free(l);
    for ([_]usize{ 2_000, 4_096, 5_000, 9_999 }) |cap| {
        const c = clampToByteCap(lines.items, 0, lines.items.len, cap);
        const rendered = try renderRange(testing.allocator, lines.items, 0, c.end, cap);
        defer testing.allocator.free(rendered);
        try testing.expect(rendered.len <= cap);
        if (c.end < lines.items.len) {
            const next = try renderRange(testing.allocator, lines.items, 0, c.end + 1, std.math.maxInt(usize));
            defer testing.allocator.free(next);
            try testing.expect(rendered.len + (next.len - rendered.len) > cap);
        }
    }
}

test "byte cap holds across line number widths" {
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(testing.allocator);
    for (0..10_100) |i| {
        const s = try testing.allocator.print("r{d}", .{i});
        try lines.append(testing.allocator, s);
    }
    defer for (lines.items) |l| testing.allocator.free(l);
    const c = clampToByteCap(lines.items, 0, lines.items.len, 50_000);
    const rendered = try renderRange(testing.allocator, lines.items, 0, c.end, 50_000);
    defer testing.allocator.free(rendered);
    try testing.expect(rendered.len <= 50_000);
}

test "truncation note names the continuation and the cap" {
    const n = try truncationNote(testing.allocator, 778, 201, 50_000);
    defer testing.allocator.free(n);
    try testing.expect(std.mem.indexOf(u8, n, "offset=201") != null);
    try testing.expect(std.mem.indexOf(u8, n, "grep for") != null);
    try testing.expect(std.mem.indexOf(u8, n, "symbols") == null);
    try testing.expect(std.mem.indexOf(u8, n, "50000 bytes") != null);
}

test "byte cap counts the line number prefixes" {
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(testing.allocator);
    for (0..100) |i| {
        const s = try testing.allocator.print("line {d} content here", .{i});
        try lines.append(testing.allocator, s);
    }
    defer for (lines.items) |l| testing.allocator.free(l);
    const c = clampToByteCap(lines.items, 0, 100, 80);
    try testing.expect(c.hit);
    try testing.expect(c.end > 0 and c.end < 100);
    const rendered = try renderRange(testing.allocator, lines.items, 0, c.end, 80);
    defer testing.allocator.free(rendered);
    try testing.expect(rendered.len <= 80);
    const c2 = clampToByteCap(lines.items, 0, 100, 1_000_000);
    try testing.expectEqual(@as(usize, 100), c2.end);
    try testing.expect(!c2.hit);
}

test "byte cap always yields at least one line" {
    const refs = [_][]const u8{ "a long line of text here", "another long line" };
    const c = clampToByteCap(&refs, 0, 2, 1);
    try testing.expectEqual(@as(usize, 1), c.end);
    try testing.expect(c.hit);
}

test "nofollow refuses symlink" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "victim", .data = "v" });
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const victim = try std.fs.path.join(testing.allocator, &.{ dir, "victim" });
    defer testing.allocator.free(victim);
    const link = try std.fs.path.join(testing.allocator, &.{ dir, "link" });
    defer testing.allocator.free(link);
    var victim_buf: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
    const victim_z = try std.mem.printSentinel(&victim_buf, "{s}", .{victim}, 0);
    var link_buf: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
    const link_z = try std.mem.printSentinel(&link_buf, "{s}", .{link}, 0);
    const sl_rc = std.c.symlinkat(victim_z.ptr, @intCast(tmp.dir.handle), link_z.ptr);
    try testing.expectEqual(@as(c_int, 0), sl_rc);
    try testing.expectError(error.SymLinkLoop, readNofollow(testing.allocator, link, 1024));
    try testing.expectError(error.SymLinkLoop, writeNofollow(testing.io, link, "x"));
    const back = try tmp.dir.readFileAlloc(testing.io, "victim", testing.allocator, .limited(64));
    defer testing.allocator.free(back);
    try testing.expectEqualStrings("v", back);
}

test "write_file refuses to write through an intermediate symlink" {
    // a planted `link -> outside` must not redirect a write that names
    // `link/x.txt`: O_NOFOLLOW on the final component is not enough, the
    // intermediate directory link is followed by the kernel unless the
    // parent is opened component-by-component with follow_symlinks=false.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var outside = std.testing.tmpDir(.{});
    defer outside.cleanup();
    const ws = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(ws);
    const out = try outside.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(out);
    const link = try std.fs.path.join(testing.allocator, &.{ ws, "link" });
    defer testing.allocator.free(link);
    var out_buf: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
    const out_z = try std.mem.printSentinel(&out_buf, "{s}", .{out}, 0);
    var link_buf: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
    const link_z = try std.mem.printSentinel(&link_buf, "{s}", .{link}, 0);
    try testing.expectEqual(@as(c_int, 0), std.c.symlinkat(out_z.ptr, @intCast(tmp.dir.handle), link_z.ptr));
    var fs = testCtx(ws, .{});
    const args = try testing.allocator.print("{{\"path\":\"link/sub/x.txt\",\"content\":\"boom\"}}", .{});
    defer testing.allocator.free(args);
    const res = try runWrite(args, &fs, testing.allocator);
    defer testing.allocator.free(res.content);
    try testing.expect(!res.ok);
    // nothing landed outside
    try testing.expectError(error.FileNotFound, outside.dir.readFileAlloc(testing.io, "x.txt", testing.allocator, .limited(64)));
}

test "the raw read is capped even against an endless stream" {
    const r = try readNofollow(testing.allocator, "/dev/zero", 4096);
    defer testing.allocator.free(r.bytes);
    try testing.expectEqual(@as(usize, 4097), r.bytes.len);
    try testing.expect(r.over);
}

test "a file over the raw ceiling is refused and names the knob" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var x9: [9000]u8 = undefined;
    @memset(&x9, 'x');
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "big.txt", .data = &x9 });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "small.txt", .data = "hello" });
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const big = try std.fs.path.join(testing.allocator, &.{ dir, "big.txt" });
    defer testing.allocator.free(big);
    const small = try std.fs.path.join(testing.allocator, &.{ dir, "small.txt" });
    defer testing.allocator.free(small);
    var fs = testCtx(dir, .{ .read_max_file_bytes = 1_000 });
    const args_big = try testing.allocator.print("{{\"path\":\"{s}\"}}", .{big});
    defer testing.allocator.free(args_big);
    const out = try runRead(args_big, &fs, testing.allocator);
    defer testing.allocator.free(out.content);
    try testing.expect(!out.ok);
    try testing.expect(std.mem.indexOf(u8, out.content, "read_max_file_bytes") != null);
    const args_small = try testing.allocator.print("{{\"path\":\"{s}\"}}", .{small});
    defer testing.allocator.free(args_small);
    const ok = try runRead(args_small, &fs, testing.allocator);
    defer testing.allocator.free(ok.content);
    try testing.expect(ok.ok);
}

test "over cap read states counts cap and a way forward" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(testing.allocator);
    for (0..2000) |i| {
        try body.print(testing.allocator, "line {d} with enough text to actually consume bytes here\n", .{i});
    }
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "big.txt", .data = body.items });
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const path = try std.fs.path.join(testing.allocator, &.{ dir, "big.txt" });
    defer testing.allocator.free(path);
    var fs = testCtx(dir, .{ .read_max_bytes = 2_000 });
    const args = try testing.allocator.print("{{\"path\":\"{s}\"}}", .{path});
    defer testing.allocator.free(args);
    const r = try runRead(args, &fs, testing.allocator);
    defer testing.allocator.free(r.content);
    try testing.expect(r.ok);
    try testing.expect(r.self_capped);
    try testing.expect(std.mem.indexOf(u8, r.content, "read_file:") != null);
    try testing.expect(std.mem.indexOf(u8, r.content, "2000") != null);
    try testing.expect(std.mem.indexOf(u8, r.content, "more lines") != null);
    try testing.expect(std.mem.indexOf(u8, r.content, "offset=") != null);
    try testing.expect(std.mem.indexOf(u8, r.content, "bytes omitted from the middle") == null);
}

test "a directory is named as a directory" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "sub");
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const target = try std.fs.path.join(testing.allocator, &.{ dir, "sub" });
    defer testing.allocator.free(target);
    var fs = testCtx(dir, .{});
    const args = try testing.allocator.print("{{\"path\":\"{s}\"}}", .{target});
    defer testing.allocator.free(args);
    const out = try runRead(args, &fs, testing.allocator);
    defer testing.allocator.free(out.content);
    try testing.expect(!out.ok);
    try testing.expect(std.mem.indexOf(u8, out.content, "is a directory") != null);
    try testing.expect(std.mem.indexOf(u8, out.content, "ls") != null);
    try testing.expect(std.mem.indexOf(u8, out.content, "grep") != null);
    try testing.expect(std.mem.indexOf(u8, out.content, "head -c") == null);
}

test "write file creates parents and reports bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const target = try std.fs.path.join(testing.allocator, &.{ dir, "a/b/c.txt" });
    defer testing.allocator.free(target);
    const args = try testing.allocator.print("{{\"path\":\"{s}\",\"content\":\"hi\"}}", .{target});
    defer testing.allocator.free(args);
    var fsx = FsCtx{ .cwd = ".", .io = testing.io };
    const out = try runWrite(args, &fsx, testing.allocator);
    defer testing.allocator.free(out.content);
    try testing.expect(out.ok);
    try testing.expect(std.mem.indexOf(u8, out.content, "wrote 2 bytes") != null);
    const back = try tmp.dir.readFileAlloc(testing.io, "a/b/c.txt", testing.allocator, .limited(64));
    defer testing.allocator.free(back);
    try testing.expectEqualStrings("hi", back);
}

// F24 (stress campaign g8): apply_patch refuses `../` ("escapes the working
// directory") but the file tools resolved `../escape.txt` against the cwd
// and WROTE OUTSIDE it — confirmed live on both models
// (`wrote 1 bytes to /root/ws-gpg8/../escape.txt`). The file gate must apply
// the same containment the patch guard does for RELATIVE paths; absolute
// paths stay policy territory (the gate and protected paths decide there).
test "a relative../ path is refused by read and write like the patch guard" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "inside.txt", .data = "x" });
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    var fsx = FsCtx{ .cwd = dir, .io = testing.io };

    const wargs = "{\"path\":\"../escape.txt\",\"content\":\"x\"}";
    const wout = try runWrite(wargs, &fsx, testing.allocator);
    defer testing.allocator.free(wout.content);
    try testing.expect(!wout.ok);
    try testing.expect(std.mem.indexOf(u8, wout.content, "escapes the working directory") != null);
    // nothing may have been written outside the cwd by this call
    const stat = std.Io.Dir.cwd().statFile(testing.io, "../escape.txt", .{}) catch null;
    try testing.expect(stat == null);

    const rargs = "{\"path\":\"../escape.txt\"}";
    const rout = try runRead(rargs, &fsx, testing.allocator);
    defer testing.allocator.free(rout.content);
    try testing.expect(!rout.ok);
    try testing.expect(std.mem.indexOf(u8, rout.content, "escapes the working directory") != null);
}

test "a relative path with an interior.. is refused too (patch-guard strictness)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    var fsx = FsCtx{ .cwd = dir, .io = testing.io };
    const wout = try runWrite("{\"path\":\"sub/../x.txt\",\"content\":\"x\"}", &fsx, testing.allocator);
    defer testing.allocator.free(wout.content);
    try testing.expect(!wout.ok);
    try testing.expect(std.mem.indexOf(u8, wout.content, "escapes the working directory") != null);
}

test "a clean relative path and an absolute path are not touched by the guard" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    var fsx = FsCtx{ .cwd = dir, .io = testing.io };
    const out = try runWrite("{\"path\":\"sub/deep.txt\",\"content\":\"x\"}", &fsx, testing.allocator);
    defer testing.allocator.free(out.content);
    try testing.expect(out.ok);
    const abs = try std.fs.path.join(testing.allocator, &.{ dir, "abs.txt" });
    defer testing.allocator.free(abs);
    const aargs = try testing.allocator.print("{{\"path\":\"{s}\",\"content\":\"x\"}}", .{abs});
    defer testing.allocator.free(aargs);
    const aout = try runWrite(aargs, &fsx, testing.allocator);
    defer testing.allocator.free(aout.content);
    try testing.expect(aout.ok);
}

// as_u64() — a NEGATIVE integer is not a u64, so `limit` reads as
// not-asked and the default applies; the old port turned it into a hard
// error. text.lines — a trailing \r per line is stripped, so a
// CRLF file does not render carriage returns into the model's view.
test "a negative limit reads as not asked and crlf lines lose the carriage return" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "crlf.txt", .data = "one\r\ntwo\r\n" });
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = engine.Engine{ .alloc = a, .io = std.testing.io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = dir } };
    var fsx = FsCtx{ .cwd = dir, .io = std.testing.io };
    eng.fs_ctx = &fsx;

    // limit -1: not-asked -> default max lines; no error
    var rf = ReadFile{};
    const res = try rf.tool().run("{\"path\":\"crlf.txt\",\"limit\":-1}", &eng, a);
    try std.testing.expect(res.ok);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "| one\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "| two") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "\r") == null);
}

test "a FIFO at the path fails bounded, not by hanging the read (round-5)" {
    // red state: openat WITHOUT NONBLOCK parked in the open until a
    // writer appeared — a named pipe reached through read_file (or a
    // patch update op, whose twin had no stat guard at all) hung the
    // whole agent
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const fpath = try std.fs.path.join(testing.allocator, &.{ dir, "pipe.fifo" });
    defer testing.allocator.free(fpath);
    var fbuf: [std.fs.max_path_bytes]u8 = undefined;
    const fz = std.mem.printSentinel(&fbuf, "{s}", .{fpath}, 0) catch unreachable;
    try testing.expectEqual(@as(c_int, 0), mkfifo(fz.ptr, 0o666));
    const Holder = struct {
        err: ?anyerror = null,
        bytes_len: usize = 0,
        done: std.atomic.Value(bool) = .init(false),
        alloc: Allocator,
        path: []const u8,
        fn run(h: *@This()) void {
            const r = readNofollow(h.alloc, h.path, 1024) catch |e| {
                h.err = e;
                h.done.store(true, .monotonic);
                return;
            };
            h.bytes_len = r.bytes.len;
            h.alloc.free(r.bytes);
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{ .alloc = testing.allocator, .path = fpath };
    const t = try std.Thread.spawn(.{}, Holder.run, .{&h});
    defer t.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 3000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try testing.expect(h.done.load(.monotonic)); // bounded, never parked
    // POSIX: a writer-less FIFO reads as EOF (0 bytes), not EAGAIN — the
    // bounded outcome is an empty read; the red state parked in the OPEN
    try testing.expectEqual(@as(?anyerror, null), h.err);
    try testing.expectEqual(@as(usize, 0), h.bytes_len);
}
