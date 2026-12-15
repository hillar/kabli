//! blurb: Pure text search engine over files.
//! grep.zig — pure text search engine over
//! files: line matching, context-free file:line:text hits, caps and
//! skip-lists. The Tool-trait glue (GrepTool schema + gate_tool call) and
//! the search core + tests all live in this file.
//! Known gaps:
//! The regex engine is text.zig's subset; patterns outside the subset are
//! a hard error, never a mis-match.
//! DirId is (dev, ino) via raw statx/fstatat on the path (following a
//! symlink like metadata); `search` takes explicit cwd/limits, not a ctx.

const std = @import("std");
const Allocator = std.mem.Allocator;
const text = @import("text.zig");
const wire = @import("wire.zig");

/// Limits — caps + skip-list for one search.
pub const Limits = struct {
    max_matches: usize,
    max_line_chars: usize,
    max_files: usize,
    max_file_bytes: usize,
    max_dirs: usize,
    skip_dirs: []const []const u8,

    /// Limits::tuning — read from config.Tuning.
    pub fn tuning(t: *const @import("config.zig").Tuning) Limits {
        return .{
            .max_matches = t.grep_max_matches,
            .max_line_chars = t.grep_max_line_chars,
            .max_files = t.grep_max_files,
            .max_file_bytes = t.read_max_file_bytes,
            .max_dirs = t.grep_max_dirs,
            .skip_dirs = t.grep_skip_dirs,
        };
    }
};

/// Skip — why a file cannot be searched.
const Skip = enum { unreadable, too_big };

/// read_capped — read at most `cap` bytes, refusing anything
/// larger outright. Bounded by the.limited reader, so a growing file cannot
/// outrun the cap. Caller owns the returned buffer.
fn readCapped(
    a: Allocator,
    io: std.Io,
    path: []const u8,
    cap: usize,
) (Allocator.Error || std.Io.Dir.ReadFileError || error{ StreamTooLong, NotUtf8 })![]u8 {
    const cap1 = cap +| 1; // saturating_add(1): read one past to detect TooBig
    const raw = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(cap1));
    if (raw.len > cap) return error.StreamTooLong; // grep.rs Skip::TooBig
    // String::from_utf8 — a file that is not valid UTF-8 is
    // Skip::Unreadable: skipped as binary, never swept for byte-level
    // "matches" (the caller's generic catch counts it as unreadable).
    if (!std.unicode.utf8ValidateSlice(raw)) return error.NotUtf8;
    return raw;
}

/// Walk — what one directory walk found, and what it could not
/// look at. Everything skipped is counted: a skipped tree reads to the model
/// as "no matches there".
pub const Walk = struct {
    files: std.ArrayList([]u8),
    files_capped: bool = false,
    dirs_capped: bool = false,
    linked_dirs: usize = 0,
    unreadable_dirs: usize = 0,

    /// truncated — true only when the walk stopped early.
    pub fn truncated(self: *const Walk) bool {
        return self.files_capped or self.dirs_capped;
    }
};

/// walk — explicit-stack directory walk with cycle protection by
/// DIRECTORY IDENTITY (dev, ino), not by path: a bind mount is a different
/// path pointing at the same directory, so a path-keyed visited set re-enters
/// it forever. Caller frees `w.files` paths with `a`.
pub fn walk(a: Allocator, io: std.Io, root: []const u8, lim: *const Limits) Allocator.Error!Walk {
    var w = Walk{ .files = .empty };
    errdefer {
        for (w.files.items) |f| a.free(f);
        w.files.deinit(a);
    }
    // a file root is a legal `path`: search that one file.
    const st = std.Io.Dir.cwd().statFile(io, root, .{}) catch return w;
    if (st.kind == .file) {
        try w.files.append(a, try a.dupe(u8, root));
        return w;
    }
    if (st.kind != .directory) return w;

    var seen: std.AutoHashMap(DirId, void) = .init(a);
    defer seen.deinit();
    var dirs: usize = 0;
    var stack: std.ArrayList([]const u8) = .empty;
    defer {
        for (stack.items) |p| a.free(p);
        stack.deinit(a);
    }
    try stack.append(a, try a.dupe(u8, root));
    while (stack.pop()) |dir| {
        if (dirs >= lim.max_dirs) {
            // a directory was popped and will not be walked.
            w.dirs_capped = true;
            break;
        }
        dirs += 1;
        // claim by identity before listing.
        if (dirId(io, dir)) |id| {
            const gop = try seen.getOrPut(id);
            if (gop.found_existing) continue; // already walked by another path
        }
        // iterate: true — OpenOptions.iterate defaults to false and the
        // linux dir reader then getdents64's an O_PATH handle (EBADF)
        // [src: Io/Dir.zig, Io/Threaded.zig].
        var d = std.Io.Dir.cwd().openDir(io, dir, .{ .iterate = true }) catch {
            w.unreadable_dirs += 1;
            continue;
        };
        defer d.close(io);
        var it = d.iterate();
        while (it.next(io) catch null) |e| {
            const name = e.name;
            // a directory symlink is never followed (cycle and
            // escape risk); catch it first and count it.
            const child = try std.fs.path.join(a, &.{ dir, name });
            defer a.free(child);
            const cst = std.Io.Dir.cwd().statFile(io, child, .{}) catch continue;
            if (cst.kind == .directory) {
                var skip = false;
                for (lim.skip_dirs) |sd| {
                    if (std.mem.eql(u8, sd, name)) skip = true;
                }
                if (skip) continue;
                // symlinked dir: statFile followed the link, so a directory
                // kind here may be a link — refuse and count it.
                if (isSymlink(io, child)) {
                    w.linked_dirs += 1;
                    continue;
                }
                try stack.append(a, try a.dupe(u8, child));
            } else if (cst.kind == .file or cst.kind == .sym_link) {
                // a searchable file we cannot take IS the
                // truncation signal.
                if (w.files.items.len < lim.max_files) {
                    try w.files.append(a, try a.dupe(u8, child));
                } else {
                    w.files_capped = true;
                }
            }
        }
    }
    return w;
}

/// True if `p` is itself a symlink (lstat semantics, not statFile's).
fn isSymlink(io: std.Io, p: []const u8) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = std.Io.Dir.cwd().readLink(io, p, &buf) catch return false;
    return n > 0;
}

/// DirId — identity of a directory: (dev, ino) on unix.
const DirId = struct { dev: u64, ino: u64 };

/// dir_id via fstatat/statx on the path (follows symlinks like
/// metadata). std.c.fstatat is declared only for the BSD/macOS side of the
/// std.c switch [src: c.zig] and is `void` on linux; linux goes
/// through the raw statx syscall [src: os/linux.zig] with the
/// Statx.dev_major/dev_minor/ino fields and STATX.BASIC_STATS.
fn dirId(_: std.Io, p: []const u8) ?DirId {
    if (p.len >= std.fs.max_path_bytes) return null;
    switch (@import("builtin").target.os.tag) {
        .linux => {
            var buf: [std.fs.max_path_bytes:0]u8 = undefined;
            @memcpy(buf[0..p.len], p);
            buf[p.len] = 0;
            var sx: std.os.linux.Statx = undefined;
            const rc = std.os.linux.statx(
                std.os.linux.AT.FDCWD,
                &buf,
                0, // follow symlinks, like metadata()
                std.os.linux.STATX.BASIC_STATS,
                &sx,
            );
            if (std.os.linux.errno(rc) != .SUCCESS) return null;
            const dev = (@as(u64, sx.dev_major) << 32) | @as(u64, sx.dev_minor);
            return .{ .dev = dev, .ino = sx.ino };
        },
        else => {
            var buf: [std.fs.max_path_bytes:0]u8 = undefined;
            @memcpy(buf[0..p.len], p);
            buf[p.len] = 0;
            var st: std.c.Stat = undefined;
            if (std.c.fstatat(std.c.AT.FDCWD, &buf, &st, 0) != 0) return null;
            return .{ .dev = @intCast(st.dev), .ino = @intCast(st.ino) };
        },
    }
}

/// GrepTool::search — the whole search. Returns an allocated
/// report string (caller frees) or an error message (caller frees).
pub fn search(
    a: Allocator,
    io: std.Io,
    root: []const u8,
    cwd: []const u8,
    pattern: []const u8,
    glob: ?[]const u8,
    ignore_case: bool,
    lim: *const Limits,
) SearchError![]u8 {
    // regex build; the subset engine rejects unsupported
    // syntax as a bad pattern (never mis-matches). With ignore_case the
    // PATTERN folds to lower too: folding only the haystack left an
    // uppercase pattern matching nothing (case-insensitive folding
    // both sides).
    const pat: []const u8 = if (ignore_case) blk: {
        const low = try a.alloc(u8, pattern.len);
        for (pattern, 0..) |c, i| low[i] = std.ascii.toLower(c);
        break :blk low;
    } else pattern;
    defer if (ignore_case) a.free(pat);
    const re = text.Regex.compile(a, pat) catch |e| {
        if (e == error.OutOfMemory) return e;
        return error.BadPattern;
    };
    defer re.deinit();
    // a root that is not there, or is a device/pipe, is an error,
    // not a sweep: "no matches (scanned 0 files)" for a mistyped path is the
    // confident negative this tool must never produce.
    const rst = std.Io.Dir.cwd().statFile(io, root, .{}) catch return error.RootMissing;
    if (rst.kind != .file and rst.kind != .directory) return error.NotRegular;
    var hits: std.ArrayList([]u8) = .empty;
    defer {
        for (hits.items) |h| a.free(h);
        hits.deinit(a);
    }
    var scanned: usize = 0;
    var sym_skipped: usize = 0;
    var big_skipped: usize = 0;
    var read_skipped: usize = 0;
    // physical spelling of the search root, resolved ONCE.
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const phys_root: []const u8 = blk: {
        if (std.Io.Dir.cwd().realPathFile(io, root, &pbuf)) |rn| {
            break :blk pbuf[0..rn];
        } else |_| break :blk root;
    };
    var walked = try walk(a, io, root, lim);
    defer {
        for (walked.files.items) |f| a.free(f);
        walked.files.deinit(a);
    }
    const truncated_files = walked.truncated();
    for (walked.files.items) |path| {
        const fname = std.fs.path.basename(path);
        if (glob) |g| {
            if (!globMatch(g, fname)) continue;
        }
        const t = readCapped(a, io, path, lim.max_file_bytes) catch |e| {
            if (e == error.StreamTooLong) {
                big_skipped += 1;
                continue;
            }
            read_skipped += 1;
            continue; // binary or unreadable: counted, reported below
        };
        defer a.free(t);
        // counted only once the file was actually read.
        scanned += 1;
        const rel = relPath(path, cwd);
        var sym: ?bool = null;
        var lines = std.mem.splitScalar(u8, t, '\n');
        var n: usize = 0;
        while (lines.next()) |line| {
            n += 1;
            // text.lines drops the trailing empty after the
            // final newline; mirror that.
            if (n == 1 and line.len == 0 and t.len == 0) break;
            if (line.len == 0 and lines.peek() == null and t[t.len - 1] == '\n') break;
            var hay = line;
            // the folded copy must live through isMatch: a defer inside the
            // if-block freed it the moment the block ended (use-after-free)
            var low_buf: ?[]u8 = null;
            defer if (low_buf) |lb| a.free(lb);
            if (ignore_case) {
                const low = try a.alloc(u8, line.len);
                low_buf = low;
                for (line, 0..) |c, i| low[i] = std.ascii.toLower(c);
                hay = low;
            }
            if (!re.isMatch(hay)) continue;
            // compare against the ROOT's physical spelling, not
            // the path we were handed (the /var -> /private/var class).
            const bad = sym orelse blk: {
                var b2: [std.fs.max_path_bytes]u8 = undefined;
                if (std.Io.Dir.cwd().realPathFile(io, path, &b2)) |rn| {
                    // round-9 (r9 #2 HIGH): containment is component-wise,
                    // exactly as safeJoin learned (tools_patch.zig).
                    // A raw string prefix admitted a sibling directory whose
                    // name extends the root's — /wsX/secret passed a /ws
                    // root — and the search then read a planted symlink's
                    // target outside the tree.
                    const in_root = rn >= phys_root.len and
                        std.mem.eql(u8, b2[0..phys_root.len], phys_root) and
                        (rn == phys_root.len or b2[phys_root.len] == '/');
                    break :blk !in_root;
                } else |_| break :blk false;
            };
            sym = bad;
            if (bad) {
                sym_skipped += 1;
                break;
            }
            var l = std.mem.trimStart(u8, line, " \t");
            var truncated_line = false;
            if (std.unicode.utf8CountCodepoints(l) catch l.len > lim.max_line_chars) {
                l = utf8Take(l, lim.max_line_chars);
                truncated_line = true;
            }
            const h = try a.print("{s}:{d}:{s}{s}", .{
                rel, n, l, if (truncated_line) "... [truncated]" else "",
            });
            try hits.append(a, h);
            if (hits.items.len >= lim.max_matches) break;
        }
        if (hits.items.len >= lim.max_matches) break;
    }
    // notes — every partial-sweep caveat is reported, never
    // silent: an unsearched tail reads to the model as "no matches here".
    var notes: std.ArrayList(u8) = .empty;
    defer notes.deinit(a);
    if (sym_skipped > 0)
        try notes.print(a, " [{d} file(s) skipped: symlink resolves outside the search path]", .{sym_skipped});
    if (big_skipped > 0)
        try notes.print(a, " [{d} file(s) skipped: larger than read_max_file_bytes ({d} bytes)]", .{ big_skipped, lim.max_file_bytes });
    if (read_skipped > 0)
        try notes.print(a, " [{d} file(s) skipped: not valid UTF-8 or unreadable]", .{read_skipped});
    if (walked.linked_dirs > 0)
        try notes.print(a, " [{d} symlinked director(ies) not followed]", .{walked.linked_dirs});
    if (walked.unreadable_dirs > 0)
        try notes.print(a, " [{d} director(ies) could not be read]", .{walked.unreadable_dirs});
    // the two budgets are different knobs; name the right one.
    const cap_what: []const u8 = if (walked.dirs_capped)
        "directory walk capped"
    else
        "file scan capped";
    if (hits.items.len == 0) {
        var out: std.ArrayList(u8) = .empty;
        if (truncated_files)
            try out.print(a, "no matches (scanned {d} files){s} [{s} at {d} {s} — raise [tuning] grep_{s}]", .{
                scanned, notes.items, cap_what, if (walked.dirs_capped) lim.max_dirs else lim.max_files, if (walked.dirs_capped) "directories" else "files", if (walked.dirs_capped) "max_dirs" else "max_files",
            })
        else
            try out.print(a, "no matches (scanned {d} files){s}", .{ scanned, notes.items });
        return out.toOwnedSlice(a);
    }
    var out: std.ArrayList(u8) = .empty;
    for (hits.items, 0..) |h, i| {
        if (i > 0) try out.append(a, '\n');
        try out.appendSlice(a, h);
    }
    try out.appendSlice(a, notes.items);
    // one caveat line, never two.
    var caveats: std.ArrayList(u8) = .empty;
    defer caveats.deinit(a);
    var first = true;
    if (hits.items.len >= lim.max_matches) {
        try caveats.print(a, "stopped at {d} matches — refine pattern", .{lim.max_matches});
        first = false;
    }
    if (truncated_files) {
        if (!first) try caveats.append(a, ';');
        try caveats.print(a, "{s} at {d} {s} — raise [tuning] grep_{s}", .{
            cap_what, if (walked.dirs_capped) lim.max_dirs else lim.max_files, if (walked.dirs_capped) "directories" else "files", if (walked.dirs_capped) "max_dirs" else "max_files",
        });
    }
    if (caveats.items.len > 0)
        try out.print(a, "\n[{s}]", .{caveats.items});
    return out.toOwnedSlice(a);
}

pub const SearchError = Allocator.Error || error{
    BadPattern,
    RootMissing,
    NotRegular,
};

/// strip_prefix(cwd) — relative spelling when under cwd.
/// Component-based strip_prefix: whole components match
/// (`/a/bc` is not under `/a/b`), dot components are normalized away in
/// both spellings (a grep root spelled `.` or `ws/.` must not leak "./"
/// into the hits), and after the matched prefix any immediately-following
/// dot components are consumed too — "/a/./b" − "/a" → "b", "/a/././b"
/// → "b", "/a/." → "", "/a/b/./c" → "b/./c", "./a/b" − "." → "a/b".
/// Dots deeper in the remainder stay as given.
const Comp = struct { span: []const u8, end: usize };

/// Next component of a path spelling. Body dots are skipped (normalized
/// away; a relative spelling's LEADING dot is
/// CurDir and is returned ("./a" → [CurDir, "a"]).
fn nextComp(s: []const u8, i: *usize, first: bool) ?Comp {
    while (i.* < s.len and s[i.*] == '/') i.* += 1;
    if (i.* >= s.len) return null;
    const start = i.*;
    while (i.* < s.len and s[i.*] != '/') i.* += 1;
    const span = s[start..i.*];
    if (std.mem.eql(u8, span, ".") and !(first and start == 0)) return nextComp(s, i, false);
    return .{ .span = span, .end = i.* };
}

fn relPath(path: []const u8, cwd: []const u8) []const u8 {
    const cwd_root = cwd.len > 0 and cwd[0] == '/';
    const path_root = path.len > 0 and path[0] == '/';
    if (cwd_root != path_root) return path; // RootDir vs relative: no match
    var pi: usize = 0;
    var ci: usize = 0;
    var matched: usize = if (cwd_root) 1 else 0; // the root counts as matched
    var boundary: usize = 0; // byte offset where the remainder starts
    while (true) {
        const c = nextComp(cwd, &ci, ci == 0) orelse break;
        const p = nextComp(path, &pi, pi == 0) orelse return path; // path ran out
        if (!std.mem.eql(u8, p.span, c.span)) return path;
        matched += 1;
        boundary = p.end;
    }
    if (matched == 0) return path; // empty prefix: the path as given
    // consume dot components adjacent to the boundary (the component
    // iterator walks past them: "/a/./b" − "/a" = "b", "/a/." − "/a" = "")
    while (boundary < path.len and path[boundary] == '/') {
        var s = boundary + 1;
        while (s < path.len and path[s] == '/') s += 1;
        if (s >= path.len) break;
        const cs = s;
        while (s < path.len and path[s] != '/') s += 1;
        if (s - cs == 1 and path[cs] == '.') {
            boundary = s;
            continue;
        }
        break;
    }
    if (boundary < path.len and path[boundary] == '/') boundary += 1;
    return path[boundary..];
}

/// chars.take(n) — UTF-8-aware take of n codepoints.
fn utf8Take(s: []const u8, n: usize) []const u8 {
    var i: usize = 0;
    var cp: usize = 0;
    while (i < s.len and cp < n) {
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        if (i + len > s.len) break;
        i += len;
        cp += 1;
    }
    return s[0..i];
}

/// glob_match — faithful port of the two-pointer backtracking
/// matcher: `*` is any run (including empty), `?` is one char. The split-on-
/// star rewrite mis-matched multi-star patterns (star content could overlap
/// already-consumed text); this is the algorithm that runs.
pub fn globMatch(pat: []const u8, name: []const u8) bool {
    const p = pat;
    const t = name;
    var pi: usize = 0;
    var ti: usize = 0;
    var star_p: usize = std.math.maxInt(usize);
    var star_t: usize = 0;
    while (ti < t.len) {
        if (pi < p.len and (p[pi] == '?' or p[pi] == t[ti])) {
            pi += 1;
            ti += 1;
        } else if (pi < p.len and p[pi] == '*') {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if (star_p != std.math.maxInt(usize)) {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while (pi < p.len and p[pi] == '*') pi += 1;
    return pi == p.len;
}

test "globMatch basic and multi-star" {
    try std.testing.expect(globMatch("*.rs", "a.rs"));
    try std.testing.expect(!globMatch("*.rs", "a.txt"));
    try std.testing.expect(globMatch("*test*.rs", "unit_test_x.rs"));
    try std.testing.expect(!globMatch("*test*.rs", "other.rs"));
    try std.testing.expect(globMatch("exact", "exact"));
}

// GrepTool — (the engine-facing wrapper) ----

const engine = @import("engine.zig");
const tools_fs = @import("tools_fs.zig");

pub const GrepTool = struct {
    pub fn tool() engine.Tool {
        return .{ .ptr = undefined, .nameFn = nameOf, .descriptionFn = descOf, .schemaFn = schemaOf, .runFn = runOf, .parallelSafeFn = isSafe };
    }
    fn isSafe(_: *anyopaque) bool {
        return true;
    }
    fn nameOf(_: *anyopaque) []const u8 {
        return "grep";
    }
    fn descOf(_: *anyopaque) []const u8 {
        return "Regex search over files; file:line:text matches.";
    }
    fn schemaOf(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8,
            \\{"type":"object","properties":{"pattern":{"type":"string","description":"regex"},"path":{"type":"string","description":"where to search"},"glob":{"type":"string"},"ignore_case":{"type":"boolean"}},"required":["pattern"]}
        );
    }
    fn runOf(_: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
            return engine.ToolResult.errResult("grep: missing `pattern`");
        defer parsed.deinit();
        if (parsed.value != .object) return engine.ToolResult.errResult("grep: missing `pattern`");
        const obj = parsed.value.object;
        const pattern_v = obj.get("pattern") orelse return engine.ToolResult.errResult("grep: missing `pattern`");
        if (pattern_v != .string) return engine.ToolResult.errResult("grep: missing `pattern`");
        const pattern = pattern_v.string;
        const p_arg: ?[]const u8 = if (obj.get("path")) |pv| (if (pv == .string) pv.string else null) else null;
        const root: []const u8 = if (p_arg) |p| try tools_fs.resolve(alloc, eng.ctx.cwd, p) else eng.ctx.cwd;
        const glob: ?[]const u8 = if (obj.get("glob")) |gv| (if (gv == .string) gv.string else null) else null;
        const ic: bool = if (obj.get("ignore_case")) |iv| (iv == .bool and iv.bool) else false;

        const io = eng.io orelse return engine.ToolResult.errResult("grep: io missing");
        const label = try alloc.print("grep in {s}", .{root});
        if (try eng.gateTool(alloc, "grep", label, &.{root})) |blocked| return blocked;

        var lim = Limits.tuning(&eng.ctx.tuning);
        const out = search(alloc, io, root, eng.ctx.cwd, pattern, glob, ic, &lim) catch |e|
            return engine.ToolResult.errResult(try alloc.print("grep failed: {s} (check the pattern is a valid regex and the path exists; {s})", .{ @errorName(e), remedyFor("grep") }));
        return engine.ToolResult.okResult(out);
    }
    fn remedyFor(t: []const u8) []const u8 {
        return @import("agent.zig").remedyFor(t, false);
    }
};

test "GrepTool finds in a real dir (ungated)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "x.txt", .data = "alpha\nbeta needle\n" });
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = engine.Engine{ .alloc = a, .io = std.testing.io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = dir } };
    const args = try a.print("{{\"pattern\":\"needle\",\"path\":\"{s}\"}}", .{dir});
    const res = try GrepTool.tool().run(args, &eng, a);
    try std.testing.expect(res.ok);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "needle") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "x.txt:2") != null);
}

// 4f: relPath strips whole path components only -------------------------
test "relPath strips whole components only" {
    // /a/bc is NOT under /a/b: strip_prefix keeps the full path (// Path::strip_prefix is component-boundary aware)
    try std.testing.expectEqualStrings("/a/bc/f", relPath("/a/bc/f", "/a/b"));
    try std.testing.expectEqualStrings("f", relPath("/a/b/f", "/a/b"));
    try std.testing.expectEqualStrings("/x/f", relPath("/x/f", "/a"));
    try std.testing.expectEqualStrings("f", relPath("/a/b/f", "/a/b/"));
}

test "relPath consumes dot components at the boundary" {
    // strip_prefix is component-based and normalizes dot components:
    // Checks: "/a/./b" − "/a" → "b", "/a/././b" → "b", "/a/." → "",
    // "/a/b/./c" → "b/./c", "/a/./x/b" − "/a/./x" → "b", "./a/b" − "."
    // → "a/b". A grep root
    // spelled with a dot component (`.` or `ws/.`) must not leak "./"
    // into the rendered hits.
    try std.testing.expectEqualStrings("b", relPath("/a/./b", "/a"));
    try std.testing.expectEqualStrings("b", relPath("/a/././b", "/a"));
    try std.testing.expectEqualStrings("", relPath("/a/.", "/a"));
    try std.testing.expectEqualStrings("b/./c", relPath("/a/b/./c", "/a"));
    try std.testing.expectEqualStrings("b", relPath("/a/./x/b", "/a/./x"));
    try std.testing.expectEqualStrings("b", relPath("/a/x/b", "/a/./x"));
    try std.testing.expectEqualStrings("a/b", relPath("./a/b", "."));
    try std.testing.expectEqualStrings("x/y", relPath("/x/y", "/"));
    try std.testing.expectEqualStrings("/x/y", relPath("/x/y", ""));
}

// 4d: ignore_case folds the PATTERN too --------------------------------
test "ignore_case matches an uppercase pattern against lowercase text" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "x.txt", .data = "hello world\n" });
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var lim = Limits.tuning(&@import("config.zig").Tuning{});
    const out = try search(a, std.testing.io, dir, dir, "HELLO", null, true, &lim);
    defer a.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "hello world") != null);
}

// 4e: a non-UTF-8 file is skipped as binary, never swept ---------------
test "a binary file is skipped not swept for matches" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "bin.dat", .data = "\xff\xfeNEEDLE\xff" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "ok.txt", .data = "NEEDLE here\n" });
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var lim = Limits.tuning(&@import("config.zig").Tuning{});
    const out = try search(a, std.testing.io, dir, dir, "NEEDLE", null, false, &lim);
    defer a.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "ok.txt") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "bin.dat") == null);
    // the skip is reported, not silent
    try std.testing.expect(std.mem.indexOf(u8, out, "not valid UTF-8 or unreadable") != null);
}

test "a sibling-prefix symlink target is outside the root (r9 #2)" {
    // red state: the containment check was a raw string prefix, so a
    // planted ws/link ->../wsX/secret passed for a ws root (both share
    // the literal /ws prefix) and the tool disclosed a file outside the
    // search tree. Component-wise (safeJoin's rule, tools_patch.zig)
    // means /wsX is NOT under /ws; the symlink's file is skipped, its
    // content never reaches the hit list, and an inside symlink still
    // works (the gate must not become a blanket ban).
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const base = try a.dupe(u8, tbuf[0..tn]);
    try tmp.dir.createDirPath(io, "ws");
    try tmp.dir.createDirPath(io, "wsX");
    try tmp.dir.writeFile(io, .{ .sub_path = "ws/in.txt", .data = "needle inside\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "wsX/secret.txt", .data = "needle outside\n" });
    // ws/link -> wsX/secret (outside, sibling-prefix), ws/good -> in (inside)
    try tmp.dir.symLink(io, a.print("{s}/wsX/secret.txt", .{base}) catch unreachable, "ws/link", .{});
    try tmp.dir.symLink(io, "in.txt", "ws/good", .{});
    const root = try a.print("{s}/ws", .{base});
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = engine.Engine{ .alloc = a, .io = io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = root } };
    const args = try a.print("{{\"pattern\":\"needle\",\"path\":\"{s}\"}}", .{root});
    const res = try GrepTool.tool().run(args, &eng, a);
    try std.testing.expect(res.ok);
    // the inside file and the inside symlink answer normally
    try std.testing.expect(std.mem.indexOf(u8, res.content, "in.txt:1") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "good:1") != null);
    // the sibling-prefix symlink discloses nothing: no line from the
    // outside file, and the walker counted it as skipped
    // the disclosure string is what must never appear; the skip note
    // legitimately mentions "outside" in prose
    try std.testing.expect(std.mem.indexOf(u8, res.content, "needle outside") == null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "secret.txt:") == null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "symlink resolves outside") != null);
}
