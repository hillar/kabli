//! blurb: Contract and gate checks the run runs itself.
//! checks.zig — commands kabli runs itself, whose results the model
//! Checks: commands kabli runs itself, whose results the model cannot change.
//! `contract`: output (and exit code) must stay what it was at run start;
//! `gate`: must exit 0 before a result is accepted;
//! `flag`: runs at the end and is recorded; never blocks.
//! A check runs in a fresh process (never the agent's persistent shell), from
//! the run's start directory, with a cleared environment, under a timeout that
//! kills its whole process group.
//! The Engine-coupled orchestration (run_and_record, baseline,
//! after_write, refusal, finalize, ChecksState JSON views) lives in
//! engine.zig and agent.zig. redact is a local literal-substring
//! replacement.

const std = @import("std");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const wire = @import("wire.zig");

pub const CheckError = error{
    Parse,
    OutOfMemory,
    Unexpected,
};

/// How much of a check's output is kept. The model sees a shorter tail.
pub const CAPTURE_CAP: usize = 1 << 20;

/// Lines of a contract diff shown to the model.
pub const DIFF_LINES: usize = 20;

pub const CheckKind = enum {
    contract,
    gate,
    flag,

    pub fn asStr(self: CheckKind) []const u8 {
        return switch (self) {
            .contract => "contract",
            .gate => "gate",
            .flag => "flag",
        };
    }

    pub fn parse(s: []const u8) ?CheckKind {
        if (std.mem.eql(u8, s, "contract")) return .contract;
        if (std.mem.eql(u8, s, "gate")) return .gate;
        if (std.mem.eql(u8, s, "flag")) return .flag;
        return null;
    }
};

/// One [[check]] entry. Reuses config.zig's CheckCfg shape; kind is the
/// parsed enum here (config.zig keeps the raw string for TOML round-trip).
pub const CheckCfg = struct {
    name: []const u8 = "",
    kind: CheckKind = .gate,
    command: []const u8 = "",
    timeout_s: u64 = 60,
};

/// Read one `--check-file`: the same `[[check]]` tables as the config file.
/// All returned strings point into `arena`.
pub fn loadFile(arena: Allocator, path: []const u8) CheckError![]CheckCfg {
    var threaded = std.Io.Threaded.init(arena, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(4 << 20)) catch {
        return error.Parse;
    };
    const parsed = config.parse(arena, text) catch return error.Parse;
    var out: std.ArrayList(CheckCfg) = .empty;
    const check_val = parsed.root.get("check") orelse return try out.toOwnedSlice(arena);
    const arr = switch (check_val) {
        .array => |a| a,
        else => return error.Parse,
    };
    for (arr) |item| {
        const t = switch (item) {
            .table => |t| t,
            else => return error.Parse,
        };
        var c = CheckCfg{};
        var seen_kind = false;
        for (t.keys.items, t.vals.items) |k, v| {
            if (std.mem.eql(u8, k, "name")) {
                c.name = switch (v) {
                    .string => |s| s,
                    else => return error.Parse,
                };
            } else if (std.mem.eql(u8, k, "kind")) {
                const s = switch (v) {
                    .string => |s| s,
                    else => return error.Parse,
                };
                c.kind = CheckKind.parse(s) orelse return error.Parse;
                seen_kind = true;
            } else if (std.mem.eql(u8, k, "command")) {
                c.command = switch (v) {
                    .string => |s| s,
                    else => return error.Parse,
                };
            } else if (std.mem.eql(u8, k, "timeout_s")) {
                c.timeout_s = switch (v) {
                    .integer => |n| @intCast(n),
                    else => return error.Parse,
                };
            } else {
                return error.Parse; // unknown key
            }
        }
        if (!seen_kind) return error.Parse;
        try out.append(arena, c);
    }
    return try out.toOwnedSlice(arena);
}

/// Load-time validation. The first problem found, naming the check.
/// Returns a static message; the caller prints it.
pub fn validate(list: []const CheckCfg) ?[]const u8 {
    var seen: std.ArrayList([]const u8) = .empty;
    for (list) |c| {
        var ok_name = c.name.len > 0;
        for (c.name) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-') ok_name = false;
        }
        if (!ok_name) return "check name must be letters, digits, `_` or `-`";
        for (seen.items) |s| {
            if (std.mem.eql(u8, s, c.name)) return "duplicate check name";
        }
        seen.append(std.heap.page_allocator, c.name) catch return "out of memory";
        if (std.mem.trim(u8, c.command, " \t\r\n").len == 0)
            return "check has an empty command";
        if (c.timeout_s == 0) return "check: timeout_s must be positive";
    }
    return null;
}

pub const CheckResult = struct {
    name: []const u8 = "",
    kind: CheckKind = .gate,
    exit: i32 = 0,
    timed_out: bool = false,
    output: []const u8 = "",
    duration_ms: u64 = 0,
    /// contract only: differs from the baseline
    changed: ?bool = null,
};

/// Last `max` bytes of `s` without splitting a UTF-8 sequence.
pub fn tail(s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    var start = s.len - max;
    while (start < s.len and (s[start] & 0xC0) == 0x80) start += 1;
    return s[start..];
}

/// Replace every literal occurrence of each secret with `[redacted]`.
/// (redact is not converted yet; local stand-in, same contract for
/// the literal case.)
fn redact(a: Allocator, text: []const u8, secrets: []const []const u8) CheckError![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    var rest = text;
    outer: while (rest.len > 0) {
        for (secrets) |sec| {
            if (sec.len > 0 and std.mem.startsWith(u8, rest, sec)) {
                try buf.appendSlice(a, "[redacted]");
                rest = rest[sec.len..];
                continue :outer;
            }
        }
        try buf.append(a, rest[0]);
        rest = rest[1..];
    }
    return try buf.toOwnedSlice(a);
}

/// Run one check in a fresh process. Never fails: a command that cannot start
/// or times out is a result with exit -1, so the caller treats it as a failed
/// check. Output is allocated from `a` (caller owns; one arena per run works).
pub fn runCheck(
    a: Allocator,
    spec: CheckCfg,
    dir: []const u8,
    tuning: config.Tuning,
    secrets: []const []const u8,
    env_map: ?*const std.process.Environ.Map, // null = inherit parent env
    parent_env: ?*const std.process.Environ.Map, // runner process env (main passes Init.environ map)
) CheckError!CheckResult {
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const started_ns = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    var result = CheckResult{ .name = spec.name, .kind = spec.kind };

    const script = try a.print("{{\n{s}\n}} 2>&1", .{spec.command});
    // The child env is ONLY the passthrough vars, taken from
    // the runner process env. The runner has no getenv here, so the caller
    // (main, after process Init) passes the process env as `parent_env`;
    // when passthrough is set, this builds the child map from it. A caller
    // that already built a full map passes it as `env_map` instead.
    var built_map: ?std.process.Environ.Map = null;
    defer if (built_map) |*m| m.deinit();
    var child_env = env_map;
    // A check runs with a CLEARED environment: when the caller supplies the
    // runner env (production passes eng.ctx.parent_env), build the child map
    // from the passthrough names only — even when that list is empty, so the
    // child inherits nothing. Only a caller that passes neither (test
    // harnesses wanting the ambient env) leaves child_env null = inherit.
    if (env_map == null) {
        if (parent_env) |pe| {
            built_map = std.process.Environ.Map.init(a);
            for (tuning.shell_env_passthrough) |name| {
                if (pe.get(name)) |v| try built_map.?.put(name, v);
            }
            child_env = &built_map.?;
        }
    }
    const child = std.process.spawn(io, .{
        .argv = &.{ tuning.shell_bin, "-c", script },
        .cwd = .{ .path = dir },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
        .environ_map = child_env,
    }) catch |e| {
        result.exit = -1;
        result.output = try a.print(
            "cannot start `{s}`: {s}",
            .{ tuning.shell_bin, @errorName(e) },
        );
        result.duration_ms = @as(u64, @intCast(@divTrunc(std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds - started_ns, std.time.ns_per_ms)));
        return result;
    };
    const pid = child.id.?;

    // Put the shell in its own process group so a timeout can kill the whole
    // group (shell + anything it spawned) without touching this process.
    // Best-effort: if the child already exec'd, fall back to single-pid kill.
    const own_group = blk: {
        const rc = std.c.setpgid(@intCast(pid), @intCast(pid));
        break :blk rc == 0;
    };

    // Reader thread: a writer that never stops must not block the timeout.
    // The thread reads up to CAPTURE_CAP+1, then closes the pipe so a writer
    // that outran the cap dies of SIGPIPE (read one past the cap, then drop).
    const ReadState = struct {
        fd: std.posix.fd_t,
        io: std.Io,
        buf: std.ArrayList(u8) = .empty,
        capped: bool = false,
        // Main thread sets this after the timeout kill so the reader cannot
        // block join forever on a grandchild that kept the write end open.
        stop: std.atomic.Value(bool) = .init(false),
        alloc: Allocator,
    };
    var rs = ReadState{ .fd = child.stdout.?.handle, .io = io, .alloc = a };
    const reader_thread = std.Thread.spawn(.{}, struct {
        fn run(s: *ReadState) void {
            var fifo: [4096]u8 = undefined;
            while (!s.stop.load(.acquire)) {
                // bounded wait: a surviving grandchild may hold the write end
                var fds = [_]std.posix.pollfd{.{ .fd = s.fd, .events = 0x001, .revents = 0 }};
                const ready = std.posix.poll(&fds, 50) catch break;
                if (ready == 0) continue;
                const n = std.posix.read(s.fd, &fifo) catch break;
                if (n == 0) break;
                if (s.buf.items.len + n > CAPTURE_CAP) {
                    const room = CAPTURE_CAP - s.buf.items.len;
                    s.buf.appendSlice(s.alloc, fifo[0..room]) catch break;
                    s.capped = true;
                    break;
                }
                s.buf.appendSlice(s.alloc, fifo[0..n]) catch break;
            }
            (std.Io.File{ .handle = s.fd, .flags = .{ .nonblocking = false } }).close(s.io);
        }
    }.run, .{&rs}) catch |e| switch (e) {
        error.Unexpected => return error.Unexpected,
        else => return error.Unexpected,
    };
    // joined explicitly below, BEFORE the buffer is copied out: a defer would
    // run after the copy and race the reader for the captured output.

    // Wait for the child with a watchdog enforcing the deadline: the main
    // thread blocks in waitpid while a watchdog thread kills the whole
    // group if the deadline passes. (The previous NOHANG poll misread an
    // ECHILD as a successful reap and reported exit 0 for a check whose
    // child had already been harvested; a fast-exiting shell reproduces it
    // under `zig build test`. The blocking reap cannot miss its own child,
    // and the watchdog preserves the timeout semantics.)
    var timed_out = false;
    var term: ?std.process.Child.Term = null;
    const deadline_ms = spec.timeout_s * 1000;
    const Watchdog = struct {
        fn run(pid_v: std.posix.pid_t, group: bool, stop_flag: *std.atomic.Value(bool), deadline: u64) void {
            var waited: u64 = 0;
            while (waited < deadline) {
                if (stop_flag.load(.acquire)) return;
                (std.Io.Clock.Duration{ .raw = .{ .nanoseconds = 20 * std.time.ns_per_ms }, .clock = .awake }).sleep(std.Io.Threaded.global_single_threaded.io()) catch return;
                waited += 20;
            }
            if (group) {
                std.posix.kill(-pid_v, std.posix.SIG.KILL) catch {};
            }
            std.posix.kill(pid_v, std.posix.SIG.KILL) catch {};
        }
    };
    var wd_stop = std.atomic.Value(bool).init(false);
    const watchdog_thread = std.Thread.spawn(.{}, Watchdog.run, .{
        @as(std.posix.pid_t, @intCast(pid)),
        own_group,
        &wd_stop,
        deadline_ms,
    }) catch |e| switch (e) {
        else => return error.Unexpected,
    };
    var status: i32 = 0;
    const reaped = std.c.waitpid(@intCast(pid), &status, 0);
    wd_stop.store(true, .release);
    watchdog_thread.join();
    if (reaped > 0) {
        const wstatus: u32 = @bitCast(status);
        term = switch (std.c.W.IFEXITED(wstatus)) {
            true => .{ .exited = std.c.W.EXITSTATUS(wstatus) },
            false => blk: {
                timed_out = true;
                break :blk null;
            },
        };
    } else {
        // waitpid failed on our own child: report an unknown term rather
        // than a fabricated exit 0.
        term = .{ .unknown = 0 };
        timed_out = true;
    }
    if (timed_out) {
        // the shell leads its own group: end anything it left behind
        if (own_group) {
            std.posix.kill(-@as(std.posix.pid_t, @intCast(pid)), std.posix.SIG.KILL) catch {};
        }
        std.posix.kill(@intCast(pid), std.posix.SIG.KILL) catch {};
    }
    rs.stop.store(true, .release);
    // Reader is done (or unwound by stop) before its buffer is consumed.
    reader_thread.join();
    var status2: i32 = undefined;
    if (timed_out) {
        // reap any group members that ended up as direct children of this
        // process (subreaper edge case) so no zombie outlives the check
        if (own_group) {
            for (0..16) |_| {
                const reaped2 = std.c.waitpid(
                    -@as(std.c.pid_t, @intCast(pid)),
                    &status2,
                    std.c.W.NOHANG,
                );
                if (reaped2 <= 0) break;
            }
        }
    }

    result.exit = switch (term orelse std.process.Child.Term{ .unknown = 0 }) {
        .exited => |code| code,
        else => -1,
    };
    result.timed_out = timed_out;

    var text: std.ArrayList(u8) = .empty;
    try text.appendSlice(a, rs.buf.items);
    if (rs.capped or rs.buf.items.len > CAPTURE_CAP) {
        text.shrinkRetainingCapacity(@min(CAPTURE_CAP, text.items.len));
        // back off to a char boundary
        while (text.items.len > 0 and (text.items[text.items.len - 1] & 0xC0) == 0x80)
            text.shrinkRetainingCapacity(text.items.len - 1);
        try text.appendSlice(a, "\n[output truncated at 1 MiB]");
    }
    if (timed_out) {
        try text.appendSlice(a, try a.print(
            "\n[timed out after {d}s]",
            .{spec.timeout_s},
        ));
    }
    result.output = try redact(a, try text.toOwnedSlice(a), secrets);
    result.duration_ms = @as(u64, @intCast(@divTrunc(std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds - started_ns, std.time.ns_per_ms)));
    return result;
}

/// Lines present in one text and not the other, in order, each marked `-`
/// (only in the baseline) or `+` (only now). Counted, so a repeated line that
/// lost a copy shows up. Allocated from `a`.
pub fn lineDiff(a: Allocator, baseline: []const u8, now: []const u8) CheckError![]const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    try diffSide(a, &lines, baseline, now, '-');
    try diffSide(a, &lines, now, baseline, '+');
    const total = lines.items.len;
    var s: std.ArrayList(u8) = .empty;
    for (lines.items[0..@min(total, DIFF_LINES)], 0..) |l, i| {
        if (i > 0) try s.append(a, '\n');
        try s.appendSlice(a, l);
    }
    if (total > DIFF_LINES) {
        try s.appendSlice(a, try a.print("\n[{d} more line(s)]", .{total - DIFF_LINES}));
    }
    return try s.toOwnedSlice(a);
}

fn diffSide(
    a: Allocator,
    out: *std.ArrayList([]const u8),
    from: []const u8,
    counts_in: []const u8,
    mark: u8,
) CheckError!void {
    // count lines of counts_in — line semantics: a trailing
    // separator does NOT produce a final empty line ("state-A\n" is one
    // line), so the diff must not show a phantom `- ` row.
    var counts: std.ArrayList(struct { line: []const u8, n: usize }) = .empty;
    defer counts.deinit(a);
    var it = std.mem.splitScalar(u8, counts_in, '\n');
    while (it.next()) |l| {
        if (l.len == 0 and it.rest().len == 0 and it.peek() == null) break;
        var found = false;
        for (counts.items) |*c| {
            if (std.mem.eql(u8, c.line, l)) {
                c.n += 1;
                found = true;
                break;
            }
        }
        if (!found) try counts.append(a, .{ .line = l, .n = 1 });
    }
    var fit = std.mem.splitScalar(u8, from, '\n');
    while (fit.next()) |l| {
        if (l.len == 0 and fit.rest().len == 0 and fit.peek() == null) break;
        var consumed = false;
        for (counts.items) |*c| {
            if (c.n > 0 and std.mem.eql(u8, c.line, l)) {
                c.n -= 1;
                consumed = true;
                break;
            }
        }
        if (!consumed) {
            try out.append(a, try a.print(
                "{c} {s}",
                .{ mark, wire.headStr(l, 200) },
            ));
        }
    }
}

test "lineDiff marks both sides and counts repeats" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try std.testing.expectEqualStrings("", try lineDiff(a, "a\nb\nc", "a\nb\nc"));
    try std.testing.expectEqualStrings("- b", try lineDiff(a, "a\nb\nc", "a\nc"));
    try std.testing.expectEqualStrings("+ b", try lineDiff(a, "a\nc", "a\nb\nc"));
    try std.testing.expectEqualStrings("- b\n+ x", try lineDiff(a, "a\nb", "a\nx"));
    try std.testing.expectEqualStrings("- a", try lineDiff(a, "a\na", "a"));
    var many: std.ArrayList(u8) = .empty;
    for (0..30) |i| try many.appendSlice(a, try a.print("l{d}\n", .{i}));
    const d = try lineDiff(a, many.items, "");
    try std.testing.expect(std.mem.endsWith(u8, d, "[10 more line(s)]"));
    var n: usize = 1;
    for (d) |c| {
        if (c == '\n') n += 1;
    }
    try std.testing.expectEqual(@as(usize, 21), n);
}

test "lineDiff drops the trailing-empty line" {
    // splitting on "state-A\n" yields ONE line; the split-based port
    // used to emit a phantom `- ` row in contract diffs [ran: e2e probe,
    // Check notice showed `- ` between the baseline and now lines].
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try std.testing.expectEqualStrings("- state-A\n+ changed-v2", try lineDiff(a, "state-A\n", "changed-v2\n"));
    // a MIDDLE empty line is a real line (split keeps it); only the
    // final trailing artifact is dropped: "state-A\n\n" splits to
    // ["state-A", ""], and the trailing empty piece is not a line.
    try std.testing.expectEqualStrings("- state-A\n- \n+ changed-v2", try lineDiff(a, "state-A\n\n", "changed-v2\n"));
    try std.testing.expectEqualStrings("", try lineDiff(a, "x\n", "x\n"));
}

test "tail is char boundary safe" {
    try std.testing.expectEqualStrings("def", tail("abcdef", 3));
    const t = tail("ééééé", 3);
    try std.testing.expect(t.len % 2 == 0);
    try std.testing.expectEqualStrings("abc", tail("abc", 10));
}

test "validate names the problem" {
    const ok = [_]CheckCfg{.{ .name = "a", .kind = .gate, .command = "true", .timeout_s = 5 }};
    try std.testing.expect(validate(&ok) == null);
    const dup = [_]CheckCfg{
        .{ .name = "a", .kind = .gate, .command = "true", .timeout_s = 5 },
        .{ .name = "a", .kind = .flag, .command = "true", .timeout_s = 5 },
    };
    try std.testing.expect(std.mem.indexOf(u8, validate(&dup).?, "duplicate") != null);
    const empty_cmd = [_]CheckCfg{.{ .name = "a", .kind = .gate, .command = " ", .timeout_s = 5 }};
    try std.testing.expect(std.mem.indexOf(u8, validate(&empty_cmd).?, "empty command") != null);
    const zero = [_]CheckCfg{.{ .name = "a", .kind = .gate, .command = "true", .timeout_s = 0 }};
    try std.testing.expect(std.mem.indexOf(u8, validate(&zero).?, "timeout_s") != null);
    const bads = [_][]const u8{ "", "has space", "x/y", "é" };
    for (bads) |b| {
        const bad = [_]CheckCfg{.{ .name = b, .kind = .gate, .command = "true", .timeout_s = 5 }};
        try std.testing.expect(validate(&bad) != null);
    }
}

test "a check file parses and rejects unknown fields and kinds" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp_buf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrint(&tmp_buf, "/tmp/kabli-checks-file-{d}", .{std.c.getpid()});
    std.Io.Dir.cwd().createDirPath(io, dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const path = try a.print("{s}/c.toml", .{dir});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "[[check]]\nname=\"a\"\nkind=\"gate\"\ncommand=\"true\"\n" });
    const v = try loadFile(a, path);
    try std.testing.expectEqual(@as(usize, 1), v.len);
    try std.testing.expectEqual(@as(u64, 60), v[0].timeout_s);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "[[check]]\nname=\"a\"\nkind=\"nope\"\ncommand=\"true\"\n" });
    try std.testing.expectError(error.Parse, loadFile(a, path));
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "[[check]]\nname=\"a\"\nkind=\"gate\"\ncommand=\"true\"\nextra=1\n" });
    try std.testing.expectError(error.Parse, loadFile(a, path));
    const missing = try a.print("{s}/missing.toml", .{dir});
    try std.testing.expectError(error.Parse, loadFile(a, missing));
}

// Process tests. Each spawns a real shell.

fn tmpDir(tag: []const u8, buf: []u8) ![]const u8 {
    return try std.fmt.bufPrint(buf, "/tmp/kabli-checks-{s}-{d}", .{ tag, std.c.getpid() });
}

/// Remove a tmpDir helper's dir from /tmp. Every `tmpDir` call site must
/// pair with a `defer dropTmpDir(tag, &buf)` AFTER the test body: without
/// it, each `zig build test` run leaves one `/tmp/kabli-checks-*` dir per
/// call site (thousands accumulate; the no-junk-leak gate only scans the
/// repo, so /tmp rots silently).
fn dropTmpDir(tag: []const u8, buf: *[64]u8) void {
    const d = std.fmt.bufPrint(buf, "/tmp/kabli-checks-{s}-{d}", .{ tag, std.c.getpid() }) catch return;
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    std.Io.Dir.cwd().deleteTree(t.io(), d) catch {};
}

fn specOf(name: []const u8, kind: CheckKind, command: []const u8, timeout_s: u64) CheckCfg {
    return .{ .name = name, .kind = kind, .command = command, .timeout_s = timeout_s };
}

fn defaultTuning() config.Tuning {
    return .{};
}

test "a check reports exit code and both streams in order" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("streams", &dbuf);
    defer dropTmpDir("streams", &dbuf);
    var threaded0 = std.Io.Threaded.init(a, .{});
    std.Io.Dir.cwd().createDirPath(threaded0.io(), d) catch {};
    const c = specOf("c", .gate, "echo out; echo err 1>&2; exit 3", 10);
    const r = try runCheck(a, c, d, defaultTuning(), &.{}, null, null);
    try std.testing.expectEqual(@as(i32, 3), r.exit);
    try std.testing.expect(!r.timed_out);
    try std.testing.expectEqualStrings("out\nerr", std.mem.trim(u8, r.output, " \n\t\r"));
}

test "a check runs in the given directory" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("dir", &dbuf);
    defer dropTmpDir("dir", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    const marker = try a.print("{s}/marker.txt", .{d});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = marker, .data = "x" });
    const c = specOf("c", .gate, "ls marker.txt", 10);
    const r = try runCheck(a, c, d, defaultTuning(), &.{}, null, null);
    try std.testing.expectEqual(@as(i32, 0), r.exit);
    try std.testing.expectEqualStrings("marker.txt", std.mem.trim(u8, r.output, " \n\t\r"));
}

test "the environment is cleared except the passthrough" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("env", &dbuf);
    defer dropTmpDir("env", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    const c = specOf("c", .gate, "echo \"[$KABLI_CHECK_TEST_SECRET]\"", 10);
    const r = try runCheck(a, c, d, defaultTuning(), &.{}, null, null);
    try std.testing.expectEqualStrings("[]", std.mem.trim(u8, r.output, " \n\t\r"));
    var t = defaultTuning();
    const pass = [_][]const u8{"KABLI_CHECK_TEST_SECRET"};
    t.shell_env_passthrough = &pass;
    // Simulate the runner: a 1-entry parent env map, as main would pass
    // (the process Init.environ map). Only the passthrough name leaks in.
    var parent = std.process.Environ.Map.init(a);
    defer parent.deinit();
    try parent.put("KABLI_CHECK_TEST_SECRET", "leak-me");
    try parent.put("KABLI_CHECK_TEST_OTHER", "hidden");
    const r2 = try runCheck(a, c, d, t, &.{}, null, &parent);
    try std.testing.expectEqualStrings("[leak-me]", std.mem.trim(u8, r2.output, " \n\t\r"));
}

test "Record built with parent_env clears ambient env (engine wiring shape)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("wireenv", &dbuf);
    defer dropTmpDir("wireenv", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    var parent = std.process.Environ.Map.init(a);
    defer parent.deinit();
    try parent.put("KABLI_CHECK_WIRE_SECRET", "leak-me");
    const c = specOf("c", .gate, "echo \"[$KABLI_CHECK_WIRE_SECRET]\"", 10);
    // Production shape: Record carries parent_env from eng.ctx, env_map null,
    // passthrough empty. The child must see NO ambient var.
    var st = ChecksState{ .specs = &.{c}, .dir = d };
    defer st.deinit(a);
    var rec = Record{ .a = a, .io = io, .st = &st, .tuning = defaultTuning(), .secrets = &.{}, .parent_env = &parent };
    const r = try rec.runAndRecord(c);
    try std.testing.expectEqualStrings("[]", std.mem.trim(u8, r.output, " \n\t\r"));
}

test "output is masked" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("mask", &dbuf);
    defer dropTmpDir("mask", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    const c = specOf("c", .gate, "echo token=sk-secret-value-1234", 10);
    const secrets = [_][]const u8{"sk-secret-value-1234"};
    const r = try runCheck(a, c, d, defaultTuning(), &secrets, null, null);
    try std.testing.expect(std.mem.indexOf(u8, r.output, "sk-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, r.output, "[redacted]") != null);
}

test "a timeout kills the whole process group" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("timeout", &dbuf);
    defer dropTmpDir("timeout", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    const pidfile = try a.print("{s}/pid", .{d});
    const cmd = try a.print("sleep 300 & echo $! > {s}; wait", .{pidfile});
    const c = specOf("c", .gate, cmd, 1);
    const started_ns = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    const r = try runCheck(a, c, d, defaultTuning(), &.{}, null, null);
    try std.testing.expect(r.timed_out);
    try std.testing.expectEqual(@as(i32, -1), r.exit);
    try std.testing.expect(std.mem.indexOf(u8, r.output, "timed out after 1s") != null);
    // Bounded well under the command's own `sleep 300`, not under 4 s:
    // on loaded CI runners (spawn of /bin/sh + the 1 s timer + the group
    // kill can each stretch), a tight 4 s wall bound made this flaky
    // while proving nothing the 300 s bound doesn't already refute.
    try std.testing.expect(std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds - started_ns < 20 * std.time.ns_per_s);
    const pidtxt = std.Io.Dir.cwd().readFileAlloc(io, pidfile, a, .limited(64)) catch "";
    const pid = try std.fmt.parseInt(i32, std.mem.trim(u8, pidtxt, " \n\t\r"), 10);
    var alive = true;
    for (0..50) |_| {
        if (std.posix.kill(pid, @fromBackingInt(@intCast(0)))) |void_val| {
            _ = void_val;
            alive = true;
        } else |e| {
            alive = e != error.ProcessNotFound;
        }
        if (!alive) break;
        (std.Io.Clock.Duration{ .raw = .{ .nanoseconds = 100 * std.time.ns_per_ms }, .clock = .awake }).sleep(io) catch {};
    }
    if (alive) {
        const stat_path = try a.print("/proc/{d}/stat", .{pid});
        const stat = std.Io.Dir.cwd().readFileAlloc(io, stat_path, a, .limited(4096)) catch "";
        try std.testing.expect(std.mem.indexOf(u8, stat, ") Z ") != null or stat.len == 0);
    }
}

test "very large output is capped without hanging" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("big", &dbuf);
    defer dropTmpDir("big", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    const c = specOf("c", .gate, "yes x | head -c 3000000", 30);
    const r = try runCheck(a, c, d, defaultTuning(), &.{}, null, null);
    try std.testing.expect(r.output.len < CAPTURE_CAP + 100);
    try std.testing.expect(std.mem.indexOf(u8, r.output, "[output truncated at 1 MiB]") != null);
}

test "an endless writer is cut off by the capture limit" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("endless", &dbuf);
    defer dropTmpDir("endless", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    const c = specOf("c", .gate, "yes x", 30);
    const started_ns = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    const r = try runCheck(a, c, d, defaultTuning(), &.{}, null, null);
    try std.testing.expect(!r.timed_out);
    try std.testing.expect(std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds - started_ns < 10 * std.time.ns_per_s);
    try std.testing.expect(std.mem.indexOf(u8, r.output, "[output truncated at 1 MiB]") != null);
}

test "a command that cannot start is a failed result" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [64]u8 = undefined;
    const d = try tmpDir("nostart", &dbuf);
    defer dropTmpDir("nostart", &dbuf);
    var threaded = std.Io.Threaded.init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();
    std.Io.Dir.cwd().createDirPath(io, d) catch {};
    var t = defaultTuning();
    t.shell_bin = "/nonexistent-shell-kabli";
    const r = try runCheck(a, specOf("c", .gate, "true", 5), d, t, &.{}, null, null);
    try std.testing.expectEqual(@as(i32, -1), r.exit);
    try std.testing.expect(std.mem.indexOf(u8, r.output, "cannot start") != null);
}

// The run-side state machine: ChecksState, run_and_record and the four entry points the turn loop drives: baseline, after_write, refusal, finalize. Engine is NOT taken (checks cannot import engine: the dependency runs the other way); these functions take their inputs flat. ----

const rollout_mod = @import("rollout.zig");

pub const BaselineEntry = struct { exit: i32, output: []const u8 };

pub const ChecksState = struct {
    specs: []const CheckCfg = &.{},
    dir: ?[]const u8 = null,
    baseline: std.StringHashMapUnmanaged(BaselineEntry) = .{},
    baselined: bool = false,
    results: std.StringHashMapUnmanaged(CheckResult) = .{},
    /// contracts named in the last note, so a note is sent only when this
    /// set changes (last_moved)
    last_moved: []const []const u8 = &.{},
    /// something may have changed since the gates last ran (true until they
    /// have run once)
    dirty: bool = true,
    /// the run stopped on a limit (time budget) before the gate could run:
    /// the detail JSON says so, so "no results" is not read as "passed"
    skipped: bool = false,

    pub fn deinit(self: *ChecksState, a: Allocator) void {
        self.baseline.deinit(a);
        self.results.deinit(a);
    }

    pub fn dirOf(self: *const ChecksState) []const u8 {
        return self.dir orelse ".";
    }

    pub fn ofKind(self: *const ChecksState, a: Allocator, kind: CheckKind) Allocator.Error![]CheckCfg {
        var out: std.ArrayList(CheckCfg) = .empty;
        for (self.specs) |s| {
            if (s.kind == kind) try out.append(a, s);
        }
        return out.toOwnedSlice(a);
    }

    /// results_json — the compact test view (definition order).
    pub fn resultsJson(self: *ChecksState, a: Allocator) Allocator.Error!std.json.Value {
        var list = std.json.Array.init(a);
        for (self.specs) |s| {
            if (self.results.get(s.name)) |r| {
                var o = try std.json.ObjectMap.init(a, &.{}, &.{});
                try o.put(a, "name", .{ .string = r.name });
                try o.put(a, "kind", .{ .string = r.kind.asStr() });
                try o.put(a, "exit", .{ .integer = r.exit });
                if (r.changed) |c| try o.put(a, "changed", .{ .bool = c });
                try list.append(.{ .object = o });
            }
        }
        return .{ .array = list };
    }

    /// detail_json — what `--checks-out` writes.
    pub fn detailJson(self: *ChecksState, a: Allocator, tail_chars: usize) Allocator.Error!std.json.Value {
        var list = std.json.Array.init(a);
        for (self.specs) |s| {
            if (self.results.get(s.name)) |r| {
                var o = try std.json.ObjectMap.init(a, &.{}, &.{});
                try o.put(a, "name", .{ .string = r.name });
                try o.put(a, "kind", .{ .string = r.kind.asStr() });
                try o.put(a, "exit", .{ .integer = r.exit });
                try o.put(a, "timed_out", .{ .bool = r.timed_out });
                if (r.changed) |c| try o.put(a, "changed", .{ .bool = c }) else try o.put(a, "changed", .null);
                try o.put(a, "duration_ms", .{ .integer = @intCast(r.duration_ms) });
                try o.put(a, "output", .{ .string = tail(r.output, tail_chars) });
                try list.append(.{ .object = o });
            }
        }
        var base = try std.json.ObjectMap.init(a, &.{}, &.{});
        for (self.specs) |s| {
            if (self.baseline.get(s.name)) |b| {
                var bo = try std.json.ObjectMap.init(a, &.{}, &.{});
                try bo.put(a, "exit", .{ .integer = b.exit });
                try bo.put(a, "output", .{ .string = tail(b.output, tail_chars) });
                try base.put(a, s.name, .{ .object = bo });
            }
        }
        var root = try std.json.ObjectMap.init(a, &.{}, &.{});
        try root.put(a, "results", .{ .array = list });
        try root.put(a, "baseline", .{ .object = base });
        if (self.skipped) {
            try root.put(a, "skipped", .{ .string = "the run stopped at its time limit before the gate ran" });
        }
        return .{ .object = root };
    }
};

/// the record for one check, plus the caller-owned context.
/// `env_map`/`parent_env` are the process-environment seams (main owns them).
pub const Record = struct {
    a: Allocator,
    io: std.Io,
    st: *ChecksState,
    tuning: config.Tuning,
    secrets: []const []const u8,
    roll: ?*rollout_mod.Rollout = null,
    env_map: ?*const std.process.Environ.Map = null,
    parent_env: ?*const std.process.Environ.Map = null,

    /// run_and_record
    pub fn runAndRecord(self: *Record, spec: CheckCfg) !CheckResult {
        var r = try runCheck(self.a, spec, self.st.dirOf(), self.tuning, self.secrets, self.env_map, self.parent_env);
        if (spec.kind == .contract) {
            r.changed = false;
            if (self.st.baseline.get(spec.name)) |b| {
                r.changed = b.exit != r.exit or !std.mem.eql(u8, b.output, r.output);
            } else r.changed = true; // no baseline recorded — counts as moved
        }
        // log_result: the session-log half only (the UI
        // half was folded into note_check's row)
        if (self.roll) |rl| {
            rl.noteCheck(self.io, r.name, r.kind.asStr(), r.exit, r.timed_out, r.changed, r.duration_ms, tail(r.output, self.tuning.shell_inflight_chars));
        }
        try self.st.results.put(self.a, r.name, r);
        return r;
    }

    /// baseline — every contract once, before the first
    /// request. A failing command's baseline is whatever it printed.
    pub fn baseline(self: *Record) !void {
        if (self.st.baselined) return;
        self.st.baselined = true;
        if (self.st.dir == null) self.st.dir = ".";
        const specs = try self.st.ofKind(self.a, .contract);
        for (specs) |s| {
            const r = try self.runAndRecord(s);
            try self.st.baseline.put(self.a, s.name, .{ .exit = r.exit, .output = r.output });
            if (self.st.results.getPtr(s.name)) |stored| stored.changed = false;
        }
    }

    pub const Moved = struct { name: []const u8, what: []const u8 };

    /// moved_contracts
    pub fn movedContracts(self: *Record) ![]Moved {
        var out: std.ArrayList(Moved) = .empty;
        const specs = try self.st.ofKind(self.a, .contract);
        for (specs) |s| {
            const r = try self.runAndRecord(s);
            if (r.changed == true) {
                const b = self.st.baseline.get(s.name) orelse BaselineEntry{ .exit = 0, .output = "" };
                var what = try lineDiff(self.a, b.output, r.output);
                if (b.exit != r.exit) {
                    what = try self.a.print("exit code {d} -> {d}\n{s}", .{ b.exit, r.exit, what });
                }
                try out.append(self.a, .{ .name = s.name, .what = what });
            }
        }
        return out.toOwnedSlice(self.a);
    }

    /// after_write — the note only when the MOVED SET changed.
    pub fn afterWrite(self: *Record) !?[]const u8 {
        self.st.dirty = true;
        const moved = try self.movedContracts();
        var names: std.ArrayList([]const u8) = .empty;
        for (moved) |m| try names.append(self.a, m.name);
        if (sameStrings(names.items, self.st.last_moved)) return null;
        self.st.last_moved = names.items;
        if (moved.len == 0) return null;
        var s: std.ArrayList(u8) = .empty;
        try s.appendSlice(self.a, "[Check notice: a contract no longer matches its baseline.");
        for (moved) |m| {
            try s.appendSlice(self.a, "\n- `");
            try s.appendSlice(self.a, m.name);
            try s.appendSlice(self.a, "` changed:\n");
            try s.appendSlice(self.a, m.what);
        }
        try s.appendSlice(self.a, "\nRestore it, or say in your result why the change is required.]");
        return try s.toOwnedSlice(self.a);
    }

    /// refusal — contracts first; gates run only once every
    /// contract is restored. Some(msg) refuses the model's result.
    pub fn refusal(self: *Record) !?[]const u8 {
        const tail_chars = self.tuning.shell_inflight_chars;
        const moved = try self.movedContracts();
        if (moved.len > 0) {
            var s: std.ArrayList(u8) = .empty;
            try s.appendSlice(self.a, "checks failed — the result is not accepted yet.");
            for (moved) |m| {
                try s.appendSlice(self.a, "\n- contract `");
                try s.appendSlice(self.a, m.name);
                try s.appendSlice(self.a, "` changed:\n");
                try s.appendSlice(self.a, m.what);
            }
            try s.appendSlice(self.a, "\n(gates not run until the contracts are restored)");
            return try s.toOwnedSlice(self.a);
        }
        const gates = try self.st.ofKind(self.a, .gate);
        var failures: std.ArrayList(u8) = .empty;
        for (gates) |g| {
            const r = try self.runAndRecord(g);
            if (r.exit != 0 or r.timed_out) {
                const one = try self.a.print("- gate `{s}` {s}:\n{s}", .{
                    r.name,
                    if (r.timed_out) "timed out" else if (r.exit != 0) "nonzero exit" else "ok",
                    tail(r.output, tail_chars),
                });
                if (failures.items.len > 0) try failures.appendSlice(self.a, "\n");
                try failures.appendSlice(self.a, one);
            }
        }
        self.st.dirty = false;
        if (failures.items.len == 0) return null;
        return try self.a.print("checks failed — the result is not accepted yet.\n{s}", .{failures.items});
    }

    /// finalize — bring results up to date (only if dirty),
    /// then run the flags once. Never refuses.
    pub fn finalize(self: *Record) !void {
        const flags = try self.st.ofKind(self.a, .flag);
        if (self.st.dirty) {
            _ = try self.movedContracts();
            const gates = try self.st.ofKind(self.a, .gate);
            for (gates) |g| _ = try self.runAndRecord(g);
            self.st.dirty = false;
        }
        for (flags) |f| _ = try self.runAndRecord(f);
    }
};

fn sameStrings(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (!std.mem.eql(u8, x, y)) return false;
    }
    return true;
}

// state-machine tests (the run-side half) ----

const testing = std.testing;

test "baseline records contracts and after_write notes only on a real move" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "one\n" });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var st = ChecksState{ .specs = &.{specOf("c", .contract, "cat f", 10)}, .dirty = true };
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(testing.io, &tbuf);
    st.dir = tbuf[0..tn];
    var rec = Record{ .a = a, .io = testing.io, .st = &st, .tuning = defaultTuning(), .secrets = &.{} };
    try rec.baseline();
    try testing.expectEqual(@as(?bool, false), st.results.get("c").?.changed);
    // nothing moved yet: after_write is silent
    try testing.expectEqual(@as(?[]const u8, null), try rec.afterWrite());
    // move the tree: now the contract changed
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "two\n" });
    const note = (try rec.afterWrite()).?;
    try testing.expect(std.mem.indexOf(u8, note, "`c` changed") != null);
    try testing.expect(std.mem.indexOf(u8, note, "- one") != null);
    try testing.expect(std.mem.indexOf(u8, note, "+ two") != null);
    // the SAME moved set again: no new note (note only on set change)
    try testing.expectEqual(@as(?[]const u8, null), try rec.afterWrite());
}

test "refusal: broken contract blocks gates from running" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "one\n" });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var st = ChecksState{
        .specs = &.{ specOf("c", .contract, "cat f", 10), specOf("g", .gate, "test -f f", 10) },
        .dirty = true,
    };
    var rec = Record{ .a = a, .io = testing.io, .st = &st, .tuning = defaultTuning(), .secrets = &.{} };
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(testing.io, &tbuf);
    st.dir = tbuf[0..tn];
    try rec.baseline();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "two\n" });
    const msg = (try rec.refusal()).?;
    try testing.expect(std.mem.indexOf(u8, msg, "contract `c` changed") != null);
    // gates were NOT consulted: no result row for `g` yet
    try testing.expect(st.results.get("g") == null);
    // restore the contract, refusal passes and the gate now runs
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "one\n" });
    try testing.expectEqual(@as(?[]const u8, null), try rec.refusal());
    try testing.expect(st.results.get("g") != null);
}

test "finalize runs flags once and never refuses" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var st = ChecksState{
        .specs = &.{specOf("flag1", .flag, "echo hi", 10)},
        .dirty = false,
    };
    var rec = Record{ .a = a, .io = testing.io, .st = &st, .tuning = defaultTuning(), .secrets = &.{} };
    try rec.finalize();
    const r = st.results.get("flag1").?;
    try testing.expectEqual(@as(i32, 0), r.exit);
    try testing.expectEqualStrings("hi\n", r.output);
    // a broken gate still finalizes: finalize never fails the run
    var st2 = ChecksState{
        .specs = &.{specOf("bad", .gate, "exit 3", 10)},
        .dirty = true,
    };
    var rec2 = Record{ .a = a, .io = testing.io, .st = &st2, .tuning = defaultTuning(), .secrets = &.{} };
    try rec2.finalize();
    try testing.expectEqual(@as(i32, 3), st2.results.get("bad").?.exit);
}

test "detail_json carries tails and baselines" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var st = ChecksState{ .specs = &.{specOf("c", .contract, "echo hello", 10)}, .dirty = true };
    var rec = Record{ .a = a, .io = testing.io, .st = &st, .tuning = defaultTuning(), .secrets = &.{} };
    try rec.baseline();
    const v = try st.detailJson(a, 100);
    var w: std.Io.Writer.Allocating = .init(a);
    // render via the stringify glue used by tests elsewhere
    var s = std.json.Stringify{ .writer = &w.writer };
    try s.write(v);
    const txt = w.written();
    try testing.expect(std.mem.indexOf(u8, txt, "\"baseline\"") != null);
    try testing.expect(std.mem.indexOf(u8, txt, "hello") != null);
    try testing.expect(std.mem.indexOf(u8, txt, "\"changed\":false") != null);
}
