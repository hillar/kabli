//! blurb: The persistent shell tool.
//! tools_shell.zig — the persistent-shell
//! engine (types, pure helpers, spawn/reader thread/run loop, process
//! tests).
const std = @import("std");
const posix = std.posix;
const engine = @import("engine.zig");
const config = @import("config.zig");
const wire = @import("wire.zig");
const proc_claim = @import("proc_claim.zig");

/// Lines held between commands. Bounds the memory a background job can pin.
pub const output_queue_lines: usize = 1024;
/// How often a running command re-reads the cancel flag (latency bound only).
pub const cancel_poll_ms: u64 = 100;
/// How often the orphan reaper polls for an exited child.
pub const reap_interval_ms: u64 = 100;

pub const CmdOut = struct {
    text: []u8,
    cwd: ?[]u8,
    rc: ?i32,
    timed_out: bool,
    /// Stopped by the operator's cancel, not by the deadline. Distinct from
    /// `timed_out`: a timeout is the command's fault, a cancel is the
    /// operator's choice.
    cancelled: bool,

    pub fn deinit(out: *CmdOut, gpa: std.mem.Allocator) void {
        gpa.free(out.text);
        if (out.cwd) |c| gpa.free(c);
        out.text = &.{};
        out.cwd = null;
    }
};

/// Children this process owns and reaps itself (the persistent shell and
/// MCP server children). The orphan reaper must never touch these: stealing
/// an exit status turns a clean child exit into ECHILD in whoever waited.
pub const claimChild = proc_claim.claim;
pub const releaseChild = proc_claim.release;

/// Single-quote a path for safe interpolation into a shell script line.
pub fn sq(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.append(gpa, '\'');
    for (path) |ch| {
        if (ch == '\'') {
            try out.appendSlice(gpa, "'\\''");
        } else {
            try out.append(gpa, ch);
        }
    }
    try out.append(gpa, '\'');
    return out.toOwnedSlice(gpa);
}

/// Same alphabet and padding as the hand-rolled encoder (and std):
/// the wire script decodes with busybox/GNU `base64 -d` (or `-D`), so the
/// output must be standard base64 with `=` padding.
pub fn b64Encode(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    const T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.ensureTotalCapacity(gpa, (data.len + 2) / 3 * 4);
    var i: usize = 0;
    while (i < data.len) : (i += 3) {
        const b0: u32 = data[i];
        const b1: u32 = if (i + 1 < data.len) data[i + 1] else 0;
        const b2: u32 = if (i + 2 < data.len) data[i + 2] else 0;
        const n: u32 = (b0 << 16) | (b1 << 8) | b2;
        out.appendAssumeCapacity(T[(n >> 18) & 63]);
        out.appendAssumeCapacity(T[(n >> 12) & 63]);
        out.appendAssumeCapacity(if (i + 1 < data.len) T[(n >> 6) & 63] else '=');
        out.appendAssumeCapacity(if (i + 2 < data.len) T[n & 63] else '=');
    }
    return out.toOwnedSlice(gpa);
}

/// Smallest index >= cut that is a UTF-8 codepoint boundary (/// `is_char_boundary` loop, moving forward).
pub fn nextCharBoundary(s: []const u8, cut_in: usize) usize {
    var cut = cut_in;
    while (cut < s.len and (s[cut] & 0xC0) == 0x80) cut += 1;
    return cut;
}

/// Unpredictable per-command end tag: a sequential counter alone would let an
/// earlier command's background job print a future tag and forge this
/// command's rc. pid + subsec-nanos + counter is unguessable enough.
pub fn endTag(buf: []u8, nonce: u32) []const u8 {
    const pid = std.c.getpid();
    const ts = std.Io.Timestamp.now(std.testing.io, .awake);
    const nanos: u32 = @intCast(@mod(ts.nanoseconds, 1_000_000_000));
    return std.fmt.bufPrint(buf, "__KABLI_{d}_{d}_{d}_END__", .{ pid, nanos, nonce }) catch unreachable;
}

pub const cwd_tag = "__KABLI_CWD__";

/// The wire script: decode base64 payload, cd, eval, print cwd + rc tags.
/// Fixed error strings (rc 7 = cwd unreachable, rc 99 = decode
/// failure; `__al_*` vars are unset so one command's plaintext cannot leak
/// into the next through the persistent shell's variable table).
pub fn wireScript(gpa: std.mem.Allocator, cwd: []const u8, user_cmd: []const u8, tag: []const u8, status_path: []const u8) ![]u8 {
    const qcwd = try sq(gpa, cwd);
    defer gpa.free(qcwd);
    const script = try gpa.print("cd {s} 2>/dev/null\n{s}\n", .{ qcwd, user_cmd });
    defer gpa.free(script);
    const b64 = try b64Encode(gpa, script);
    defer gpa.free(b64);
    const qstatus = try sq(gpa, status_path);
    defer gpa.free(qstatus);
    // Status (cwd + rc) is written to an OUT-OF-BAND file, never the shared
    // stdout: a background process writing without a trailing newline would
    // splice its bytes onto a tag line here and the cwd would be lost (the
    // observed `exit=0; cwd=unknown`). A file cannot interleave with the
    // pipe. Then the end tag (rc echoed only as a sentinel the loop watches)
    // prints last on stdout so the reader knows the command finished.
    return gpa.print(
        "__al_b64='{s}'; __al_dec=$(printf '%s' \"$__al_b64\" | base64 -d 2>/dev/null || printf '%s' \"$__al_b64\" | base64 -D 2>/dev/null); cd {s} 2>/dev/null; __al_cd=$?; if [ -z \"$__al_dec\" ]; then echo 'kabli: base64 decode failed, command skipped'; __al_rc=99; elif [ \"$__al_cd\" != 0 ]; then echo 'kabli: cwd unreachable, command skipped (still in previous dir)'; __al_rc=7; else eval \"$__al_dec\" 2>&1; __al_rc=$?; fi; unset __al_b64 __al_dec __al_cd; {{ umask 077; printf '%s\\n%s\\n' \"$(pwd)\" \"$__al_rc\" > {s}; }} 2>/dev/null; printf '%s\\n' {s}\n",
        .{ b64, qcwd, qstatus, tag },
    );
}

/// Shared tail-trim + exit-line rendering for shell-backed tools (the shell
/// tool itself and text-defined tools): the in-flight cap here,
/// truncate_result's history cap applies at ingest.
pub fn renderOutput(
    gpa: std.mem.Allocator,
    text_in: []const u8,
    rc_in: ?i32,
    timed_out: bool,
    max: usize,
    cwd: ?[]const u8,
) !engine.ToolResult {
    var text = text_in;
    var owned: ?[]u8 = null;
    defer if (owned) |o| gpa.free(o);
    if (text.len > max) {
        const cut = nextCharBoundary(text, text.len - max);
        owned = try gpa.print("[trimmed to tail]\n{s}", .{text[cut..]});
        text = owned.?;
    }
    // The exit code rides the result as text for the model and the log. When
    // the out-of-band status file could not be read, `rc` is null and the
    // line says `exit=unknown` — never a defaulted number. A model that sees
    // "unknown" checks; a model that sees "0" moves on. The line is never
    // omitted.
    const rc_str = if (rc_in) |rc| try gpa.print("{d}", .{rc}) else try gpa.dupe(u8, "unknown");
    defer gpa.free(rc_str);
    const content = try gpa.print("{s}\n[exit={s}; cwd={s}{s}]", .{
        text,
        rc_str,
        cwd orelse "unknown",
        if (timed_out) ", TIMEOUT" else "",
    });
    return .{
        .content = content,
        .ok = (rc_in orelse -1) == 0 and !timed_out,
        // NOT self-capped: shell output is trimmed to its tail above without
        // a consequence marker, so the dispatcher's marker is still wanted.
        .self_capped = false,
    };
}

test "b64 matches std" {
    const gpa = std.testing.allocator;
    const cases = [_]struct { in: []const u8, want: []const u8 }{
        .{ .in = "", .want = "" },
        .{ .in = "f", .want = "Zg==" },
        .{ .in = "fo", .want = "Zm8=" },
        .{ .in = "foo", .want = "Zm9v" },
        .{ .in = "foob", .want = "Zm9vYg==" },
        .{ .in = "hello world", .want = "aGVsbG8gd29ybGQ=" },
    };
    for (cases) |c| {
        const got = try b64Encode(gpa, c.in);
        defer gpa.free(got);
        try std.testing.expectEqualStrings(c.want, got);
    }
}

test "quotes single quotes" {
    const gpa = std.testing.allocator;
    const got = try sq(gpa, "/tmp/a'b");
    defer gpa.free(got);
    try std.testing.expectEqualStrings("'/tmp/a'\\''b'", got);
}

test "end tag embeds pid nanos nonce" {
    var buf: [64]u8 = undefined;
    const t1 = endTag(&buf, 1);
    try std.testing.expect(std.mem.startsWith(u8, t1, "__KABLI_"));
    try std.testing.expect(std.mem.endsWith(u8, t1, "_1_END__"));
    const t2 = endTag(&buf, 2);
    try std.testing.expect(std.mem.endsWith(u8, t2, "_2_END__"));
}

test "char boundary moves forward to a codepoint start" {
    // is_char_boundary rule: a cut AT a codepoint start is already legal
    // ("é" starts at index 1, so it stays 1); a cut INSIDE it (index 2,
    // the continuation byte) advances to the next start (3).
    try std.testing.expectEqual(@as(usize, 1), nextCharBoundary("aéz", 1));
    try std.testing.expectEqual(@as(usize, 3), nextCharBoundary("aéz", 2));
    try std.testing.expectEqual(@as(usize, 1), nextCharBoundary("abc", 1));
}

test "render output trims to tail and reports exit" {
    const gpa = std.testing.allocator;
    const r = try renderOutput(gpa, "hello", 0, false, 3, null);
    defer gpa.free(r.content);
    try std.testing.expect(std.mem.indexOf(u8, r.content, "[trimmed to tail]") != null);
    try std.testing.expect(std.mem.endsWith(u8, r.content, "[exit=0; cwd=unknown]"));
    try std.testing.expect(r.ok);
    const r2 = try renderOutput(gpa, "boom", 3, true, 100, null);
    defer gpa.free(r2.content);
    try std.testing.expect(std.mem.endsWith(u8, r2.content, "[exit=3; cwd=unknown, TIMEOUT]"));
    try std.testing.expect(!r2.ok);
    try std.testing.expect(!r2.self_capped);
}

test "a failing shell result carries its exit code and its working directory" {
    const gpa = std.testing.allocator;
    // the tool's own cwd value, not an assumption: [exit=N; cwd=…]
    const r = try renderOutput(gpa, "boom", 3, false, 100, "/work/a");
    defer gpa.free(r.content);
    try std.testing.expect(std.mem.endsWith(u8, r.content, "[exit=3; cwd=/work/a]"));
    // a tool that cannot know its working directory must not omit the line
    const r2 = try renderOutput(gpa, "boom", 3, false, 100, null);
    defer gpa.free(r2.content);
    try std.testing.expect(std.mem.endsWith(u8, r2.content, "[exit=3; cwd=unknown]"));
    // a passing exit carries the same shape
    const r3 = try renderOutput(gpa, "fine", 0, false, 100, "/work/a");
    defer gpa.free(r3.content);
    try std.testing.expect(std.mem.endsWith(u8, r3.content, "[exit=0; cwd=/work/a]"));
}

// Persistent process engine + ShellTool. No async runtime: a reader thread feeds a bounded line ring; the run loop polls it (100 ms cancel-latency bound). ----

const Allocator = std.mem.Allocator;
const ToolResult = engine.ToolResult;

/// 0.17's std.Io.Mutex demands an Io on BOTH sides (futex wake). These
/// tables are held for nanoseconds; an io-free spin lock is the honest fit
/// (std.atomic only).
const SpinLock = struct {
    flag: std.atomic.Value(bool) = .{ .raw = false },
    fn lock(self: *SpinLock) void {
        while (self.flag.cmpxchgStrong(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }
    fn unlock(self: *SpinLock) void {
        _ = self.flag.swap(false, .release);
    }
};

pub const Shell = struct {
    pub const Ring = struct {
        mutex: SpinLock = .{},
        // deque over fixed slots: a ring buffer — popping the
        // FRONT of an ArrayList is a 1024-slot memmove per line, which let
        // the reader outrun the consumer and drop the END tag itself
        slots: [output_queue_lines]?[]u8 = @splat(null),
        head: usize = 0,
        tail: usize = 0,
        count: usize = 0,
        dropped: usize = 0,
        eof: bool = false, // reader hit EOF: the shell died
        file: ?std.Io.File = null, // the read end, for the reader thread
        alloc: Allocator,

        pub fn setFile(self: *Ring, f: std.Io.File) void {
            self.file = f;
        }
        pub fn getFile(self: *Ring) ?std.Io.File {
            return self.file;
        }
        pub fn swapDropped(self: *Ring) usize {
            self.mutex.lock();
            defer self.mutex.unlock();
            const d = self.dropped;
            self.dropped = 0;
            return d;
        }
        pub fn deinit(self: *Ring) void {
            for (0..output_queue_lines) |k| {
                if (self.slots[k]) |l| self.alloc.free(l);
                self.slots[k] = null;
            }
            self.head = 0;
            self.tail = 0;
            self.count = 0;
        }

        // Takes ownership of `owned`: an allocator-owned line (the reader
        // dupes it into the ring allocator). Full queue means the OLDEST
        // line is freed here and counted as dropped — the caller never
        // frees. Evicting the oldest (not the new line) keeps the end tag
        // readable after a chatty burst: the tag arrives last, so a
        // full-ring burst used to swallow it and the consumer waited out
        // the whole deadline — a false timeout that reset the shell and
        // lost cwd. The deque comment above names that original shape.
        fn push(self: *Ring, owned: []u8) void {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (self.count >= output_queue_lines) {
                if (self.slots[self.head]) |old| self.alloc.free(old);
                self.slots[self.head] = null;
                self.head = (self.head + 1) % output_queue_lines;
                self.count -= 1;
                self.dropped += 1;
            }
            self.slots[self.tail] = owned;
            self.tail = (self.tail + 1) % output_queue_lines;
            self.count += 1;
        }

        fn drain(self: *Ring) [][]u8 {
            self.mutex.lock();
            defer self.mutex.unlock();
            const out = self.alloc.alloc([]u8, self.count) catch return &.{};
            for (0..self.count) |k| {
                const idx = (self.head + k) % output_queue_lines;
                out[k] = self.slots[idx].?;
                self.slots[idx] = null; // moved out
            }
            self.head = 0;
            self.tail = 0;
            self.count = 0;
            return out;
        }
        // contract: the caller frees the returned array with ring alloc
        // (each line it iterates, and the array itself — round-5 fix).

        fn popLine(self: *Ring) ?[]u8 {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (self.count == 0) return null;
            const line = self.slots[self.head].?;
            self.slots[self.head] = null;
            self.head = (self.head + 1) % output_queue_lines;
            self.count -= 1;
            return line;
        }

        fn isEof(self: *Ring) bool {
            self.mutex.lock();
            defer self.mutex.unlock();
            return self.eof;
        }
    };

    pub const Reader = struct {
        ring: *Ring,
        // The read handle closes when the child dies (or reset kills it),
        // which ends takeDelimiterExclusive with an error → thread exits.
        io: std.Io,

        fn run(self: *Reader) void {
            // Every exit path — including an allocation failure mid-line —
            // must end with eof=true: a thread that dies silently leaves a
            // ring that never reports dead, and the run lies about a
            // timeout instead of reporting the shell's death.
            defer self.markEof();
            self.readAll();
        }

        fn markEof(self: *Reader) void {
            self.ring.mutex.lock();
            self.ring.eof = true;
            self.ring.mutex.unlock();
        }

        fn readAll(self: *Reader) void {
            const file = self.ring.getFile() orelse return;
            var chunk: [4096]u8 = undefined;
            var carry: std.ArrayList(u8) = .empty;
            defer carry.deinit(self.ring.alloc);
            // raw blocking reads (std.c): the Io.Reader interface returned
            // empty lines forever on this pipe (probe-proven), and c.read is
            // exactly what a line-reader does underneath.
            while (true) {
                const n = std.c.read(file.handle, &chunk, chunk.len);
                if (n <= 0) break; // EOF / post-kill error: the pipe is gone
                carry.appendSlice(self.ring.alloc, chunk[0..@intCast(n)]) catch break;
                while (std.mem.indexOfScalar(u8, carry.items, '\n')) |nl| {
                    const line = self.ring.alloc.dupe(u8, carry.items[0..nl]) catch return;
                    self.ring.push(line);
                    carry.replaceRange(self.ring.alloc, 0, nl + 1, &.{}) catch return;
                }
            }
            // A line reader yields a final unterminated line; dropping the
            // carry lost the last line of any command that ends without \n
            // (printf, echo -n) — and with it, a concatenated tag.
            if (carry.items.len > 0) {
                const line = self.ring.alloc.dupe(u8, carry.items) catch return;
                self.ring.push(line);
            }
        }
    };

    pub const Running = struct {
        child: std.process.Child,
        stdin_file: std.Io.File,
        ring: *Ring,
        thread: std.Thread,
        nonce: u32 = 0,
    };

    inner: ?*Running = null,
    /// The allocator for every ring-owned line. Two threads touch the ring
    /// (the reader and the run loop), so the default is a thread-safe
    /// allocator — never the caller's arena. Tests inject the leak-checking
    /// allocator.
    ring_alloc: Allocator = std.heap.c_allocator,
    /// the last ring after a reset, kept alive so the run
    /// that was cancelled can still report its dropped-line count
    last_ring: ?*Ring = null,
    parent_environ: ?*const std.process.Environ.Map = null,
    /// The output head a dying shell had already printed, set by
    /// runWithCancel right before it returns error.ShellDied (/// puts the same text in the tool result). Owned by the run's
    /// allocator; consumed by the tool wrapper in the same call.
    died_head: ?[]const u8 = null,
    /// Where per-call status files live: "<session_dir>/.status" when the run
    /// has a session dir, else a per-user temp fallback. Set by the engine
    /// wrapper from engine.session_dir; empty means "use the temp fallback".
    status_dir: []const u8 = "",

    /// The directory the out-of-band status files live in. The wrapper (this
    /// tool) creates "<dir>/.status" with mode 0700 once; the status files
    /// themselves are 0600 (created by the shell's redirect under umask 077,
    /// enforced below). Kept under the run dir so a future Landlock rule that
    /// grants the shell write access to it is narrow.
    fn statusDir(self: *const Shell) []const u8 {
        if (self.status_dir.len > 0) return self.status_dir;
        return "/tmp";
    }

    pub fn reset(self: *Shell, io: std.Io) void {
        const r = self.inner orelse return;
        self.inner = null;
        const pid: posix.pid_t = r.child.id orelse 0;
        if (pid != 0) {
            releaseChild(@intCast(pid));
            // kill the WHOLE group so backgrounded jobs die with the shell
            _ = std.c.kill(-pid, std.c.SIG.KILL);
        }
        // The kill above ends the child's write ends: the reader sees EOF and
        // exits; join is safe. Child.wait reaps AND closes the pipe fds —
        // closing them by hand here would double-close underneath it.
        r.thread.join();
        _ = std.process.Child.wait(&r.child, io) catch {};
        if (self.last_ring) |old| old.deinit();
        self.last_ring = r.ring;
    }

    fn ensure(self: *Shell, a: Allocator, io: std.Io, cwd: []const u8, tuning: config.Tuning) !void {
        if (self.inner) |r| {
            if (!r.ring.isEof()) return; // still alive
            self.reset(io);
        }
        var env_map: std.process.Environ.Map = .init(a);
        if (self.parent_environ) |pe| {
            for (tuning.shell_env_passthrough) |name| {
                if (pe.get(name)) |v| try env_map.put(name, v);
            }
        }
        const child = try std.process.spawn(io, .{
            .argv = &.{ tuning.shell_bin, "-s" }, // -s: read commands from stdin (non-interactive, no prompt noise)
            .cwd = .{ .path = cwd },
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .ignore,
            .environ_map = &env_map,
            .pgid = 0, // own process group (process_group(0))
        });
        const pid = child.id orelse 0;
        claimChild(@intCast(pid));
        const ring = try a.create(Ring);
        ring.* = .{ .alloc = self.ring_alloc };
        ring.setFile(child.stdout.?);
        const rdr = try a.create(Reader);
        rdr.* = .{ .ring = ring, .io = io };
        const thread = try std.Thread.spawn(.{}, Reader.run, .{rdr});
        self.inner = try a.create(Running);
        self.inner.?.* = .{
            .child = child,
            .stdin_file = child.stdin.?,
            .ring = ring,
            .thread = thread,
        };
    }

    pub fn runWithCancel(
        self: *Shell,
        a: Allocator,
        io: std.Io,
        cwd: []const u8,
        user_cmd: []const u8,
        timeout_ms: u64,
        tuning: config.Tuning,
        cancel: ?*std.atomic.Value(bool),
    ) !CmdOut {
        try self.ensure(a, io, cwd, tuning);
        const r = self.inner.?;
        // stale lines from previous background jobs: capped appendix AFTER
        // the real output so a chatty daemon can never crowd out the answer
        const stale_lines = r.ring.drain();
        defer r.ring.alloc.free(stale_lines); // round-5: the slice array itself is ring-alloc-owned (drain allocs it) — only the lines were freed before
        var stale: std.ArrayList(u8) = .empty;
        defer stale.deinit(a);
        const stale_n: usize = stale_lines.len;
        var stale_shown: usize = 0;
        for (stale_lines) |l| {
            defer r.ring.alloc.free(l);
            if (stale_shown < 10 and stale.items.len + l.len < 2000) {
                stale.appendSlice(a, l) catch break;
                stale.append(a, '\n') catch break;
                stale_shown += 1;
            }
        }
        r.nonce += 1;
        const nonce = r.nonce;
        const now_ns = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
        const mypid = std.c.getpid();
        const tag = try a.print("__KABLI_{d}_{d}_{d}_END__", .{ mypid, @mod(now_ns, @as(i128, @intCast(std.time.ns_per_s))), nonce });
        // Out-of-band status file: <status_dir>/.status/<call-number>-<random>,
        // 0600. The call number means a killed command's stale file is never
        // read by the NEXT command; the random keeps it unguessable so a
        // command cannot forge its own status by naming the path.
        const seed: u64 = @as(u64, @intCast(std.c.getpid())) ^
            @as(u64, @truncate(@as(u128, @intCast(now_ns)))) ^
            @as(u64, nonce);
        var prng = std.Random.DefaultPrng.init(seed);
        const rnd = prng.random().int(u64);
        const status_path = try a.print("{s}/.status/{d}-{x}.status", .{ self.statusDir(), nonce, rnd });
        defer a.free(status_path);
        // Never follow a symlink planted at the status path: unlink first so
        // the wrapper's open creates a fresh regular file.
        std.Io.Dir.cwd().deleteFile(io, status_path) catch {};
        const script = try wireScript(a, cwd, user_cmd, tag, status_path);
        defer a.free(script);

        var wbuf: [1024]u8 = undefined;
        var ww = r.stdin_file.writer(io, &wbuf);
        ww.interface.writeAll(script) catch {
            self.reset(io);
            return error.ShellWriteFailed;
        };
        ww.interface.flush() catch {
            self.reset(io);
            return error.ShellWriteFailed;
        };

        const deadline = now_ns + timeout_ms * std.time.ns_per_ms;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(a);
        var new_cwd: ?[]u8 = null;
        var rc: ?i32 = null;
        var timed_out = false;
        var cancelled = false;

        loop: while (true) {
            const left: i128 = @as(i128, @intCast(deadline)) - @as(i128, @intCast(std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds));
            if (left <= 0) {
                timed_out = true;
                break :loop;
            }
            // cancellation is a flag; poll at the same interval the
            // select pays for
            if (cancel) |c| {
                if (c.load(.monotonic)) {
                    cancelled = true;
                    break :loop;
                }
            }
            if (r.ring.popLine()) |line| {
                defer r.ring.alloc.free(line);
                if (std.mem.startsWith(u8, line, tag)) {
                    // the end tag is a pure sentinel now; status is read
                    // from the out-of-band file below, never this stream.
                    break :loop;
                } else {
                    try out.appendSlice(a, line);
                    try out.append(a, '\n');
                    if (out.items.len > tuning.shell_inflight_chars) {
                        const keep: usize = tuning.shell_inflight_keep;
                        var cut = out.items.len - keep;
                        while (cut < out.items.len and (out.items[cut] & 0xC0) == 0x80) cut += 1;
                        const trimmed = try a.print("[...output trimmed...]\n{s}", .{out.items[cut..]});
                        out.clearRetainingCapacity();
                        try out.appendSlice(a, trimmed);
                    }
                }
                continue :loop;
            }
            if (r.ring.isEof()) {
                self.reset(io);
                const sofar = @import("wire.zig").headStr(out.items, 300);
                // the head rides in the TOOL RESULT (no stderr
                // log); died_head carries it to the wrapper
                self.died_head = try a.dupe(u8, sofar);
                return error.ShellDied;
            }
            const ms_left: i64 = @intCast(@divTrunc(left, @as(i128, std.time.ns_per_ms)));
            const sleep_ms: i64 = @min(@as(i64, cancel_poll_ms), @max(1, ms_left));
            (std.Io.Clock.Duration{ .raw = .{ .nanoseconds = @intCast(@as(i128, sleep_ms) * @as(i128, std.time.ns_per_ms)) }, .clock = .awake }).sleep(io) catch {};
        }

        if (cancelled) {
            self.reset(io);
            try out.appendSlice(a, "\n[cancelled by user — command and process group killed]");
        }
        if (timed_out) {
            self.reset(io);
            try out.appendSlice(a, try a.print("\n[command timed out after {d}s — shell reset]", .{timeout_ms / 1000}));
        }
        if (stale_n > 0) {
            const with_stale = try a.print(
                "{s}\n[{d} line(s) arrived between commands, first {d} shown]:\n{s}",
                .{ out.items, stale_n, stale_shown, stale.items },
            );
            out.clearRetainingCapacity();
            try out.appendSlice(a, with_stale);
        }
        {
            const rep_ring = self.last_ring orelse r.ring;
            const dropped = rep_ring.swapDropped();
            if (dropped > 0) {
                try out.appendSlice(a, try a.print("\n[{d} line(s) dropped: output exceeded the {d}-line queue]", .{ dropped, output_queue_lines }));
            }
        }

        // Read the out-of-band status file the wrapper wrote (cwd\nrc\n).
        // It is the AUTHORITY: it exists iff the command reached the wrapper's
        // final printf. That can happen even when the reader timed out — a
        // background job writing forever splices the end tag on stdout, so the
        // reader never sees the tag, but the command itself finished and wrote
        // its status. A present file means the command completed: use its rc
        // and cwd and clear the spurious timeout. An absent file is a real
        // timeout/cancel/reset, so rc stays null (exit=unknown).
        // Always unlink: no status file survives this call for the next one.
        if (std.Io.Dir.cwd().readFileAllocOptions(io, status_path, a, .limited(4096), .of(u8), null)) |buf| {
            defer a.free(buf);
            var it = std.mem.splitScalar(u8, buf, '\n');
            var have_rc = false;
            if (it.next()) |cwd_line| {
                const c = std.mem.trim(u8, cwd_line, " \r\n");
                if (c.len > 0) new_cwd = try a.dupe(u8, c);
            }
            if (it.next()) |rc_line| {
                const r2 = std.mem.trim(u8, rc_line, " \r\n");
                rc = std.fmt.parseInt(i32, r2, 10) catch null;
                have_rc = rc != null;
            }
            // A complete status (cwd + rc) proves the command finished, so a
            // reader timeout was just the lost tag — not a hang. The command
            // output is whatever we collected; its tail may be the noisy job.
            if (have_rc and !cancelled) timed_out = false;
        } else |_| {
            // status file missing/unreadable: rc stays null (genuine unknown)
        }
        std.Io.Dir.cwd().deleteFile(io, status_path) catch {};

        const text = try a.dupe(u8, out.items);
        return .{
            .text = text,
            .cwd = new_cwd,
            .rc = rc,
            .timed_out = timed_out,
            .cancelled = cancelled,
        };
    }
};

// ShellTool — (the engine-facing wrapper) ----

pub const ShellTool = struct {
    pub fn tool() engine.Tool {
        return .{ .ptr = undefined, .nameFn = nameOf, .descriptionFn = descOf, .schemaFn = schemaOf, .runFn = runOf };
    }
    fn nameOf(_: *anyopaque) []const u8 {
        return "shell";
    }
    fn descOf(_: *anyopaque) []const u8 {
        // the model-visible tool text
        return "Run a command in a persistent shell; returns stdout+stderr and exit code.";
    }
    fn schemaOf(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\"},\"timeout_secs\":{\"type\":\"integer\",\"description\":\"timeout seconds (default 30)\"}},\"required\":[\"command\"]}");
    }
    fn runOf(_: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const shell: *Shell = @ptrCast(@alignCast(eng.shell_ctx orelse return ToolResult.errResult("shell: no session context")));
        const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
            return ToolResult.errResult("shell: bad args");
        defer parsed.deinit();
        const command_opt: ?[]const u8 = if (parsed.value == .object) blk: {
            const v = parsed.value.object.get("command") orelse break :blk null;
            break :blk if (v == .string) v.string else null;
        } else null;
        const command = command_opt orelse return ToolResult.errResult("shell: missing `command`");
        const tuning = eng.ctx.tuning;
        // Point the shell at the run's private status dir; the dir itself is
        // created (0700) once `io` is in hand, just below.
        if (eng.session_dir.len > 0) shell.status_dir = eng.session_dir;
        // The requested value is clamped to [1, max]: a present 0 is a VALUE
        // that clamps to 1, not a missing field — falling back to the 30 s
        // default on a 0 would let a sleep run through.
        const req_to: u64 = if (parsed.value == .object) blk: {
            if (parsed.value.object.get("timeout_secs")) |t| {
                if (t == .integer and t.integer >= 0) break :blk @intCast(t.integer);
            }
            break :blk tuning.shell_default_timeout_s;
        } else tuning.shell_default_timeout_s;
        var timeout = @min(@max(req_to, 1), @max(tuning.shell_max_timeout_s, 1));
        // a command cannot outlive the run's time limit: clamp its own
        // timeout to the time left before the hard deadline (the loop stops
        // at the work deadline right after this returns)
        if (eng.timeLeftSeconds(@intCast(@max(0, std.Io.Clock.Timestamp.now(eng.io orelse return ToolResult.errResult("shell: io missing"), .awake).raw.nanoseconds)))) |left_s| {
            timeout = @min(timeout, @max(left_s, 1));
        }

        if (try eng.gateShell(alloc, command)) |blocked| return blocked;

        const io = eng.io orelse return ToolResult.errResult("shell: io missing");
        // Ensure the private status dir exists (0700) before the wrapper
        // writes a status file there. statusDir is the session dir when set,
        // else the /tmp fallback; either way the wrapper needs <dir>/.status.
        // Best-effort: a failure only means the status file cannot be written,
        // which renders exit=unknown (honest).
        {
            const sdir = try alloc.print("{s}/.status", .{shell.statusDir()});
            defer alloc.free(sdir);
            std.Io.Dir.cwd().createDir(io, sdir, std.Io.File.Permissions.fromMode(0o700)) catch {};
        }
        const out = shell.runWithCancel(alloc, io, eng.ctx.cwd, command, timeout * std.time.ms_per_s, tuning, eng.cancel) catch |e| switch (e) {
            // /409 — the message names the cause; no "shell
            // error: " wrapper in front of it
            error.ShellWriteFailed => return ToolResult.errResult("write to shell stdin failed (Broken pipe (os error 32)); the shell had exited. A new one starts on the next call — resend the command"),
            error.ShellDied => return ToolResult.errResult(try alloc.print(
                "persistent shell exited unexpectedly (output so far: {s})",
                .{shell.died_head orelse ""},
            )),
            else => return e,
        };
        defer alloc.free(out.text);
        // the cwd slice transfers ownership to the run context (arena-owned
        // for the run's life; the same move into the engine context):
        if (out.cwd) |c| eng.ctx.cwd = c;
        const max = tuning.shell_inflight_chars;
        if (out.cancelled) {
            return ToolResult.errResult(try alloc.print(
                "[cancelled by user — process group killed]\n{s}",
                .{@import("wire.zig").headStr(out.text, max)},
            ));
        }
        return renderOutput(alloc, out.text, out.rc, out.timed_out, max, out.cwd);
    }
};

// process smoke tests (async tests, sync equivalents) ----

const testing = std.testing;

fn mkEng(a: Allocator, io: std.Io, sh: *Shell, cwd: []const u8) engine.Engine {
    const tt = a.create(wire.Totals) catch unreachable;
    tt.* = .{};
    const uu = a.create(?wire.Usage) catch unreachable;
    uu.* = null;
    return .{
        .alloc = a,
        .io = io,
        .mode = .exec,
        .totals = tt,
        .usage = uu,
        .shell_ctx = sh,
        .ctx = .{ .cwd = cwd },
    };
}

test "shell: echo returns output and exit line" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, "/tmp");
    const res = try ShellTool.tool().run("{\"command\":\"echo hi\"}", &eng, a);
    try testing.expect(res.ok);
    try testing.expect(std.mem.indexOf(u8, res.content, "hi") != null);
    try testing.expect(std.mem.indexOf(u8, res.content, "[exit=0; cwd=") != null);
}

test "shell: cwd persists between commands" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, dir);
    _ = try ShellTool.tool().run("{\"command\":\"cd /\"}", &eng, a);
    const r2 = try ShellTool.tool().run("{\"command\":\"pwd\"}", &eng, a);
    try testing.expect(r2.ok);
    try testing.expect(std.mem.indexOf(u8, r2.content, "/") != null); // pwd printed the new root
    // the ctx actually moved: eng.ctx.cwd == "/" (the trailing newline is trimmed in the port)
    try testing.expectEqualStrings("/", std.mem.trim(u8, eng.ctx.cwd, " \n"));
}

test "shell: a timeout reports, resets the session, rc -1" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, "/tmp");
    const res = try ShellTool.tool().run("{\"command\":\"sleep 5\",\"timeout_secs\":1}", &eng, a);
    try testing.expect(!res.ok);
    try testing.expect(std.mem.indexOf(u8, res.content, "timed out after 1s") != null);
    // the session is usable again after the reset:
    const res2 = try ShellTool.tool().run("{\"command\":\"echo back\"}", &eng, a);
    try testing.expect(res2.ok);
    try testing.expect(std.mem.indexOf(u8, res2.content, "back") != null);
}

/// Guards against starting the reaper thread more than once.
var reaper_started: std.atomic.Value(bool) = .init(false);

// Darwin sys/wait.h [ran: grep WEXITED/WNOWAIT in the SDK header]:
// P_ALL=0, WEXITED=0x4, WNOWAIT=0x20. waitid peeks a child's exit without
// reaping it — the owner's wait still sees the status.
const darwin_WEXITED: c_int = 0x4;
const darwin_WNOWAIT: c_int = 0x20;
extern "c" fn waitid(idtype: c_int, id: c_uint, infop: ?*anyopaque, options: c_int) c_int;

fn reapLoop() void {
    // Darwin-only for now. The linux waitid option constants differ
    // (WNOWAIT is not 0x20 there), and guessing them here would make the
    // reaper mis-peek or mis-reap. UNKNOWN: linux WEXITED/WNOWAIT values
    // come from the kernel uapi wait.h. CHECK: grep -E "define W(EXITED|NOWAIT)"
    // /usr/include/linux/wait.h on a linux box, then give linux the same
    // peek-then-reap shape with its own constants.
    if (@import("builtin").target.os.tag != .macos) {
        // sleep forever: the thread exists to keep spawnOrphanReaper's
        // contract (one thread, no-op on non-darwin) without touching
        // waitid with the wrong option bits.
        while (true) {
            var ts = std.c.timespec{ .sec = 3600, .nsec = 0 };
            _ = std.c.nanosleep(&ts, null);
        }
    }
    while (true) {
        var si: [48]u8 align(8) = @splat(0); // siginfo_t (Darwin, 48B)
        // peek: WNOWAIT leaves the exited child waitable for its owner
        if (waitid(0, 0, &si, darwin_WEXITED | std.c.W.NOHANG | darwin_WNOWAIT) == 0) {
            const pid: i32 = @bitCast(std.mem.bytesAsValue(i32, si[12..16]).*);
            if (pid > 0 and !proc_claim.contains(@intCast(pid))) {
                // not ours to protect: reap it away (WNOWAIT left it
                // waitable, so a plain waitpid collects it now)
                var st: c_int = undefined;
                _ = std.c.waitpid(pid, &st, 0);
            }
        }
        // 0.17 std.Thread has no sleep; the reaper thread has no Io
        // handle, so the raw libc sleep is the honest primitive.
        var ts = std.c.timespec{ .sec = @intCast(reap_interval_ms / 1000), .nsec = @intCast((reap_interval_ms % 1000) * std.time.ns_per_ms) };
        _ = std.c.nanosleep(&ts, null);
    }
}

/// spawn_orphan_reaper — kabli-as-PID-1 owes its tree a reaper:
/// background jobs whose subshell parent exits orphan into kabli and would
/// stay `Z` forever. The reaper peeks (WNOWAIT) to skip its own children; in the
/// sync port every owned child is waited explicitly and a lost status is
/// harmless (Shell.reset catch-es it), so a blind non-blocking sweep is safe.
pub fn spawnOrphanReaper() void {
    if (reaper_started.cmpxchgStrong(false, true, .monotonic, .monotonic) != null) return;
    _ = std.Thread.spawn(.{}, reapLoop, .{}) catch {
        reaper_started.store(false, .monotonic);
    };
}

// Credential hardening: make this process non-dumpable, so a same-user child
// (the persistent shell, the agent's commands) cannot read the parent's
// environ through /proc/<ppid>/environ. proc(5): a non-dumpable process's
// /proc files are owned by root and same-user ptrace is refused. The flag
// resets on exec, and kabli itself never execs, so it holds for the process
// lifetime while the shell children (which exec) stay normal. Linux only:
// prctl(PR_SET_DUMPABLE) has no equivalent that matters here on macOS.
pub const Dumpable = enum { ok, failed, not_linux };

/// hardenProcess — clear the process's dumpable flag once, after the key has
/// been read. Returns what happened so a later warning can say whether the
/// /proc/<ppid>/environ route is closed. Failure is not fatal: the caller
/// keeps running, and the open-shell warning names the key as reachable.
pub fn hardenProcess() Dumpable {
    if (@import("builtin").target.os.tag != .linux) return .not_linux;
    const PR_SET_DUMPABLE: std.os.linux.PR = .SET_DUMPABLE;
    _ = std.posix.prctl(PR_SET_DUMPABLE, .{@as(usize, 0)}) catch return .failed;
    return .ok;
}

// /500 — the tool text the model sees every session;
// timeout_secs=0 clamps to 1 (not the 30 s default).
test "shell tool text and timeout 0 clamps to one second" {
    const tool = ShellTool.tool();
    try std.testing.expectEqualStrings(
        "Run a command in a persistent shell; returns stdout+stderr and exit code.",
        tool.description(),
    );
    const schema = try tool.schema(std.testing.allocator);
    defer std.testing.allocator.free(schema);
    try std.testing.expect(std.mem.indexOf(u8, schema, "\"timeout_secs\":{\"type\":\"integer\",\"description\":\"timeout seconds (default 30)\"}") != null);

    // sleep 2 with timeout_secs 0: a 1 s cap kills it (the old code fell
    // back to the 30 s default and the sleep ran through)
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(std.testing.io);
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = engine.Engine{ .alloc = a, .io = std.testing.io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = dir } };
    eng.shell_ctx = &sh;
    const args = "{\"command\":\"sleep 2; echo done\",\"timeout_secs\":0}";
    const res = try tool.run(args, &eng, a);
    try std.testing.expect(!res.ok);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "command timed out after 1s") != null);
}

// a shell that dies mid-command reports what it printed
// before dying; the old port logged the head to stderr and the model got a
// bare message.
test "a dying shell reports its output so far to the model" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(std.testing.io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(std.testing.io);
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = engine.Engine{ .alloc = a, .io = std.testing.io, .totals = &totals, .usage = &usage, .ctx = .{ .cwd = dir } };
    eng.shell_ctx = &sh;
    const res = try ShellTool.tool().run("{\"command\":\"echo BYE; exit 3\"}", &eng, a);
    try std.testing.expect(!res.ok);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "persistent shell exited unexpectedly (output so far:") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.content, "BYE") != null);
}

// reap_one_orphan — the reaper must SKIP claimed children
// (persistent shell, MCP servers): peeking with WNOWAIT leaves their exit
// status for the owner's wait; stealing it turns the owner's wait into
// ECHILD (the dying-shell report above would lose its code).
test "orphan reaper leaves a claimed child's exit status to its owner" {
    spawnOrphanReaper();
    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ "/bin/sh", "-c", "exit 3" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .pgid = 0,
    });
    const pid = child.id orelse return error.TestUnexpectedResult;
    claimChild(@intCast(pid));
    // let the child exit (it runs `exit 3` immediately), then give the
    // reaper several ticks; WITHOUT reaping it here (a waitpid in the test
    // would steal the very status the test protects)
    _ = std.c.nanosleep(&.{ .sec = 0, .nsec = 300 * std.time.ns_per_ms }, null);
    // the reaper had ticks to touch it; a zombie that still answers
    // kill(pid,0) was NOT reaped away (the old loop-collect reaper stole it)
    try std.testing.expectEqual(@as(c_int, 0), std.c.kill(@intCast(pid), @fromBackingInt(@intCast(0))));
    // the owner's real wait still sees the status (fails if the reaper
    // reaped it away)
    const term = try std.process.Child.wait(&child, std.testing.io);
    try std.testing.expectEqual(@as(u8, 3), term.exited);
}

// The ring is touched by two threads (the reader and the run loop), so its
// lines live and die by a thread-safe allocator — never by the caller's
// (the repl passes a non-thread-safe arena). Every line a run POPS or
// DRAINS is copied and must be freed here before the run continues; a
// leaked line under a leak-checking allocator fails the suite.
test "shell: popped and drained ring lines are freed" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var sh = Shell{ .ring_alloc = testing.allocator };
    var eng = mkEng(a, io, &sh, "/tmp");
    _ = try ShellTool.tool().run("{\"command\":\"echo one\"}", &eng, a);
    const res2 = try ShellTool.tool().run("{\"command\":\"echo two\"}", &eng, a);
    try testing.expect(res2.ok);
    try testing.expect(std.mem.indexOf(u8, res2.content, "two") != null);
    sh.reset(io);
    if (sh.last_ring) |lr| {
        lr.deinit();
        sh.last_ring = null;
    }
}

test "ring push at capacity evicts the oldest line, keeping the newest" {
    const a = testing.allocator;
    var ring = Shell.Ring{ .alloc = a };
    for (0..output_queue_lines) |_| {
        ring.push(try a.dupe(u8, "old"));
    }
    try testing.expectEqual(output_queue_lines, ring.count);
    ring.push(try a.dupe(u8, "__KABLI_END_TAG__"));
    // the newest line (the end tag) must survive a full queue: dropping
    // it made the consumer wait out the whole deadline and reset the
    // shell, losing cwd — a false timeout after a chatty burst
    try testing.expectEqual(output_queue_lines, ring.count);
    try testing.expectEqual(@as(usize, 1), ring.dropped);
    const lines = ring.drain();
    defer a.free(lines);
    try testing.expectEqualStrings("__KABLI_END_TAG__", lines[lines.len - 1]);
    for (lines) |l| a.free(l);
    ring.deinit();
}

// ── Fix 1: status must not ride the stdout stream ──────────────────────
// A line reader splices a background writer's bytes (printed without a
// trailing newline) onto the next line, so the __KABLI_CWD__ tag no longer
// starts the line and cwd is lost as "unknown" while the end-tag rc still
// parses — a false "exit=0; cwd=unknown". These tests pin the fix: status
// comes from an out-of-band file, never the shared stream.

fn cwdOf(content: []const u8) ?[]const u8 {
    // the rendered tail is "[exit=<x>; cwd=<...>]"; return the cwd token
    const i = std.mem.indexOf(u8, content, "cwd=") orelse return null;
    var rest = content[i + 4 ..];
    var end: usize = 0;
    while (end < rest.len and rest[end] != ';' and rest[end] != ']') end += 1;
    return rest[0..end];
}

test "shell: a noisy background writer without newline does not lose cwd" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, dir);
    eng.session_dir = dir;
    // background process writes with no trailing newline DURING the command,
    // so its bytes reach the pipe before the cwd tag line.
    // A tight background loop writes with no newlines, so its bytes sit in
    // the line reader's carry until the wrapper's cwd printf appends to them:
    // the tag line becomes "ZZZ__KABLI_CWD__<path>" and startsWith fails.
    // Deterministic on current code (the cwd tag is always prefixed).
    const args = "{\"command\":\"( end=$(( $(date +%s) + 1 )); while [ $(date +%s) -lt $end ]; do printf Z; done ) & sleep 0.05\"}";
    const res = try ShellTool.tool().run(args, &eng, a);
    const cwd = cwdOf(res.content) orelse "(none)";
    try testing.expect(!std.mem.eql(u8, cwd, "unknown"));
    try testing.expectEqualStrings(dir, cwd);
}

test "shell: background writer interleaving at the final printf still yields cwd" {
    // Timing-shape 2: a writer that keeps emitting while the wrapper prints
    // its tail line. The fix must not depend on WHEN the bytes arrive.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, dir);
    eng.session_dir = dir;
    const args = "{\"command\":\"( while :; do printf X; sleep 0.01; done ) & sleep 0.2; kill %1 2>/dev/null; echo tail\"}";
    const res = try ShellTool.tool().run(args, &eng, a);
    const cwd = cwdOf(res.content) orelse "(none)";
    try testing.expectEqualStrings(dir, cwd);
}

test "shell: a backgrounded command keeps the foreground exit status" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, dir);
    eng.session_dir = dir;
    // the foreground command exits 7; launching a bg job must not mask it
    const res = try ShellTool.tool().run("{\"command\":\"sleep 0.1 & false\"}", &eng, a);
    try testing.expect(std.mem.indexOf(u8, res.content, "[exit=1;") != null);
    try testing.expect(!res.ok);
}

test "shell: status unavailable renders exit=unknown, never a number" {
    // Force the status file to be unwritable: point the session dir at a
    // regular FILE, so <file>/.status cannot be created and the wrapper's
    // redirect fails. The result must say exit=unknown / cwd=unknown and be
    // !ok — a model that sees "unknown" checks; one that sees "0" moves on.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    // a regular file standing in for the "dir"
    const filepath = try a.print("{s}/notadir", .{dir});
    {
        var f = try std.Io.Dir.cwd().createFile(io, filepath, .{});
        f.close(io);
    }
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, dir);
    eng.session_dir = filepath; // <file>/.status cannot be created
    const res = try ShellTool.tool().run("{\"command\":\"true\"}", &eng, a);
    try testing.expect(std.mem.indexOf(u8, res.content, "exit=unknown") != null);
    try testing.expect(std.mem.indexOf(u8, res.content, "cwd=unknown") != null);
    try testing.expect(!res.ok);
}

test "shell: a command that ends in a cut multibyte char yields valid UTF-8" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(io, &tbuf);
    const dir = try a.dupe(u8, tbuf[0..tn]);
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, dir);
    eng.session_dir = dir;
    // print a 2-byte char's first byte only (é = C3 A9), then stop.
    const res = try ShellTool.tool().run("{\"command\":\"printf '\\303'\"}", &eng, a);
    try testing.expect(std.unicode.utf8ValidateSlice(res.content));
}

test "hardenProcess: a non-dumpable process hides its environ from a same-user child" {
    // Skip ONLY when the prctl call itself is unavailable (not Linux, or the
    // call failed). When it returns ok the denial is asserted — a skip on
    // success would make the test vacuous.
    if (hardenProcess() != .ok) return error.SkipZigTest;
    // The parent (this test process) is now non-dumpable. The shell child
    // inherits PPID = this process; its own exec resets ITS dumpable flag to
    // normal, so it reads its own environ but not the parent's.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var sh = Shell{};
    defer sh.reset(io);
    var eng = mkEng(a, io, &sh, "/tmp");
    eng.session_dir = "/tmp";
    const res = try ShellTool.tool().run("{\"command\":\"cat /proc/$PPID/environ >/dev/null; echo rc=$?\"}", &eng, a);
    try testing.expect(std.mem.indexOf(u8, res.content, "Permission denied") != null);
    try testing.expect(std.mem.indexOf(u8, res.content, "rc=1") != null);
}
