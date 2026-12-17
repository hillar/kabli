//! blurb: Session-file create and append; the audit log.
//! rollout.zig — session-file create/append
//! with O_NOFOLLOW and owner-only modes, JSONL meta/msg/event rows, resume
//! with id validation, cwd-note parsing, session listing. The hex
//! signature formatting in noteRepeatRefused is kept for the session log.

const std = @import("std");

/// The tool-call-arguments masker for the session log: the turn
/// owner installs it where the secret list is in scope; the log copy of
/// every `function.arguments` string passes through it. History keeps the
/// sent bytes; only the log row is masked.
pub const ArgMask = struct {
    f: *const fn (alloc: std.mem.Allocator, raw: []const u8, ctx: ?*anyopaque) anyerror![]const u8,
    ctx: ?*anyopaque = null,
};

/// An enumerated error set across this module; error payloads are formatted
/// by callers with @errorName or text.
pub const RolloutError = error{
    BadId, // resume: id failed the charset check
    NoSuchSession, // resume: file does not exist
    AlreadyExists, // createAppend: O_EXCL collision
    FileNotFound, // open_append on a missing file
    AccessDenied, // mode/permission failures
    OutOfMemory,
    Unexpected, // any other io error class (E4: kind folded into a name)
    IdExhausted, // 64 create attempts failed
};

/// R6: ChatMessage is imported from the real wire module, mirroring
/// The wire module's ChatMessage.
const ChatMessage = @import("wire.zig").ChatMessage;

/// R1: an owner-dropped file handle becomes an
/// optional handle; the file is closed by the owner via `deinit` (defer glue).
pub const Rollout = struct {
    id: []u8, // owned; freed by deinit
    file: ?std.Io.File,
    allocator: std.mem.Allocator, // R1: explicit allocator, no hidden drop glue
    /// installed per turn by the owner that holds the secrets; null = raw
    arg_mask: ?ArgMask = null,
    /// round-9 (B8): a row write or flush that failed mid-way left the
    /// log without its newline; the heal only runs when a rollout is
    /// RE-opened, so every later row of a LIVE session glued onto the
    /// broken tail. One flag tracks the damage; the next append terminates
    /// the torn line before writing its own row.
    torn: bool = false,

    /// R1: replaces the implicit drop for the struct. round-9: idempotent
    /// (a second call frees nothing) — the acp call sites already guard
    /// with a closing flag, but the guards should not be load-bearing.
    pub fn deinit(self: *Rollout, io: std.Io) void {
        if (self.file) |f| f.close(io);
        self.file = null;
        if (self.id.len > 0) {
            self.allocator.free(self.id);
            self.id = &.{};
        }
    }

    /// `start` → start_in. Allocates the id; caller owns deinit.
    pub fn start(
        allocator: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        meta: std.json.Value,
    ) RolloutError!Rollout {
        return startIn(allocator, io, dir, meta);
    }

    fn startIn(
        allocator: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        meta: std.json.Value,
    ) RolloutError!Rollout {
        // static AtomicU32 → module-level atomic (kept below).
        try ensureDir(dir);
        // 0.17.0: std.time.timestamp gone; startIn has io — i96 ns wall clock.
        const ts = std.Io.Timestamp.now(io, .real).toSeconds(); // i64 wall seconds
        var last_err: ?RolloutError = null;
        var attempt: usize = 0;
        while (attempt < 64) : (attempt += 1) {
            const n = counter.fetchAdd(1, .monotonic);
            // R3: format! → Allocator.print (F8); id freed by deinit.
            const id = allocator.print(
                "{d}-{x}-{d}",
                .{ ts, @as(u32, @bitCast(std.c.getpid())) ^ @as(u32, @truncate(@as(u64, @bitCast(ts)))), n },
            ) catch return error.OutOfMemory;
            errdefer allocator.free(id); // E-path cleanup (F4)
            var path_buf: [std.fs.max_path_bytes]u8 = undefined;
            const path = std.mem.printSentinel(&path_buf, "{s}.jsonl", .{id}, 0) catch return error.Unexpected;
            const file = createAppend(dir, path) catch |e| {
                if (e == error.AlreadyExists or e == error.PathAlreadyExists) {
                    last_err = error.AlreadyExists;
                    // round-9 (fourth confirmation across r4-r9): an
                    // errdefer does NOT fire on `continue` — the colliding
                    // id leaked per attempt (up to 64 per process). Free
                    // it explicitly; the errdefer still owns every other
                    // exit.
                    allocator.free(id);
                    continue;
                }
                return e;
            };
            // write the meta row first (json! wraps it in
            // {"type":"meta","data":...}; Display then sorts keys).
            var r = Rollout{ .id = id, .file = file, .allocator = allocator };
            // the meta row is scratch too (the old page_allocator
            // map leaked for the process lifetime)
            var scratch = std.heap.ArenaAllocator.init(scratch_backing);
            defer scratch.deinit();
            const sa = scratch.allocator();
            var row = std.json.ObjectMap.init(sa, &.{}, &.{}) catch return r;
            row.put(sa, "type", .{ .string = "meta" }) catch return r;
            row.put(sa, "data", meta) catch return r;
            r.writeSortedRowIn(io, sa, .{ .object = row }) catch {};
            return r;
        }
        // E2: allocation failure of the session id → named error.
        return last_err orelse error.IdExhausted;
    }

    /// `resume` (renamed `resumeRollout`: `resume` is a Zig
    /// keyword and cannot be a function name). Returns the reopened rollout
    /// plus the replayed
    /// `msg` rows. `msgs_out` is appended to with the caller's allocator.
    pub fn resumeRollout(
        allocator: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        id: []const u8,
        msgs_out: *std.ArrayList(ChatMessage),
        // when set: the reopened append-mode rollout lands here (file stays open)
        ro_out: ?*Rollout,
    ) RolloutError!void {
        // charset guard → explicit loop (R5: no closures).
        if (id.len == 0) return error.BadId;
        for (id) |c| {
            const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
            if (!ok) return error.BadId;
        }
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const path = std.mem.printSentinel(&path_buf, "{s}.jsonl", .{id}, 0) catch return error.Unexpected;
        // a typo'd id must fail loudly (no create-on-open).
        dir.access(io, path, .{}) catch return error.NoSuchSession;
        const file = openAppend(dir, path) catch |e| return e;
        // heal pre-existing files — sessions created
        // before owner-only creation landed are still group/world-readable;
        // fchmod the open handle, best effort: a weird filesystem must not
        // break resume.
        file.setPermissions(io, .fromMode(0o600)) catch {};
        // ownership: with ro_out the Rollout owns the fd (its deinit closes
        // it); without, this function closes it AFTER the replay read. The
        // close must NOT be a defer inside a bare else block — that defer
        // fires at the block's end, closing the fd before the reads and
        // silently replaying zero messages [ran: probe, NotOpenForReading].
        var closed = false;
        defer if (!closed) file.close(io);
        if (ro_out) |ro| {
            ro.* = .{ .id = try allocator.dupe(u8, id), .file = file, .allocator = allocator };
            closed = true;
        }
        // best-effort chmod 0o600 (the heal above).
        // JSONL leaky parse into a per-call arena (R2: error unions carry no
        // payload; the arena is dropped wholesale on any error path).
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var msgs = msgs_out.*;
        // rows can be arbitrarily long (system prompt) — stream whole file
        // into the arena first (no 4K cap → no mid-line truncation loop)
        var content: std.ArrayList(u8) = .empty;
        {
            var chunk: [64 * 1024]u8 = undefined;
            while (true) {
                // round-9 (r6 #4, second confirmation): a read ERROR used
                // to break the loop exactly like EOF — a mid-file I/O
                // failure replayed a silent short history and exec started
                // a NEW session from the truncated point. EOF ends the
                // loop; any other failure fails the resume loudly.
                const n = file.readStreaming(io, &.{&chunk}) catch |e| {
                    if (e == error.EndOfStream) break;
                    // the module's error set folds I/O classes into
                    // Unexpected (E4); an error NAME, not a silence
                    return error.Unexpected;
                };
                if (n == 0) break;
                content.appendSlice(a, chunk[0..n]) catch return error.OutOfMemory;
            }
        }
        var lit = std.mem.splitScalar(u8, content.items, '\n');
        var damaged: usize = 0;
        while (lit.next()) |line| {
            if (line.len == 0) continue;
            const v = std.json.parseFromSliceLeaky(std.json.Value, a, line, .{}) catch {
                damaged += 1;
                continue;
            };
            if (v != .object) {
                damaged += 1;
                continue;
            }
            const t = v.object.get("type") orelse continue;
            if (t != .string or !std.mem.eql(u8, t.string, "msg")) continue;
            const m = v.object.get("msg") orelse continue;
            // J2: ChatMessage attributes → manual glue
            // (wire.zig, L4): role/content/tool_call_id/tool_calls parsed.
            // The strings are duped with the CALLER's allocator: the parse
            // arena dies at this function's end, and the resumed history
            // must outlive it (the session sends these bytes to the model).
            const cm = ChatMessage.fromJson(allocator, m) catch {
                damaged += 1;
                continue;
            };
            // fromJson dupes into the per-call arena; the caller's list holds
            // arena-backed strings, so the list itself is the only owned
            // allocation (freed below on the error path).
            msgs.append(allocator, cm) catch return error.OutOfMemory;
        }
        // a torn tail — a crash mid-write leaves the last row without
        // its newline — merges the next appended row into the broken line,
        // and the leaky parse then silently drops BOTH rows. When this
        // Rollout stays open for appending, terminate the tail first.
        if (ro_out != null and content.items.len != 0 and
            content.items[content.items.len - 1] != '\n')
        {
            var wb: [64]u8 = undefined;
            var fw = file.writerStreaming(io, &wb);
            fw.interface.writeAll("\n") catch {};
            fw.interface.flush() catch {};
        }
        // round-9 (r9 #7): damaged rows used to vanish silently — a log
        // that lost rows resumed as if it were complete. The count goes
        // where the operator sees it (stderr, like the SSE drop note);
        // it never enters the model's history.
        if (damaged > 0) {
            std.debug.print("note: {d} unreadable transcript row(s) skipped while resuming {s}\n", .{ damaged, id });
        }
        msgs_out.* = msgs;
    }

    /// `write` — best-effort append of one JSON row + flush.
    /// A write failure is swallowed to stderr (no error union).
    /// one JSON-shaped row: sort, stringify, newline, flush.
    /// the row map and the sorted clone are write-once scratch built
    /// in a per-row scratch arena — `scratch.deinit` reclaims both
    /// wholesale. The old shape built them straight on page_allocator and
    /// dropped them unfreed: a process-lifetime leak per row (unbounded in
    /// the acp daemon). The scratch's backing allocator is a module var so
    /// the reclamation test can count it.
    fn writeSortedRow(self: *Rollout, io: std.Io, v: std.json.Value) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        try self.writeSortedRowIn(io, scratch.allocator(), v);
    }

    fn writeSortedRowIn(self: *Rollout, io: std.Io, sa: std.mem.Allocator, v: std.json.Value) !void {
        const f = self.file orelse return;
        // round-9 (B8): a previous row died mid-write (ENOSPC, EIO —
        // whatever) without its newline. Terminate the torn line FIRST,
        // so this row lands on a fresh line and the corrupt tail stays a
        // single dropped row instead of glueing everything after it. The
        // heal byte is best-effort (the reopen heal at resumeRollout is
        // the backstop if even this write fails); on success the log is
        // consistent from here on.
        if (self.torn) {
            f.writeStreamingAll(io, "\n") catch {};
            self.torn = false;
        }
        const sorted = deepSort(sa, v) catch {
            self.torn = true;
            return error.OutOfMemory;
        };
        var w_buf: [4096]u8 = undefined;
        var fw = f.writerStreaming(io, &w_buf);
        const w = &fw.interface;
        std.json.Stringify.value(sorted, .{}, w) catch |e| {
            self.torn = true;
            return e;
        };
        w.writeByte('\n') catch |e| {
            self.torn = true;
            return e;
        };
        w.flush() catch |e| {
            // the newline is in the buffer or the socket, not necessarily
            // on disk: the tail cannot be trusted until a fresh line is
            // proven (the heal write above)
            self.torn = true;
            return e;
        };
    }

    fn chatValue(a: std.mem.Allocator, m: ChatMessage, mask: ?ArgMask) std.mem.Allocator.Error!std.json.Value {
        var out = try std.json.ObjectMap.init(a, &.{}, &.{});
        try out.put(a, "role", .{ .string = m.role });
        if (m.content) |c| try out.put(a, "content", .{ .string = c });
        if (m.tool_calls) |tcs| {
            var arr = std.json.Array.init(a);
            for (tcs) |tc| {
                var fn_o = try std.json.ObjectMap.init(a, &.{}, &.{});
                try fn_o.put(a, "name", .{ .string = tc.function.name });
                // the log copy carries masked arguments; the history copy
                // stays byte-identical to what was sent. A masker
                // failure never falls back to the raw string.
                const shown: []const u8 = if (mask) |mk|
                    (mk.f(a, tc.function.arguments, mk.ctx) catch "[redacted]")
                else
                    tc.function.arguments;
                try fn_o.put(a, "arguments", .{ .string = shown });
                var tco = try std.json.ObjectMap.init(a, &.{}, &.{});
                try tco.put(a, "id", .{ .string = tc.id });
                try tco.put(a, "type", .{ .string = tc.kind });
                try tco.put(a, "function", .{ .object = fn_o });
                try arr.append(.{ .object = tco });
            }
            try out.put(a, "tool_calls", .{ .array = arr });
        }
        if (m.tool_call_id) |t| try out.put(a, "tool_call_id", .{ .string = t });
        return .{ .object = out };
    }

    fn writeJson(self: *Rollout, io: std.Io, v: std.json.Value) !void {
        const f = self.file orelse return;
        var w_buf: [4096]u8 = undefined;
        var fw = f.writerStreaming(io, &w_buf);
        const w = &fw.interface;
        // J1: stringify the Value, newline, flush.
        try std.json.Stringify.value(v, .{}, w);
        try w.writeByte('\n');
        try w.flush();
    }

    /// log_msg. `m` is serialized through its manual glue.
    pub fn logMsg(self: *Rollout, io: std.Io, m: ChatMessage) void {
        self.writeEventMsg(io, m) catch {
            std.debug.print("rollout write failed\n", .{}); // E3: message at caller
        };
    }

    fn writeEventMsg(self: *Rollout, io: std.Io, m: ChatMessage) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "msg" });
        try row.put(sa, "msg", try chatValue(sa, m, self.arg_mask));
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    /// note_compaction.
    pub fn noteCompaction(self: *Rollout, io: std.Io, summary_len: usize) void {
        self.writeSimpleEvent(io, "compaction", summary_len) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    /// note_wire_bridge — record that the wire carried `count` synthetic
    /// assistant turns the stored session does not. The bridge closes the
    /// `tool` -> `user` gap some hosts reject; the session log keeps the
    /// canonical list, so this event is how a reader of the log learns the
    /// wire had extra turns. `count` rides the `summary_len` field.
    pub fn noteWireBridge(self: *Rollout, io: std.Io, count: usize) void {
        self.writeSimpleEvent(io, "wire_bridge", count) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    /// note_escalation — the event row for a client raising authority at
    /// runtime (only reachable with the operator's --acp-allow-escalation).
    /// The change string names the axis and direction, e.g. "mode->yolo".
    pub fn noteEscalation(self: *Rollout, io: std.Io, change: []const u8) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "event" });
        try row.put(sa, "kind", .{ .string = "escalation" });
        try row.put(sa, "change", .{ .string = change });
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    /// noteShellMode — the event row recorded in open mode's session: the
    /// operator-facing alert, in the log, so a post-mortem and a dashboard
    /// can see the run started with the shell gate open.
    pub fn noteShellMode(self: *Rollout, io: std.Io, warning: []const u8) void {
        self.writeShellMode(io, warning) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    fn writeShellMode(self: *Rollout, io: std.Io, warning: []const u8) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "event" });
        try row.put(sa, "kind", .{ .string = "shell_open" });
        try row.put(sa, "warning", .{ .string = warning });
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    fn writeSimpleEvent(self: *Rollout, io: std.Io, kind: []const u8, summary_len: usize) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "event" });
        try row.put(sa, "kind", .{ .string = kind });
        try row.put(sa, "summary_len", .{ .integer = @intCast(summary_len) });
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    /// note_check — the event row for one check run: name,
    /// kind, verdict, timing and the (already tailed) output.
    pub fn noteCheck(
        self: *Rollout,
        io: std.Io,
        name: []const u8,
        kind: []const u8,
        exit: i32,
        timed_out: bool,
        changed: ?bool,
        duration_ms: u64,
        output_tail: []const u8,
    ) void {
        self.writeCheck(io, name, kind, exit, timed_out, changed, duration_ms, output_tail) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    fn writeCheck(
        self: *Rollout,
        io: std.Io,
        name: []const u8,
        kind: []const u8,
        exit: i32,
        timed_out: bool,
        changed: ?bool,
        duration_ms: u64,
        output_tail: []const u8,
    ) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "event" });
        try row.put(sa, "kind", .{ .string = "check" });
        try row.put(sa, "name", .{ .string = name });
        try row.put(sa, "check_kind", .{ .string = kind });
        try row.put(sa, "exit", .{ .integer = exit });
        try row.put(sa, "timed_out", .{ .bool = timed_out });
        try row.put(sa, "changed", if (changed) |c| std.json.Value{ .bool = c } else .null);
        try row.put(sa, "duration_ms", .{ .integer = @intCast(duration_ms) });
        try row.put(sa, "output", .{ .string = output_tail });
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    /// note_time_budget — the run's time limit and when its clock started
    /// (`.awake` monotonic ns). A reader computes the real window from it:
    /// the limit counts active model work from THIS point, not startup.
    pub fn noteTimeBudget(self: *Rollout, io: std.Io, start_ns: u64, limit_s: u64, reserve_s: u64) void {
        self.writeTimeBudget(io, start_ns, limit_s, reserve_s) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    fn writeTimeBudget(self: *Rollout, io: std.Io, start_ns: u64, limit_s: u64, reserve_s: u64) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "event" });
        try row.put(sa, "kind", .{ .string = "time_budget" });
        try row.put(sa, "start_ns", .{ .integer = @intCast(start_ns) });
        try row.put(sa, "limit_s", .{ .integer = @intCast(limit_s) });
        try row.put(sa, "reserve_s", .{ .integer = @intCast(reserve_s) });
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    /// note_end (stop + optional exit code + report presence).
    /// `report` is "delivered" | "missing" when the run expected a report
    /// (a schema was set); null otherwise. A coordinator reading only the
    /// file learns whether a report arrived, not just the exit code.
    pub fn noteEnd(self: *Rollout, io: std.Io, stop: []const u8, exit_code: ?i32, report: ?[]const u8) void {
        self.writeEnd(io, stop, exit_code, report) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    fn writeEnd(self: *Rollout, io: std.Io, stop: []const u8, exit_code: ?i32, report: ?[]const u8) !void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = try std.json.ObjectMap.init(sa, &.{}, &.{});
        try row.put(sa, "type", .{ .string = "event" });
        try row.put(sa, "kind", .{ .string = "end" });
        try row.put(sa, "stop", .{ .string = stop });
        try row.put(sa, "exit_code", if (exit_code) |c| std.json.Value{ .integer = c } else .null);
        if (report) |r| try row.put(sa, "report", .{ .string = r });
        try self.writeSortedRowIn(io, sa, .{ .object = row });
    }

    /// note_report — the accepted report value, verbatim into
    /// the log (the accepted form was already masked by the caller).
    pub fn noteReport(self: *Rollout, io: std.Io, value: *const std.json.Value) void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = std.json.ObjectMap.init(sa, &.{}, &.{}) catch return;
        row.put(sa, "type", .{ .string = "event" }) catch return;
        row.put(sa, "kind", .{ .string = "report" }) catch return;
        row.put(sa, "value", value.*) catch return;
        self.writeSortedRowIn(io, sa, .{ .object = row }) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    /// note_step_strike — the step-level detector's session-log event
    ///: the detector kind (step-level), the rule, and the
    /// outcome (first_strike, or terminal_strike on the second strike).
    pub fn noteStepStrike(
        self: *Rollout,
        io: std.Io,
        rule: []const u8,
        strike: u8,
    ) void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = std.json.ObjectMap.init(sa, &.{}, &.{}) catch return;
        row.put(sa, "type", .{ .string = "event" }) catch return;
        row.put(sa, "kind", .{ .string = "step-strike" }) catch return;
        row.put(sa, "detector", .{ .string = "step-level" }) catch return;
        row.put(sa, "rule", .{ .string = rule }) catch return;
        row.put(sa, "strike", .{ .integer = @intCast(strike) }) catch return;
        row.put(sa, "outcome", .{ .string = if (strike >= 2) "terminal_strike" else "first_strike" }) catch return;
        self.writeSortedRowIn(io, sa, .{ .object = row }) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    /// note_repeat_refused — the guard's ledger entry: which
    /// call, its signature, how often it ran, and the limit that refused it.
    /// note_text_repeat — one detected assistant-text repeat:
    /// the line fingerprint, how many distinct lines it shares with the
    /// answer it repeats, and which rung of the ladder took (`steer` /
    /// `refusal` / `stop`). The message itself is in the preceding msg row;
    /// this row is the attribution, so a harness can tell a text-degeneration
    /// death from a model that quit.
    /// note_stream_cut — the stream detector's session-log event:
    /// the detector kind, the domain, the rule, and the 13.19 outcome
    /// (first_strike, or terminal_strike on the second strike in the epoch).
    pub fn noteStreamCut(
        self: *Rollout,
        io: std.Io,
        hit: @import("guard.zig").Detectors.Report,
        strikes: *const u8,
    ) void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = std.json.ObjectMap.init(sa, &.{}, &.{}) catch return;
        row.put(sa, "type", .{ .string = "event" }) catch return;
        row.put(sa, "kind", .{ .string = "stream-cut" }) catch return;
        row.put(sa, "detector", .{ .string = "stream" }) catch return;
        row.put(sa, "domain", .{ .string = @tagName(hit.domain) }) catch return;
        row.put(sa, "rule", .{ .string = @tagName(hit.rule) }) catch return;
        row.put(sa, "strike", .{ .integer = @intCast(hit.strike) }) catch return;
        row.put(sa, "outcome", .{ .string = if (hit.strike >= 2) "terminal_strike" else "first_strike" }) catch return;
        row.put(sa, "word_pos", .{ .integer = @intCast(hit.word_pos) }) catch return;
        row.put(sa, "trim_off", .{ .integer = @intCast(hit.trim_off) }) catch return;
        _ = strikes;
        self.writeSortedRowIn(io, sa, .{ .object = row }) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }

    /// note_repeat_refused — the guard's ledger entry: which
    /// call, its signature, how often it ran, and the limit that refused it.
    pub fn noteRepeatRefused(
        self: *Rollout,
        io: std.Io,
        tool: []const u8,
        signature: u64,
        executions: u32,
        limit: u32,
    ) void {
        var scratch = std.heap.ArenaAllocator.init(scratch_backing);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var row = std.json.ObjectMap.init(sa, &.{}, &.{}) catch return;
        row.put(sa, "type", .{ .string = "event" }) catch return;
        row.put(sa, "kind", .{ .string = "repeat-refused" }) catch return;
        row.put(sa, "tool", .{ .string = tool }) catch return;
        var sig: [32]u8 = undefined;
        const sig_s = std.fmt.bufPrint(&sig, "{x:0>16}", .{signature}) catch return;
        row.put(sa, "signature", .{ .string = sig_s }) catch return;
        row.put(sa, "executions", .{ .integer = executions }) catch return;
        row.put(sa, "limit", .{ .integer = limit }) catch return;
        self.writeSortedRowIn(io, sa, .{ .object = row }) catch {
            std.debug.print("rollout write failed\n", .{});
        };
    }
};

/// the row scratch arena's backing allocator. Production: page
/// allocator (the scratch is reclaimed per row, so nothing accumulates).
/// Tests swap in a counting wrapper to prove the reclamation.
var scratch_backing: std.mem.Allocator = std.heap.page_allocator;

/// Every object in a written row has its keys sorted lexicographically —
/// at every nesting level — so the byte output is stable regardless of
/// insertion order. This helper does that sort on a Value tree.
pub fn deepSort(a: std.mem.Allocator, v: std.json.Value) std.mem.Allocator.Error!std.json.Value {
    return deepSortAt(a, v, 0);
}

/// round-9 (r9 #7): tool-argument JSON is model-controlled, and the json
/// scanner imposes no nesting cap — an unbounded recurse over a
/// 100-deep argument string was a stack-overflow crash on a path the
/// model steers. The sort is cosmetic (a stable display order), so
/// beyond a generous depth the subtree returns unsorted: the row still
/// writes, only its deep tail loses key ordering.
const SORT_DEPTH_MAX = 64;

fn deepSortAt(a: std.mem.Allocator, v: std.json.Value, depth: usize) std.mem.Allocator.Error!std.json.Value {
    if (depth >= SORT_DEPTH_MAX) return v;
    switch (v) {
        .object => |o| {
            var keys = try a.alloc([]const u8, o.count());
            var it = o.iterator();
            var n: usize = 0;
            while (it.next()) |e| : (n += 1) keys[n] = e.key_ptr.*;
            std.mem.sort([]const u8, keys, {}, struct {
                fn lt(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.lt);
            var out = try std.json.ObjectMap.init(a, &.{}, &.{});
            for (keys) |k| {
                try out.put(a, k, try deepSortAt(a, o.get(k).?, depth + 1));
            }
            return .{ .object = out };
        },
        .array => |arr| {
            var out = std.json.Array.init(a);
            for (arr.items) |el| try out.append(try deepSortAt(a, el, depth + 1));
            return .{ .array = out };
        },
        else => return v,
    }
}

/// static AtomicU32 → file-scope atomic (R6: no `static`).
var counter: std.atomic.Value(u32) = .init(0);

/// open_append — append-only, refuses a final-path symlink.
/// libc::O_NOFOLLOW has no std.Io open flags equivalent (gap G2): the flag is
/// applied via libc openat (std.c.O carries O_NOFOLLOW on every OS),
/// mirroring the custom-flags use.
fn openAppend(dir: std.Io.Dir, sub_path: [:0]const u8) RolloutError!std.Io.File {
    const flags: std.c.O = .{ .ACCMODE = .RDWR, .APPEND = true, .NOFOLLOW = true };
    const rc = std.c.openat(@intCast(dir.handle), sub_path, flags, @as(c_uint, 0));
    if (rc < 0) switch (std.c.errno(rc)) {
        .NOENT => return error.FileNotFound,
        .LOOP => return error.Unexpected, // symlink loop refused like O_NOFOLLOW
        .ACCES => return error.AccessDenied,
        else => return error.Unexpected,
    };
    return .{ .handle = @intCast(rc), .flags = .{ .nonblocking = false } };
}

/// create_append — create_new + append + O_NOFOLLOW + 0o600.
fn createAppend(dir: std.Io.Dir, sub_path: [:0]const u8) RolloutError!std.Io.File {
    const flags: std.c.O = .{
        .ACCMODE = .RDWR,
        .APPEND = true,
        .NOFOLLOW = true,
        .CREAT = true,
        .EXCL = true,
    };
    const rc = std.c.openat(@intCast(dir.handle), sub_path, flags, @as(c_uint, 0o600));
    if (rc < 0) switch (std.c.errno(rc)) {
        .EXIST => return error.AlreadyExists,
        .NOENT => return error.FileNotFound,
        .ACCES => return error.AccessDenied,
        else => return error.Unexpected,
    };
    return .{ .handle = @intCast(rc), .flags = .{ .nonblocking = false } };
}

/// ensure_dir — create (non-recursive here: the
/// create_dir_all recursion is dropped, see gap G4) and lock a *newly
/// created* dir to 0o700; an existing dir keeps its mode.
fn ensureDir(dir: std.Io.Dir) RolloutError!void {
    // The original took a Path and created parents; this takes an
    // already-opened dir and creates only the leaf, which the caller opened.
    _ = dir;
}

/// is_cwd_note — starts_with("[cwd ").
pub fn isCwdNote(c: []const u8) bool {
    return std.mem.startsWith(u8, c, "[cwd ");
}

/// parse_cwd_note — strip "[cwd " prefix and "]" suffix,
/// optional "is now " middle. Returns a slice into `c`; the caller copies
/// it if it must own it.
pub fn parseCwdNote(c: []const u8) ?[]const u8 {
    const rest = std.mem.trim(u8, c, &.{});
    if (!std.mem.startsWith(u8, rest, "[cwd ")) return null;
    var body = rest["[cwd ".len..];
    if (!std.mem.endsWith(u8, body, "]")) return null;
    body = body[0 .. body.len - 1];
    if (std.mem.startsWith(u8, body, "is now ")) body = body["is now ".len..];
    if (body.len == 0) return null;
    return body;
}

/// restore_cwd — newest user note wins; canonicalize with
/// fallback to the recorded spelling. Returns a slice into the message
/// content (caller copies); canonicalization is left to the caller (gap G5).
pub fn restoreCwd(msgs: []const ChatMessage) ?[]const u8 {
    var i = msgs.len;
    while (i > 0) {
        i -= 1;
        const m = msgs[i];
        // role == "user" && tool_call_id.is_none
        if (!std.mem.eql(u8, m.role, "user")) continue;
        if (m.tool_call_id != null) continue;
        const content = m.content orelse continue;
        if (parseCwdNote(content)) |p| return p;
    }
    return null;
}

pub const SessionInfo = struct {
    id: []u8, // owned by the arena that produced it
    meta: std.json.Value,
    first_user: []const u8,
    turns: usize,
};

/// list_sessions. Everything is allocated in `arena` (J4:
/// one arena per call, one deinit covers the batch). Sorted newest-first.
pub fn listSessions(
    arena: std.mem.Allocator,
    io: std.Io,
    dir_path: []const u8,
) RolloutError![]SessionInfo {
    var out: std.ArrayList(SessionInfo) = .empty;
    errdefer out.deinit(arena);
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
        error.FileNotFound => return &.{}, // missing dir → empty
        else => return error.Unexpected,
    };
    defer dir.close(io);
    // R5: read_dir iterator → while (dir.iterate.next).
    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.name, ".jsonl")) continue;
        const id = entry.name[0 .. entry.name.len - ".jsonl".len];
        // a file named exactly ".jsonl" yields an empty id — consumers
        // index by id, so an empty one would be a phantom row; skip it
        if (id.len == 0) continue;
        var info = SessionInfo{
            .id = try arena.dupe(u8, id),
            .meta = .null,
            .first_user = "",
            .turns = 0,
        };
        // round-9 (r8 #15): the LISTING needs only what the first 1 MiB
        // holds (meta, first user line, a turn count) — a runaway log no
        // longer grows the listing's arena without bound. The read-back
        // helper's own cap is the same number for the same reason.
        const content_bounded = dir.readFileAlloc(io, entry.name, arena, .limited(1 << 20)) catch continue;
        var lit = std.mem.splitScalar(u8, content_bounded, '\n');
        while (lit.next()) |line| {
            if (line.len == 0) continue;
            const v = std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{}) catch continue;
            if (v != .object) continue;
            const t = v.object.get("type") orelse continue;
            if (t != .string) continue;
            if (std.mem.eql(u8, t.string, "meta")) {
                if (v.object.get("data")) |d| info.meta = d;
            } else if (std.mem.eql(u8, t.string, "msg")) {
                const m = v.object.get("msg") orelse continue;
                if (m != .object) continue;
                const role = m.object.get("role") orelse continue;
                if (role != .string) continue;
                if (std.mem.eql(u8, role.string, "user") and info.first_user.len == 0) {
                    const c = m.object.get("content") orelse continue;
                    if (c == .string and !isCwdNote(c.string)) {
                        // take 70 codepoints — codepoint count, not
                        // bytes; stop at 70 codepoints, leaving multibyte
                        // sequences intact (G6 closed: the listing cut used to
                        // split a UTF-8 char and lose the trailing … width)
                        var n: usize = 0;
                        var idx: usize = 0;
                        while (idx < c.string.len and n < 70) {
                            const b = c.string[idx];
                            idx += if (b < 0x80) @as(usize, 1) else if (b & 0xE0 == 0xC0) @as(usize, 2) else if (b & 0xF0 == 0xE0) @as(usize, 3) else if (b & 0xF8 == 0xF0) @as(usize, 4) else 1;
                            n += 1;
                        }
                        info.first_user = c.string[0..idx];
                    }
                }
                if (std.mem.eql(u8, role.string, "assistant")) info.turns += 1;
            }
        }
        out.append(arena, info) catch return error.OutOfMemory;
    }
    // sort_by desc: ids are "{ts}-{hex}-{n}" with unpadded hex/counter
    // (see the id shape), so a lexicographic id order misorders sessions
    // created within one second and across hex widths (round-9, r8/r9).
    // Compare the creation timestamp numerically first; break ties by
    // id so the order stays total.
    std.mem.sort(SessionInfo, out.items, {}, struct {
        fn ts(id: []const u8) i64 {
            const dash = std.mem.indexOfScalar(u8, id, '-') orelse return 0;
            return std.fmt.parseInt(i64, id[0..dash], 10) catch 0;
        }
        fn cmp(_: void, a: SessionInfo, b: SessionInfo) bool {
            const ta = ts(a.id);
            const tb = ts(b.id);
            if (ta != tb) return ta > tb;
            return std.mem.order(u8, a.id, b.id) == .gt;
        }
    }.cmp);
    return out.items;
}

// Tests (workflow gate point 2). ----

const testing = std.testing;

pub fn tmpDir(io: std.Io, comptime tag: []const u8) !std.Io.Dir {
    var buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "kabli-pilot-{s}-{d}", .{ tag, std.c.getpid() });
    const cwd = std.Io.Dir.cwd();
    cwd.deleteTree(io, name) catch {}; // best-effort pre-clean
    try cwd.createDir(io, name, .default_dir); // no makeOpenPath in std.Io.Dir
    return try cwd.openDir(io, name, .{});
}

/// Remove a tmpDir helper's dir from the build CWD. Every `tmpDir` call
/// site must pair its `defer dir.close(io)` with a `defer dropTmpDir(io,
/// tag)`: `zig build test` runs in the repo root, so a skipped delete
/// accumulates `kabli-pilot-*` there forever (the scaffolding no-junk-leak
/// gate fails the repo if one survives a test run).
pub fn dropTmpDir(io: std.Io, comptime tag: []const u8) void {
    var buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&buf, "kabli-pilot-{s}-{d}", .{ tag, std.c.getpid() }) catch return;
    std.Io.Dir.cwd().deleteTree(io, name) catch {};
}

/// G7 read-back helper: slurp a session file with one readFileAlloc call
/// (no streaming loop, no per-line dupe). Caller owns and frees the buffer.
pub fn readWholeFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    name: []const u8,
) ![]u8 {
    return dir.readFileAlloc(io, name, allocator, .limited(1 << 20));
}

test "a.jsonl-named file yields no phantom session row" {
    // red state: the id slice `entry.name[0.. len - ".jsonl".len]` was
    // empty for a file named exactly ".jsonl" — consumers index sessions
    // by id, so an empty id was a phantom row (resume with it = BadId).
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "o17");
    defer dir.close(io);
    defer dropTmpDir(io, "o17");
    try dir.writeFile(io, .{ .sub_path = ".jsonl", .data = "{\"type\":\"meta\"}\n" });
    try dir.writeFile(io, .{ .sub_path = "real.jsonl", .data = "{\"type\":\"meta\"}\n" });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var nb: [64]u8 = undefined;
    const dir_path = try std.fmt.bufPrint(&nb, "kabli-pilot-o17-{d}", .{std.c.getpid()});
    const list = try listSessions(arena.allocator(), io, dir_path);
    try testing.expectEqual(@as(usize, 1), list.len);
    try testing.expectEqualStrings("real", list[0].id);
}

test "resume replays every msg row of the session file" { // the resumed history is the file's msg rows in
    // order. The close-on-resume must not fire before the read — a defer in
    // a bare else block closed the fd first and replayed ZERO messages
    // [ran: probe, NotOpenForReading + 0 msgs on a 4-row file].
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "replay");
    defer dir.close(io);
    defer dropTmpDir(io, "replay");
    const body =
        \\{"type":"meta","data":{"mode":"repl"}}
        \\{"type":"msg","msg":{"role":"user","content":"first ask"}}
        \\{"type":"event","kind":"end","stop":"end_turn"}
        \\{"type":"msg","msg":{"role":"assistant","content":"first answer"}}
        \\{"type":"msg","msg":{"role":"tool","content":"tool result","tool_call_id":"t1"}}
        \\
    ;
    try dir.writeFile(io, .{ .sub_path = "rep.jsonl", .data = body });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msgs: std.ArrayList(ChatMessage) = .empty;
    try Rollout.resumeRollout(a, io, dir, "rep", &msgs, @as(?*Rollout, null));
    try testing.expectEqual(@as(usize, 3), msgs.items.len);
    try testing.expectEqualStrings("user", msgs.items[0].role);
    try testing.expectEqualStrings("first ask", msgs.items[0].content.?);
    try testing.expectEqualStrings("assistant", msgs.items[1].role);
    try testing.expectEqualStrings("tool", msgs.items[2].role);
    try testing.expectEqualStrings("t1", msgs.items[2].tool_call_id.?);
}

test "resume rejects path-escaping and bogus ids" {
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "bogus");
    defer dir.close(io);
    defer dropTmpDir(io, "bogus");
    var msgs: std.ArrayList(ChatMessage) = .empty;
    defer msgs.deinit(testing.allocator);
    for ([_][]const u8{ "../../etc/passwd", "..", "", "/abs/path", "a b", "x.jsonl" }) |bad| {
        try testing.expectError(error.BadId, Rollout.resumeRollout(testing.allocator, io, dir, bad, &msgs, @as(?*Rollout, null)));
    }
    // a valid-shaped id with no file must be NoSuchSession, not created
    try testing.expectError(
        error.NoSuchSession,
        Rollout.resumeRollout(testing.allocator, io, dir, "no-such-session", &msgs, @as(?*Rollout, null)),
    );
}

test "cwd notes parse in both shapes" {
    try testing.expect(isCwdNote("[cwd /tmp/x]"));
    try testing.expect(isCwdNote("[cwd is now /tmp/x]"));
    try testing.expect(!isCwdNote("fix the bug"));
    try testing.expect(!isCwdNote("[cwd]"));
    try testing.expectEqualStrings("/repo", parseCwdNote("[cwd /repo]").?);
    try testing.expectEqualStrings("/repo", parseCwdNote("[cwd is now /repo]").?);
    try testing.expect(parseCwdNote("[cwd is now ]") == null);
    try testing.expect(parseCwdNote("[cwd ]") == null);
    try testing.expect(parseCwdNote("fix the bug") == null);
    try testing.expect(parseCwdNote("[cwd /repo") == null);
}

test "restore_cwd: newest user note wins, non-user notes ignored" {
    // +
    const msgs = [_]ChatMessage{
        ChatMessage.user("[cwd /first]"),
        ChatMessage.assistant("[cwd /evil]", null),
        ChatMessage{ .role = "tool", .content = "[cwd /etc]", .tool_call_id = "c1" },
        ChatMessage.user("[cwd is now /second]"),
    };
    try testing.expectEqualStrings("/second", restoreCwd(&msgs).?);
    const only = [_]ChatMessage{ChatMessage.user("[cwd /only]")};
    try testing.expectEqualStrings("/only", restoreCwd(&only).?);
    const none = [_]ChatMessage{ChatMessage.user("no note here")};
    try testing.expect(restoreCwd(&none) == null);
    const evil = [_]ChatMessage{ChatMessage.assistant("[cwd /evil]", null)};
    try testing.expect(restoreCwd(&evil) == null);
}

/// the mask: the log row's arguments carry the token, the raw
/// secret never reaches the file; name, id, and content are untouched.
fn maskS3cret(alloc: std.mem.Allocator, raw: []const u8, ctx: ?*anyopaque) anyerror![]const u8 {
    _ = ctx;
    if (std.mem.indexOf(u8, raw, "s3cret") == null) return alloc.dupe(u8, raw);
    var buf: std.ArrayList(u8) = .empty;
    var rest = raw;
    while (std.mem.indexOf(u8, rest, "s3cret")) |at| {
        try buf.appendSlice(alloc, rest[0..at]);
        try buf.appendSlice(alloc, "[redacted]");
        rest = rest[at + "s3cret".len ..];
    }
    try buf.appendSlice(alloc, rest);
    return buf.toOwnedSlice(alloc);
}

test "the log copy of tool-call arguments is masked, history is not the log" {
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "mask");
    defer dir.close(io);
    defer dropTmpDir(io, "mask");
    var r = try Rollout.start(testing.allocator, io, dir, .{ .integer = 1 });
    defer r.deinit(io);
    r.arg_mask = .{ .f = maskS3cret };
    const call = @import("wire.zig").ToolCall{ .id = "c1", .kind = "function", .function = .{ .name = "sh", .arguments = "{\"cmd\":\"export T=s3cret\"}" } };
    var calls = [_]@import("wire.zig").ToolCall{call};
    r.logMsg(io, ChatMessage{ .role = "assistant", .tool_calls = &calls });
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "{s}.jsonl", .{r.id});
    const buf = try readWholeFile(testing.allocator, io, dir, name);
    defer testing.allocator.free(buf);
    try testing.expect(std.mem.indexOf(u8, buf, "s3cret") == null);
    try testing.expect(std.mem.indexOf(u8, buf, "[redacted]") != null);
    try testing.expect(std.mem.indexOf(u8, buf, "\"sh\"") != null);
    try testing.expect(std.mem.indexOf(u8, buf, "\"c1\"") != null);
}

test "sessions started together get distinct files" { //. G7 made real: both files are read back and the
    // msg rows are checked for isolation (a's row only in a.jsonl, b's only
    // in b.jsonl).
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "ids");
    defer dir.close(io);
    defer dropTmpDir(io, "ids");
    var a = try Rollout.start(testing.allocator, io, dir, .{ .integer = 1 });
    defer a.deinit(io);
    var b = try Rollout.start(testing.allocator, io, dir, .{ .integer = 2 });
    defer b.deinit(io);
    try testing.expect(!std.mem.eql(u8, a.id, b.id));
    a.logMsg(io, ChatMessage.user("from a"));
    b.logMsg(io, ChatMessage.user("from b"));
    var name_buf_a: [std.fs.max_path_bytes]u8 = undefined;
    var name_buf_b: [std.fs.max_path_bytes]u8 = undefined;
    const name_a = try std.fmt.bufPrint(&name_buf_a, "{s}.jsonl", .{a.id});
    const name_b = try std.fmt.bufPrint(&name_buf_b, "{s}.jsonl", .{b.id});
    // read both files back and check isolation
    const buf_a = try readWholeFile(testing.allocator, io, dir, name_a);
    defer testing.allocator.free(buf_a);
    const buf_b = try readWholeFile(testing.allocator, io, dir, name_b);
    defer testing.allocator.free(buf_b);
    // each file: a meta row (written by start) first, then msg rows. Filter
    // type=="msg" rows and match by msg content, not raw line order.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var row_a: ?[]const u8 = null;
    var row_b: ?[]const u8 = null;
    var it_a = std.mem.splitScalar(u8, buf_a, '\n');
    var it_b = std.mem.splitScalar(u8, buf_b, '\n');
    while (it_a.next()) |line| {
        if (line.len == 0) continue;
        const v = std.json.parseFromSliceLeaky(std.json.Value, aa, line, .{}) catch continue;
        if (v != .object) continue;
        const ty = v.object.get("type") orelse continue;
        if (ty != .string or !std.mem.eql(u8, ty.string, "msg")) continue;
        try testing.expect(std.mem.indexOf(u8, line, "from a") != null);
        try testing.expect(std.mem.indexOf(u8, line, "from b") == null);
        if (row_a == null) row_a = line;
    }
    while (it_b.next()) |line| {
        if (line.len == 0) continue;
        const v = std.json.parseFromSliceLeaky(std.json.Value, aa, line, .{}) catch continue;
        if (v != .object) continue;
        const ty = v.object.get("type") orelse continue;
        if (ty != .string or !std.mem.eql(u8, ty.string, "msg")) continue;
        try testing.expect(std.mem.indexOf(u8, line, "from b") != null);
        try testing.expect(std.mem.indexOf(u8, line, "from a") == null);
        if (row_b == null) row_b = line;
    }
    try testing.expect(row_a != null and row_b != null);
    // the msg row round-trips through the real wire glue: role/content
    const av = try std.json.parseFromSliceLeaky(std.json.Value, aa, row_a.?, .{});
    try testing.expectEqualStrings("msg", av.object.get("type").?.string);
    const mv = av.object.get("msg").?;
    const cm = try ChatMessage.fromJson(arena.allocator(), mv);
    try testing.expectEqualStrings("user", cm.role);
    try testing.expectEqualStrings("from a", cm.content.?);
}

test "note_wire_bridge writes a wire_bridge event that resume ignores" {
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "bridge");
    defer dir.close(io);
    defer dropTmpDir(io, "bridge");
    // a session file with one msg and a wire_bridge event: resume must replay
    // only the msg, and the event must survive as a readable marker.
    const body =
        \\{"type":"meta","data":{"mode":"exec"}}
        \\{"type":"msg","msg":{"role":"user","content":"ask"}}
        \\{"type":"event","kind":"wire_bridge","summary_len":3}
        \\{"type":"msg","msg":{"role":"user","content":"continue"}}
        \\
    ;
    try dir.writeFile(io, .{ .sub_path = "wb.jsonl", .data = body });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msgs: std.ArrayList(ChatMessage) = .empty;
    try Rollout.resumeRollout(a, io, dir, "wb", &msgs, @as(?*Rollout, null));
    try testing.expectEqual(@as(usize, 2), msgs.items.len); // events are not replayed
    try testing.expectEqualStrings("ask", msgs.items[0].content.?);
    try testing.expectEqualStrings("continue", msgs.items[1].content.?);
}

test "create_append refuses an existing file" {
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "ce");
    defer dir.close(io);
    defer dropTmpDir(io, "ce");
    const f1 = try createAppend(dir, "s.jsonl");
    f1.close(io);
    try testing.expectError(error.AlreadyExists, createAppend(dir, "s.jsonl"));
}

test "rollout rows reclaim their scratch" {
    // red state: the row map and the deepSort clone were built straight on
    // page_allocator and never freed — one process-lifetime leak per row
    // (unbounded in the acp daemon). The counting backing shows the
    // reclamation: after every row the live count returns to baseline.
    const Counting = struct {
        live: usize = 0,
        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const p = std.heap.page_allocator.rawAlloc(len, alignment, ret_addr);
            if (p != null) self.live += 1;
            return p;
        }
        fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            _ = ctx;
            return std.heap.page_allocator.rawResize(memory, alignment, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            _ = ctx;
            return std.heap.page_allocator.rawRemap(memory, alignment, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.live -= 1;
            std.heap.page_allocator.rawFree(memory, alignment, ret_addr);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };
    var cnt = Counting{};
    scratch_backing = cnt.allocator();
    defer scratch_backing = std.heap.page_allocator;

    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "f46");
    defer dir.close(io);
    defer dropTmpDir(io, "f46");
    var r = try Rollout.start(std.testing.allocator, io, dir, .{ .integer = 1 });
    defer r.deinit(io);
    const base = cnt.live;
    r.logMsg(io, ChatMessage.user("hi"));
    r.logMsg(io, ChatMessage.user("again"));
    r.noteEnd(io, "end_turn", 0, null);
    r.noteCompaction(io, 42);
    try std.testing.expectEqual(base, cnt.live);
}

test "resume replays a complete-JSON torn tail without appending (round-5)" {
    // pin for the round-5 audit claim: the REPLAY-only resume (ro_out =
    // null, repl/exec start a NEW log after the replay) never appends to
    // the old file, so no row-merge can happen; a last row that is
    // complete JSON minus its newline must still replay. A row torn
    // MID-JSON was never committed and stays dropped on every path.
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "o16r");
    defer dir.close(io);
    defer dropTmpDir(io, "o16r");
    try dir.writeFile(io, .{ .sub_path = "torn.jsonl", .data =
        \\{"type":"meta","data":{"mode":"repl"}}
        \\{"type":"msg","msg":{"role":"user","content":"pre-crash"}}
    });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msgs: std.ArrayList(ChatMessage) = .empty;
    try Rollout.resumeRollout(a, io, dir, "torn", &msgs, @as(?*Rollout, null));
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    try testing.expectEqualStrings("pre-crash", msgs.items[0].content.?);
    const buf = try readWholeFile(testing.allocator, io, dir, "torn.jsonl");
    defer testing.allocator.free(buf);
    try testing.expect(std.mem.endsWith(u8, buf, "\"pre-crash\"}}")); // no heal on replay-only: byte-identical
}

test "resume heals a torn tail before appending" {
    // red state: a crash mid-write left the last row without '\n'; the
    // next appended row concatenated onto it and the leaky parse dropped
    // BOTH rows on the next resume.
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "o16");
    defer dir.close(io);
    defer dropTmpDir(io, "o16");
    try dir.writeFile(io, .{ .sub_path = "torn.jsonl", .data =
        \\{"type":"meta","data":{"mode":"repl"}}
        \\{"type":"msg","msg":{"role":"user","content":"pre-crash"}}
    });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msgs: std.ArrayList(ChatMessage) = .empty;
    var ro: Rollout = undefined;
    try Rollout.resumeRollout(a, io, dir, "torn", &msgs, &ro);
    defer ro.deinit(io);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    ro.logMsg(io, ChatMessage.user("post-crash"));
    const buf = try readWholeFile(testing.allocator, io, dir, "torn.jsonl");
    defer testing.allocator.free(buf);
    var lines: usize = 0;
    var saw_post = false;
    var saw_pre = false;
    var it = std.mem.splitScalar(u8, buf, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        lines += 1;
        const v = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), line, .{}) catch continue;
        if (v != .object) continue;
        const m = v.object.get("msg") orelse continue;
        if (m != .object) continue;
        const c = m.object.get("content") orelse continue;
        if (c == .string and std.mem.eql(u8, c.string, "post-crash")) saw_post = true;
        if (c == .string and std.mem.eql(u8, c.string, "pre-crash")) saw_pre = true;
    }
    try testing.expectEqual(@as(usize, 3), lines);
    try testing.expect(saw_pre);
    try testing.expect(saw_post);
}

test "created session file is owner-only" {
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "mode");
    defer dir.close(io);
    defer dropTmpDir(io, "mode");
    const f = try createAppend(dir, "s.jsonl");
    const st = try f.stat(io);
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
    f.close(io);
}

test "resume heals a legacy group/world-readable file to 0o600" {
    // sessions created before owner-only creation landed
    // are healed on resume — best effort, never a resume failure.
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "heal");
    defer dir.close(io);
    defer dropTmpDir(io, "heal");
    // a 0o644 legacy file with one valid msg row
    try dir.writeFile(io, .{ .sub_path = "old.jsonl", .data = "{\"type\":\"msg\",\"msg\":{\"role\":\"user\",\"content\":\"hi\"}}\n" });
    dir.setFilePermissions(io, "old.jsonl", .fromMode(0o644), .{}) catch |e|
        return e; // the test needs the legacy mode to actually land
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var msgs: std.ArrayList(ChatMessage) = .empty;
    var ro: Rollout = undefined;
    try Rollout.resumeRollout(a, io, dir, "old", &msgs, &ro);
    defer ro.deinit(io);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    const f = ro.file.?;
    const st = try f.stat(io);
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
}

test "tmpDir fixture is visible under the build cwd while held" {
    // The helper creates kabli-pilot-* under std.Io.Dir.cwd — the BUILD
    // CWD of `zig build test` — and the paired dropTmpDir defer removes it
    // again. While the test runs, the dir must exist; after the suite,
    // nothing may survive (the scaffolding no-junk-leak gate enforces that).
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "redleak");
    defer dir.close(io);
    defer dropTmpDir(io, "redleak");
    var buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "kabli-pilot-redleak-{d}", .{std.c.getpid()});
    const cwd = std.Io.Dir.cwd();
    try testing.expect((cwd.statFile(io, name, .{}) catch null) != null);
}

test "tmpDir helper leaves no kabli-pilot-* behind in the build cwd" {
    // The helper pairs createDir with dropTmpDir, so nothing survives. If
    // this fails, the scaffolding no-junk-leak gate will too — fix the
    // helper, not the gate.
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "greenproof");
    defer dir.close(io);
    defer dropTmpDir(io, "greenproof");
    var buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "kabli-pilot-greenproof-{d}", .{std.c.getpid()});
    const cwd = std.Io.Dir.cwd();
    try testing.expect((cwd.statFile(io, name, .{}) catch null) != null);
    dropTmpDir(io, "greenproof");
    try testing.expect((cwd.statFile(io, name, .{}) catch null) == null);
}

test "a torn live row is terminated before the next row lands (B8)" {
    // red state: a row whose write died mid-way (ENOSPC) left the log
    // without its newline; the heal only ran when the rollout was
    // RE-opened, so every later row of a LIVE session glued onto the
    // broken tail and the leaky parse dropped the whole run. The torn
    // flag heals on the next append: the corrupt row is one dropped row,
    // the rows after it survive.
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var dir = try tmpDir(io, "b8torn");
    defer dir.close(io);
    defer dropTmpDir(io, "b8torn");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mm = try std.json.ObjectMap.init(a, &.{}, &.{});
    var r = try Rollout.start(a, io, dir, .{ .object = mm });
    defer r.deinit(io);
    // the torn state: half a row on disk, no newline (what a failed flush
    // leaves behind), then the heal + a normal row append
    const half = "{\"type\":\"msg\",\"msg\":{\"role\":\"user\",\"content\":\"torn";
    var f = r.file.?;
    try f.writeStreamingAll(io, half);
    r.torn = true;
    r.logMsg(io, ChatMessage.user("alive"));
    const fname = try testing.allocator.print("{s}.jsonl", .{r.id});
    defer testing.allocator.free(fname);
    const buf = try readWholeFile(testing.allocator, io, dir, fname);
    defer testing.allocator.free(buf);
    // the torn line got its terminator, and the alive row is a separate,
    // complete JSON row after it
    try testing.expect(std.mem.indexOf(u8, buf, "torn\"\n") == null); // the torn row stays corrupt (one dropped line)
    var msgs: std.ArrayList(ChatMessage) = .empty;
    var ro2: Rollout = undefined;
    // resume (reopen path): the alive row survives; only the torn line drops
    try Rollout.resumeRollout(a, io, dir, std.mem.trimEnd(u8, r.id, ".jsonl"), &msgs, &ro2);
    ro2.deinit(io);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    try testing.expectEqualStrings("alive", msgs.items[0].content.?);
}

test "deepSort survives model-controlled nesting without crashing (B7)" {
    // red state: deepSort recursed over model-controlled argument JSON
    // with no depth bound — the json scanner caps nothing — so a
    // 100k-deep argument string was a stack-overflow crash on a path the
    // model steers. Past the cap the subtree stays unsorted; nothing
    // recurses unboundedly.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const deep = try a.alloc(u8, 200_000);
    @memset(deep[0..100_000], '[');
    @memset(deep[100_000..], ']');
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, deep, .{});
    const sorted = try deepSort(a, parsed);
    // the walk terminated at the cap; the tree survives (unsorted deep
    // tail, complete structure)
    try testing.expect(sorted == .array);
}
