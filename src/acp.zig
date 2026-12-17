//! blurb: The Agent Client Protocol v1 server.
//! Minimal ACP (Agent Client Protocol) v1 server over newline-delimited
//! JSON-RPC 2.0 on stdin/stdout.
//! Design: kabli executes tools itself (policy stack intact);
//! the editor receives session/update progress and answers permission
//! requests. stdout is RESERVED for protocol frames.
//! Known gaps:
//! No async: Conn is pure state over an out-queue + pending map; the
//! writer thread and stdin reader are driven by a poll loop.
//! `request_cancel`'s races are a poll of the pending entry.

const std = @import("std");
const Io = std.Io;
const tools_shell = @import("tools_shell.zig");
const tools_fs = @import("tools_fs.zig");
const tools_mcp = @import("tools_mcp.zig");
const checks = @import("checks.zig");
const Allocator = std.mem.Allocator;
const engine = @import("engine.zig");
const wire = @import("wire.zig");
const rollout = @import("rollout.zig");
const client = @import("client.zig");
const config = @import("config.zig");
const policy = @import("policy.zig");
const skills = @import("skills.zig");
const agent = @import("agent.zig");
const help_text = @import("help_text.zig");

/// ACP protocol version this build speaks. Bumped only for a breaking wire
/// change, and then `ACP_MIN_PROTOCOL_VERSION` moves with it.
pub const ACP_PROTOCOL_VERSION: u64 = 1;
/// Oldest client this build still accepts. The support window is exactly
/// these two constants — clients compare `agentInfo.version` /
/// `agentInfo.protocolVersionMin` to detect a kabli they cannot drive.
pub const ACP_MIN_PROTOCOL_VERSION: u64 = 1;

/// Byte-length cap at a UTF-8 char boundary, ellipsis-terminated.
/// Caller owns the returned buffer.
pub fn cap(a: Allocator, s: []const u8, max: usize) Allocator.Error![]u8 {
    if (s.len <= max) return a.dupe(u8, s);
    var e = max;
    while (e > 0 and !std.unicode.utf8ValidateSlice(s[e - 1 .. e])) e -= 1;
    return a.print("{s}…", .{s[0..e]});
}

/// ACP tool-call kind for the editor UI.
pub fn toolKind(name: []const u8) []const u8 {
    if (std.mem.eql(u8, name, "shell")) return "execute";
    if (std.mem.eql(u8, name, "read_file")) return "read";
    if (std.mem.eql(u8, name, "write_file") or std.mem.eql(u8, name, "apply_patch")) return "edit";
    if (std.mem.eql(u8, name, "grep")) return "search";
    return "other";
}

/// Map an engine stop to the ACP stop reason string. Our own guardrails
/// (step_limit/repeat_loop/no_progress/stream_loop/context_exhausted)
/// are exactly ACP's "turn ended on request budget" reason; reporting them
/// as end_turn told the editor the model had finished. The note naming the
/// specific cause is already in history and was streamed as it happened.
pub fn stopReason(s: engine.Stop) []const u8 {
    return switch (s) {
        .end_turn => "end_turn",
        .max_tokens => "max_tokens",
        .step_limit, .repeat_loop, .no_progress, .stream_loop, .context_exhausted => "max_turn_requests",
        .checks_failed, .reported, .no_report, .empty_reply => "end_turn",
        // ACP has no timeout stop reason: the turn stops like a cancel, and
        // the real cause rides `_meta["kabli/stop"] = "timeout"`.
        .timeout => "cancelled",
        .cancelled => "cancelled",
    };
}

/// Best-effort numeric `"id"` extraction from a broken frame, for -32700
/// routing. Hand scanner (no regex dependency): `"id"` then `:` then an
/// optional `-` and digits. A false positive on a pathological frame may
/// misroute one error — acceptable versus hanging the caller forever.
pub fn salvageId(line: []const u8) ?i64 {
    const at = std.mem.indexOf(u8, line, "\"id\"") orelse return null;
    var i = at + 4;
    while (i < line.len and std.ascii.isWhitespace(line[i])) i += 1;
    if (i >= line.len or line[i] != ':') return null;
    i += 1;
    while (i < line.len and std.ascii.isWhitespace(line[i])) i += 1;
    var neg = false;
    if (i < line.len and line[i] == '-') {
        neg = true;
        i += 1;
    }
    const digits_start = i;
    while (i < line.len and std.ascii.isDigit(line[i])) i += 1;
    if (i == digits_start) return null; // bare "-" or no digits
    const n = std.fmt.parseInt(i64, line[digits_start..i], 10) catch return null;
    return if (neg) -n else n;
}

test "salvageId extracts numeric" {
    try std.testing.expectEqual(@as(?i64, 42), salvageId("{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":broken"));
    try std.testing.expectEqual(@as(?i64, -7), salvageId("{\"id\": -7,\"x\""));
    try std.testing.expectEqual(@as(?i64, null), salvageId("not json at all"));
    try std.testing.expectEqual(@as(?i64, null), salvageId("{\"id\":\"abc\"}"));
    try std.testing.expectEqual(@as(?i64, null), salvageId("{\"id\":}"));
}

test "cap keeps ascii and cuts at boundary" {
    const a = std.testing.allocator;
    {
        const s = try cap(a, "short", 120);
        defer a.free(s);
        try std.testing.expectEqualStrings("short", s);
    }
    {
        const s = try cap(a, "0123456789", 4);
        defer a.free(s);
        try std.testing.expectEqualStrings("0123…", s);
    }
    {
        // multi-byte char straddling the cap: back off to the boundary
        const s = try cap(a, "aébc", 2);
        defer a.free(s);
        try std.testing.expectEqualStrings("a…", s);
    }
}

test "toolKind and stopReason" {
    try std.testing.expectEqualStrings("execute", toolKind("shell"));
    try std.testing.expectEqualStrings("edit", toolKind("apply_patch"));
    try std.testing.expectEqualStrings("other", toolKind("mystery"));
    try std.testing.expectEqualStrings("max_turn_requests", stopReason(.repeat_loop));
    try std.testing.expectEqualStrings("end_turn", stopReason(.checks_failed));
    try std.testing.expectEqualStrings("cancelled", stopReason(.cancelled));
    // ACP has no timeout reason: the turn stops as cancelled and the cause
    // rides _meta["kabli/stop"] = "timeout" (not max_turn_requests)
    try std.testing.expectEqualStrings("cancelled", stopReason(.timeout));
}

// Pack — per-conversation state ----

// Conn — shared outbound connection ----

/// Shared outbound connection: an out-queue of frames, drained inline at
/// every point the daemon yields or emits (there is no writer thread),
/// plus a registry of requests we sent to the client (permission prompts
/// etc.) awaiting answers; the unbounded channel
/// becomes an unmanaged ArrayList, and the
/// oneshot map becomes a pending map the reader thread polls.
pub const Conn = struct {
    a: Allocator,
    /// Frames waiting to be drained; drains happen inline, not on a thread.
    out: std.ArrayList(std.json.Value) = .empty,
    /// Keyed by stringified id: JSON-RPC ids may be numbers or strings,
    /// and a numeric peer id must still route (both sides stringify the
    /// same).
    pending: std.StringHashMapUnmanaged(*Pending) = .empty,
    next_id: std.atomic.Value(i64) = .init(1),

    /// One awaiting outbound request: the answer slot plus the cancel flag
    /// the turn watches (request_cancel's select arms).
    pub const Pending = struct {
        /// Set by routeResponse; null until the client answers.
        answer: ?std.json.Value = null,
        /// Set when the turn's cancel flag flips before an answer arrives;
        /// the stale entry is removed so a late client answer cannot leak.
        cancelled: bool = false,
    };

    pub fn init(a: Allocator) Conn {
        return .{ .a = a };
    }

    /// R1: frees the queue and any still-pending entries. Answers are
    /// owned by whoever consumed them; unconsumed ones are freed here.
    pub fn deinit(self: *Conn) void {
        for (self.out.items) |v| freeValue(self.a, v);
        self.out.deinit(self.a);
        var it = self.pending.iterator();
        while (it.next()) |kv| {
            self.a.free(kv.key_ptr.*);
            if (kv.value_ptr.*.answer) |v| freeValue(self.a, v);
            self.a.destroy(kv.value_ptr.*);
        }
        self.pending.deinit(self.a);
    }

    /// `send`. Queue a frame; the writer drains it. Queue-full
    /// is not an error here (a full queue drops the frame silently).
    /// Ownership boundary: the queue keeps a deep copy; the builder's own
    /// entries allocation (obj's put storage) is released here — keys and
    /// string values in a builder result are borrowed and stay untouched.
    pub fn send(self: *Conn, v: std.json.Value) void {
        // round-5: the deep copy is fallible now — an OOM drops the frame
        // (this queue's documented loss shape) instead of crashing; the
        // append-OOM path frees the dupe it just made (the old `catch {}`
        // leaked it)
        const dv = dupeValue(self.a, v) catch {
            freeBuilderEntries(self.a, v);
            return;
        };
        self.out.append(self.a, dv) catch freeValue(self.a, dv);
        freeBuilderEntries(self.a, v);
    }

    /// `respond`.
    pub fn respond(self: *Conn, id: std.json.Value, result: std.json.Value) void {
        self.send(obj(self.a, &.{
            .{ "jsonrpc", str("2.0") },
            .{ "id", id },
            .{ "result", result },
        }));
    }

    /// `respond_err`.
    pub fn respondErr(self: *Conn, id: std.json.Value, code: i64, msg: []const u8) void {
        self.send(obj(self.a, &.{
            .{ "jsonrpc", str("2.0") },
            .{ "id", id },
            .{ "error", obj(self.a, &.{
                .{ "code", std.json.Value{ .integer = code } },
                .{ "message", str(msg) },
            }) },
        }));
    }

    /// `notify`.
    pub fn notify(self: *Conn, method: []const u8, params: std.json.Value) void {
        self.send(obj(self.a, &.{
            .{ "jsonrpc", str("2.0") },
            .{ "method", str(method) },
            .{ "params", params },
        }));
    }

    /// `update`.
    pub fn update(self: *Conn, session_id: []const u8, upd: std.json.Value) void {
        self.notify("session/update", obj(self.a, &.{
            .{ "sessionId", str(session_id) },
            .{ "update", upd },
        }));
    }

    /// unique display-only id (shares the request counter so it never
    /// collides with a real RPC id) —
    pub fn dispId(self: *Conn) i64 {
        return self.next_id.fetchAdd(1, .monotonic);
    }

    /// Register an outbound client request (permission prompt,
    /// elicitation) and queue its frame. Returns the stringified id key
    /// the caller polls with.
    /// setup half; the select/wait half is the caller's poll loop.
    pub fn requestStart(
        self: *Conn,
        method: []const u8,
        params: std.json.Value,
    ) Allocator.Error![]u8 {
        const id = self.next_id.fetchAdd(1, .monotonic);
        const p = try self.a.create(Pending);
        p.* = .{};
        const key = try self.a.print("{d}", .{id});
        errdefer self.a.free(key);
        try self.pending.put(self.a, key, p);
        self.send(obj(self.a, &.{
            .{ "jsonrpc", str("2.0") },
            .{ "id", std.json.Value{ .integer = id } },
            .{ "method", str(method) },
            .{ "params", params },
        }));
        return key;
    }

    /// Route an inbound JSON-RPC response to the waiting request. True if
    /// ours. Accepts numeric and string ids (both stringified the same way
    /// as insert).
    pub fn routeResponse(self: *Conn, v: std.json.Value) bool {
        const id = v.object.get("id") orelse return false;
        var buf: [32]u8 = undefined;
        const key: []const u8 = switch (id) {
            .integer => |n| std.fmt.bufPrint(&buf, "{d}", .{n}) catch return false,
            .string => |s| s,
            else => return false,
        };
        if (key.len == 0) return false;
        const p = self.pending.get(key) orelse return false;
        // round-5: a dupe OOM routes the response into the dropped-
        // response accounting (false at the caller) instead of crashing —
        // the pending entry stays armed and expires by its own rules
        p.answer = dupeValue(self.a, v) catch return false;
        return true;
    }

    /// Take a pending entry out of the registry, transferring ownership of
    /// the key and the answer to the caller. The poll half of
    /// request_cancel: the caller checks `answer`/`cancelled` and calls
    /// this on either outcome so a late client answer cannot leak.
    pub fn takePending(self: *Conn, key: []const u8) ?*Pending {
        const kv = self.pending.fetchRemove(key) orelse return null;
        self.a.free(kv.key);
        return kv.value;
    }

    /// Remove a pending entry and free everything it owns: the key, any
    /// answer that raced into the slot, and the entry itself. The cancel
    /// half of request_cancel: the turn withdrew the request, so whatever
    /// the client answers later cannot route and the slot cannot leak.
    /// Returns whether an answer was sitting in the slot — that result
    /// died unclaimed, which is what the dropped-answer note names.
    pub fn dropPending(self: *Conn, key: []const u8) bool {
        const kv = self.pending.fetchRemove(key) orelse return false;
        var had_answer = false;
        if (kv.value.answer) |v| {
            freeValue(self.a, v);
            had_answer = true;
        }
        self.a.free(kv.key);
        self.a.destroy(kv.value);
        return had_answer;
    }
};

/// Free a std.json.Value tree (same shape as mcp_client.zig freeValue).
fn freeValue(a: Allocator, v: std.json.Value) void {
    switch (v) {
        .number_string => |s| a.free(s),
        .string => |s| a.free(s),
        .array => |list| {
            for (list.items) |item| freeValue(a, item);
            list.deinit();
        },
        .object => |o| {
            var it = o.iterator();
            while (it.next()) |kv| {
                a.free(kv.key_ptr.*);
                freeValue(a, kv.value_ptr.*);
            }
            var mo = o;
            mo.deinit(a);
        },
        else => {},
    }
}

/// Release ONLY a builder result's own entries allocation (obj's put
/// storage). Keys and values inside are borrowed — never freed here.
fn freeBuilderEntries(a: Allocator, v: std.json.Value) void {
    switch (v) {
        .object => |o| {
            var it = o.iterator();
            while (it.next()) |kv| freeBuilderEntries(a, kv.value_ptr.*);
            var mo = o;
            mo.deinit(a);
        },
        .array => |list| {
            for (list.items) |item| freeBuilderEntries(a, item);
            var ma = list;
            ma.deinit();
        },
        else => {},
    }
}

/// Build an object Value from key/value pairs. Keys and string values are
/// duped; other values are stored as given (caller keeps ownership of any
/// allocated payload it passed in — frames are freed by the writer drain).
/// Deep-copy a Value with `a` (frames are owned by the out queue, so
/// these frames are owned by the out queue, so the builders dupe).
/// round-5: fallible — the old shape `catch unreachable`d every
/// allocation, so a large peer frame turned an OOM into a process
/// crash; the two call sites now drop the frame instead.
fn dupeValue(a: Allocator, v: std.json.Value) Allocator.Error!std.json.Value {
    return switch (v) {
        .string => |s| .{ .string = try a.dupe(u8, s) },
        .number_string => |s| .{ .number_string = try a.dupe(u8, s) },
        .array => |list| blk: {
            var out = std.json.Array.init(a);
            // on any failure the PARTIAL container is freed items included
            // (a bare deinit frees only the backing array and orphans the
            // already-duped items — round-5)
            errdefer freeValue(a, std.json.Value{ .array = out });
            for (list.items) |item| {
                const dv = try dupeValue(a, item);
                out.append(dv) catch {
                    freeValue(a, dv); // the good dupe the append dropped
                    return error.OutOfMemory;
                };
            }
            break :blk std.json.Value{ .array = out };
        },
        .object => |o| blk: {
            var out: std.json.ObjectMap = .{};
            errdefer freeValue(a, .{ .object = out });
            var it = o.iterator();
            while (it.next()) |kv| {
                const k = try a.dupe(u8, kv.key_ptr.*);
                errdefer a.free(k);
                const dv = try dupeValue(a, kv.value_ptr.*);
                out.put(a, k, dv) catch {
                    freeValue(a, dv); // the good dupe the put dropped
                    return error.OutOfMemory;
                };
            }
            break :blk .{ .object = out };
        },
        else => v,
    };
}

fn obj(a: Allocator, pairs: anytype) std.json.Value {
    var o: std.json.ObjectMap = .{};
    inline for (pairs) |pair| {
        const val: std.json.Value = pair[1]; // coerce bare tagged-union literals
        o.put(a, pair[0], val) catch {};
    }
    return .{ .object = o };
}

fn arr(a: Allocator, items: anytype) std.json.Value {
    var list = std.json.Array.init(a);
    inline for (items) |it| {
        const val: std.json.Value = it;
        list.append(val) catch {};
    }
    return std.json.Value{ .array = list };
}

fn str(s: []const u8) std.json.Value {
    return .{ .string = s };
}

test "usageMeta carries the run totals, with answer split from thinking" {
    var t: wire.Totals = .{};
    t.calls = 7;
    t.estimated_calls = 1;
    t.uncached_in = 1200;
    t.cached_in = 3000;
    t.out = 900;
    t.reasoning_out = 600;
    t.total_tokens = 5100;
    t.thinking_strikes_run = 2;
    var v = usageMeta(std.testing.allocator, &t);
    defer v.object.deinit(std.testing.allocator);
    const o = v.object;
    try std.testing.expectEqual(@as(i64, 7), o.get("calls").?.integer);
    try std.testing.expectEqual(@as(i64, 1), o.get("estimated_calls").?.integer);
    try std.testing.expectEqual(@as(i64, 1200), o.get("uncached_in").?.integer);
    try std.testing.expectEqual(@as(i64, 3000), o.get("cached_in").?.integer);
    try std.testing.expectEqual(@as(i64, 900), o.get("out").?.integer);
    try std.testing.expectEqual(@as(i64, 600), o.get("reasoning_out").?.integer);
    try std.testing.expectEqual(@as(i64, 300), o.get("answer_out").?.integer); // out - thinking
    try std.testing.expectEqual(@as(i64, 5100), o.get("total_tokens").?.integer);
    try std.testing.expectEqual(@as(i64, 2), o.get("thinking_strikes_run").?.integer);
}

/// The run's token accounting as one JSON object, attached to the prompt
/// result as `_meta.kabli/usage`. It is the same `Totals` the exec footer
/// prints, so an editor (or a web UI) can store per-run metrics without
/// scraping stdout. Thinking and answer are split because the answer rate,
/// not the raw output rate, is what makes a looping model look slow.
fn usageMeta(a: Allocator, t: *const wire.Totals) std.json.Value {
    const i = struct {
        fn f(n: u64) std.json.Value {
            return .{ .integer = @intCast(n) };
        }
    }.f;
    return obj(a, &.{
        .{ "calls", i(t.calls) },
        .{ "estimated_calls", i(t.estimated_calls) },
        .{ "uncached_in", i(t.uncached_in) },
        .{ "cached_in", i(t.cached_in) },
        .{ "out", i(t.out) },
        .{ "reasoning_out", i(t.reasoning_out) },
        .{ "answer_out", i(t.answerOut()) },
        .{ "total_tokens", i(t.total_tokens) },
        .{ "thinking_strikes_run", i(t.thinking_strikes_run) },
    });
}

// Tests — Conn plumbing (roundtrip shape of +

test "conn respond/notify queue frames in order" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    c.respond(std.json.Value{ .integer = 7 }, str("ok"));
    c.notify("session/update", str("{}"));
    try std.testing.expectEqual(@as(usize, 2), c.out.items.len);
    try std.testing.expectEqualStrings("2.0", c.out.items[0].object.get("jsonrpc").?.string);
    try std.testing.expectEqual(@as(i64, 7), c.out.items[0].object.get("id").?.integer);
    try std.testing.expectEqualStrings("ok", c.out.items[0].object.get("result").?.string);
    try std.testing.expectEqualStrings("session/update", c.out.items[1].object.get("method").?.string);
}

test "conn respondErr carries code and message" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    c.respondErr(.{ .string = "abc" }, -32700, "parse error");
    const e = c.out.items[0].object.get("error").?;
    try std.testing.expectEqual(@as(i64, -32700), e.object.get("code").?.integer);
    try std.testing.expectEqualStrings("parse error", e.object.get("message").?.string);
}

test "dupeValue propagates OOM instead of crashing (round-5)" {
    const testing = std.testing;
    // red state: every allocation in the deep copy was `catch unreachable`
    // — a large peer frame turned an OOM into a process crash; every
    // sweep index must come back OutOfMemory (or a dupe that frees), never
    // a panic
    var src = std.json.Value{ .object = .{} };
    try src.object.put(std.testing.allocator, "s", str("hello"));
    var list = std.json.Array.init(std.testing.allocator);
    try list.append(str("a"));
    try list.append(str("bb"));
    try src.object.put(std.testing.allocator, "arr", std.json.Value{ .array = list });
    // the builder borrows the strings; only the map and the list backing
    // are allocator-owned here
    defer list.deinit();
    defer src.object.deinit(std.testing.allocator);
    var k: usize = 1;
    while (k <= 8) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        if (dupeValue(fail.allocator(), src)) |dv| {
            freeValue(std.testing.allocator, dv);
        } else |e| try testing.expectEqual(error.OutOfMemory, e);
    }
}

test "conn requestStart + routeResponse roundtrip, numeric and string ids" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    const key = try c.requestStart("session/request_permission", str("{}"));
    // the outbound frame carries the numeric id
    const frame = c.out.items[0];
    const id = frame.object.get("id").?.integer;
    try std.testing.expectEqualStrings("session/request_permission", frame.object.get("method").?.string);
    // a numeric peer id routes (both sides stringify the same)
    const answer = obj(a, &.{ .{ "id", std.json.Value{ .integer = id } }, .{ "result", str("yes") } });
    defer freeBuilderEntries(a, answer);
    try std.testing.expect(c.routeResponse(answer));
    const p = c.takePending(key).?;
    if (p.answer) |av| freeValue(a, av);
    a.destroy(p);
    // a second request answers by string id
    const key2 = try c.requestStart("x", str("{}"));
    const answer2 = obj(a, &.{ .{ "id", str(key2) }, .{ "result", str("no") } });
    defer freeBuilderEntries(a, answer2);
    try std.testing.expect(c.routeResponse(answer2));
    // unknown id does not route
    const answer3 = obj(a, &.{.{ "id", std.json.Value{ .integer = 999 } }});
    defer freeBuilderEntries(a, answer3);
    try std.testing.expect(!c.routeResponse(answer3));
    // drain the leftovers
    while (c.pending.count() > 0) {
        var it = c.pending.iterator();
        const k = it.next().?.key_ptr.*;
        const p2 = c.takePending(k).?;
        if (p2.answer) |av| freeValue(a, av);
        a.destroy(p2);
    }
}

test "conn dispId shares the request counter" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    const key = try c.requestStart("m", str("{}"));
    const d = c.dispId();
    try std.testing.expect(d > 1);
    const p = c.takePending(key).?;
    if (p.answer) |av| freeValue(a, av);
    a.destroy(p);
}

test "a frame arriving mid-turn is queued for replay, not dropped" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var smu = Spin{};
    var reof = std.atomic.Value(bool).init(false);
    var inbox = Inbox{};
    var srv = Srv{
        .a = a,
        .io = std.testing.io,
        .cfg = .{},
        .reg = &.{},
        .tool_names = &.{},
        .conn = &c,
        .inbox = &inbox,
        .smu = &smu,
        .yolo_default = false,
        .base_cwd = "/tmp",
        .base_url = "http://h:1/v1",
        .model = "m",
        .mcp_servers = &.{},
        .mcp_tool_names = &.{},
        .has_mcp = false,
        .skills = &.{},
        .instructions = null,
        .report_schema = null,
        .parent_env = undefined,
        .reader_eof = &reof,
    };
    defer srv.replay.deinit(a);
    // one pending outbound request so a response frame routes
    const key = try c.requestStart("session/request_permission", str("{}"));
    // a RESPONSE frame routes to the pending entry (not queued)
    const id = c.out.items[0].object.get("id").?.integer;
    const answer_line = try a.print("{{\"jsonrpc\":\"2.0\",\"id\":{d},\"result\":\"yes\"}}", .{id});
    defer a.free(answer_line);
    try inTurnFrameOn(&srv, answer_line);
    if (c.takePending(key)) |t| {
        if (t.answer) |av| freeValue(a, av);
        a.destroy(t);
    } else return error.TestUnexpectedResult;
    // a METHOD frame is queued, never dropped
    const before = srv.replay.items.len;
    try inTurnFrameOn(&srv, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"session/new\",\"params\":{}}");
    try std.testing.expectEqual(before + 1, srv.replay.items.len);
    try std.testing.expect(std.mem.indexOf(u8, srv.replay.items[before].raw, "session/new") != null);
}

/// inTurnFrame against a page-owned raw frame (the reader frees after
/// dispatch; the test leaks the queued dupes' ownership to the page
/// allocator, which is fine at process scale).
fn inTurnFrameOn(srv: *Srv, line: []const u8) !void {
    const duped = try std.heap.page_allocator.dupe(u8, line);
    inTurnFrame(srv, .{ .raw = duped });
}

/// the Srv shape the race tests need: every field the turn-facing code
/// touches, nothing else
fn mkRaceSrv(a: Allocator, c: *Conn, inbox: *Inbox, reof: *std.atomic.Value(bool)) Srv {
    var smu = Spin{};
    return .{
        .a = a,
        .io = std.testing.io,
        .cfg = .{},
        .reg = &.{},
        .tool_names = &.{},
        .conn = c,
        .inbox = inbox,
        .smu = &smu,
        .yolo_default = false,
        .base_cwd = "/tmp",
        .base_url = "http://h:1/v1",
        .model = "m",
        .mcp_servers = &.{},
        .mcp_tool_names = &.{},
        .has_mcp = false,
        .skills = &.{},
        .instructions = null,
        .report_schema = null,
        .parent_env = undefined,
        .reader_eof = reof,
    };
}

test "m8: the answer wins the race with a cancel (first-arrive-wins)" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(a, &c, &inbox, &reof);
    defer srv.replay.deinit(a);
    var cancel = std.atomic.Value(bool).init(false);
    var u = AcpUi{ .srv = &srv, .sid = "s1", .cancel = &cancel, .conn = &c, .inbox = &inbox };
    const key = try c.requestStart("m", str("{}"));
    const id = c.out.items[0].object.get("id").?.integer;
    const answer = obj(a, &.{ .{ "id", std.json.Value{ .integer = id } }, .{ "result", str("allow") } });
    defer freeBuilderEntries(a, answer);
    try std.testing.expect(c.routeResponse(answer));
    // the cancel flips too, but the answer is already in the slot:
    // first-arrive-wins — the poll checks the slot before the flag
    cancel.store(true, .monotonic);
    const ans = awaitAnswer(&u, key) orelse return error.TestUnexpectedResult;
    defer freeValue(a, ans);
    try std.testing.expectEqualStrings("allow", ans.object.get("result").?.string);
    try std.testing.expectEqual(@as(usize, 0), c.pending.count());
}

test "m8: a cancelled request takes its entry with it; a late answer cannot route" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(a, &c, &inbox, &reof);
    defer srv.replay.deinit(a);
    var cancel = std.atomic.Value(bool).init(false);
    var u = AcpUi{ .srv = &srv, .sid = "s1", .cancel = &cancel, .conn = &c, .inbox = &inbox };
    const key = try c.requestStart("m", str("{}"));
    cancel.store(true, .monotonic);
    const ans = awaitAnswer(&u, key);
    try std.testing.expect(ans == null);
    try std.testing.expectEqual(@as(usize, 0), c.pending.count());
    // the client's answer arrives after the withdrawal: no entry, no route
    const answer = obj(a, &.{ .{ "id", std.json.Value{ .integer = 1 } }, .{ "result", str("late") } });
    defer freeBuilderEntries(a, answer);
    try std.testing.expect(!c.routeResponse(answer));
    // nothing was sitting in the slot, so nothing was dropped: the only
    // queued frame is the withdrawn request itself, no dropped-answer note
    try std.testing.expectEqual(@as(usize, 1), c.out.items.len);
    try std.testing.expectEqualStrings("m", c.out.items[0].object.get("method").?.string);
}

test "an editor that never answers dies at the await_reply_s window" {
    // red state: awaitAnswer's poll loop was unbounded when neither an
    // answer nor a cancel arrived — the turn parked forever. The declared
    // window cuts it and reads as no-answer (.no), with the pending entry
    // taken so a late answer cannot route.
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(a, &c, &inbox, &reof);
    defer srv.replay.deinit(a);
    srv.cfg.tuning.await_reply_s = 1;
    var cancel = std.atomic.Value(bool).init(false);
    var u = AcpUi{ .srv = &srv, .sid = "s1", .cancel = &cancel, .conn = &c, .inbox = &inbox };
    const key = try c.requestStart("m", str("{}"));
    const ans = awaitAnswer(&u, key);
    try std.testing.expect(ans == null);
    // the entry went with the timeout: a late answer cannot route
    try std.testing.expectEqual(@as(usize, 0), c.pending.count());
    const answer = obj(a, &.{ .{ "id", std.json.Value{ .integer = 1 } }, .{ "result", str("late") } });
    defer freeBuilderEntries(a, answer);
    try std.testing.expect(!c.routeResponse(answer));
}

test "a dead reader ends the answer wait (r8 HIGH #1, r9 A1/A2)" {
    // red state: with await_reply_s=0 (the shipped default) the poll
    // loop checked only the answer slot and the cancel flag. An editor
    // that dies mid-prompt (stdin EOF — or, since the r9 arming, an OOM
    // death of the reader thread: both now set reader_eof) never answers
    // and never cancels: the turn thread parked forever with the pending
    // entry in the map. The eof arm must end the wait as a deny, take the
    // entry with it, and leave no slot for a late (impossible) answer.
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(a, &c, &inbox, &reof);
    defer srv.replay.deinit(a);
    srv.cfg.tuning.await_reply_s = 0; // unbounded window: only eof can save us
    var cancel = std.atomic.Value(bool).init(false);
    var u = AcpUi{ .srv = &srv, .sid = "s1", .cancel = &cancel, .conn = &c, .inbox = &inbox };
    const key = try c.requestStart("m", str("{}"));
    reof.store(true, .monotonic); // the editor left
    const ans = awaitAnswer(&u, key);
    try std.testing.expect(ans == null);
    try std.testing.expectEqual(@as(usize, 0), c.pending.count());
}

test "m8: dropPending frees the raced-in answer and reports it" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    const key = try c.requestStart("m", str("{}"));
    const answer = obj(a, &.{ .{ "id", std.json.Value{ .integer = 1 } }, .{ "result", str("late") } });
    defer freeBuilderEntries(a, answer);
    try std.testing.expect(c.routeResponse(answer));
    // the answer raced into the slot: the drop reports it so the note fires
    try std.testing.expect(c.dropPending(key));
    // already gone: a second drop is a no-op
    try std.testing.expect(!c.dropPending(key));
    try std.testing.expectEqual(@as(usize, 0), c.pending.count());
}

test "m8: the dropped-answer note reaches the session as a thought chunk" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(a, &c, &inbox, &reof);
    defer srv.replay.deinit(a);
    var cancel = std.atomic.Value(bool).init(false);
    var u = AcpUi{ .srv = &srv, .sid = "s1", .cancel = &cancel, .conn = &c, .inbox = &inbox };
    noteDroppedAnswer(&u);
    try std.testing.expectEqual(@as(usize, 1), c.out.items.len);
    const f = c.out.items[0];
    try std.testing.expectEqualStrings("session/update", f.object.get("method").?.string);
    const upd = f.object.get("params").?.object.get("update").?.object;
    try std.testing.expectEqualStrings("agent_thought_chunk", upd.get("sessionUpdate").?.string);
    const text = upd.get("content").?.object.get("text").?.string;
    try std.testing.expect(std.mem.indexOf(u8, text, "it was dropped") != null);
}

test "m8: a late response with no waiting entry is counted, never silent" {
    const a = std.testing.allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(a, &c, &inbox, &reof);
    defer srv.replay.deinit(a);
    // a response frame with no pending entry: counted as dropped
    try inTurnFrameOn(&srv, "{\"jsonrpc\":\"2.0\",\"id\":77,\"result\":\"late\"}");
    try std.testing.expectEqual(@as(usize, 1), srv.dropped_responses);
    // a response that does route is not counted
    const key = try c.requestStart("m", str("{}"));
    try inTurnFrameOn(&srv, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"ok\"}");
    try std.testing.expectEqual(@as(usize, 1), srv.dropped_responses);
    if (c.takePending(key)) |t| {
        if (t.answer) |av| freeValue(a, av);
        a.destroy(t);
    } else return error.TestUnexpectedResult;
}

// ACP serve loop (framing + dispatch). Port model: MAIN thread owns every mutable thing (sessions map, packs, conn, arena); the READER thread only lines stdin into page-owned raw frames, and for `session/cancel` flips the slot's atomic flag. Frames are parsed by MAIN (arena owner). ----

test "drainFrames drains batch-wise and keeps the list consistent" {
    // red state: the loop re-anchored pending.items per consumed frame,
    // leaving capacity to measure free space from the stale base — the
    // next appendSlice passed that stale check [src: array_list.zig]
    // and wrote past the allocation, and a later grow remapped or freed
    // a slice that no longer described the allocation
    // [src: array_list.zig]. drainFrames advances a window
    // start instead; the caller compacts once per batch, so items.ptr
    // only ever moves through real growth, and the residue always sits
    // at the base the capacity still describes.
    const a = std.testing.allocator;
    const pa = std.heap.page_allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var smu = Spin{};
    var reof = std.atomic.Value(bool).init(false);
    var inbox = Inbox{};
    var srv = Srv{
        .a = a,
        .io = std.testing.io,
        .cfg = .{},
        .reg = &.{},
        .tool_names = &.{},
        .conn = &c,
        .inbox = &inbox,
        .smu = &smu,
        .yolo_default = false,
        .base_cwd = "/tmp",
        .base_url = "http://h:1/v1",
        .model = "m",
        .mcp_servers = &.{},
        .mcp_tool_names = &.{},
        .has_mcp = false,
        .skills = &.{},
        .instructions = null,
        .report_schema = null,
        .parent_env = undefined,
        .reader_eof = &reof,
    };
    defer srv.replay.deinit(a);
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(a);
    var discarding = false;
    // 64 batches, each one complete frame + one residue byte: the next
    // batch must glue the residue onto its own frame, and every batch
    // exercises the append-after-consume cycle the old shape broke
    for (0..64) |i| {
        var lb: [48]u8 = undefined;
        const line = try std.fmt.bufPrint(&lb, "frame {d} body\n", .{i});
        try pending.appendSlice(a, line);
        const res = try std.fmt.bufPrint(&lb, "{c}", .{'x' + @as(u8, @intCast(i))});
        try pending.appendSlice(a, res);
        var t_dead = false;
        const start = drainFrames(pa, &pending, &srv, 0, &discarding, srv.max_frame_bytes, &t_dead);
        try std.testing.expect(start > 0);
        // the caller's compaction: residue moves to the base, capacity
        // keeps describing the same allocation
        const remaining = pending.items.len - start;
        std.mem.copyForwards(u8, pending.items[0..remaining], pending.items[start..]);
        pending.items.len = remaining;
    }
    // every frame arrived, in order, glued correctly
    var i: usize = 0;
    while (srv.popFrame()) |fr| {
        defer pa.free(fr.raw);
        const body = std.mem.trimEnd(u8, fr.raw, "\n");
        var lb: [48]u8 = undefined;
        const want = try std.fmt.bufPrint(&lb, "frame {d} body", .{i});
        if (i > 0) {
            // batches 1.. glue the previous residue byte at the head
            try std.testing.expect(std.mem.endsWith(u8, body, want));
        } else {
            try std.testing.expectEqualStrings(want, body);
        }
        i += 1;
    }
    try std.testing.expectEqual(@as(usize, 64), i);
}

test "drainFrames honors discarding and the overlong complete line" {
    const a = std.testing.allocator;
    const pa = std.heap.page_allocator;
    var c = Conn.init(a);
    defer c.deinit();
    var smu = Spin{};
    var reof = std.atomic.Value(bool).init(false);
    var inbox = Inbox{};
    var srv = Srv{
        .a = a,
        .io = std.testing.io,
        .cfg = .{},
        .reg = &.{},
        .tool_names = &.{},
        .conn = &c,
        .inbox = &inbox,
        .smu = &smu,
        .yolo_default = false,
        .base_cwd = "/tmp",
        .base_url = "http://h:1/v1",
        .model = "m",
        .mcp_servers = &.{},
        .mcp_tool_names = &.{},
        .has_mcp = false,
        .skills = &.{},
        .instructions = null,
        .report_schema = null,
        .parent_env = undefined,
        .reader_eof = &reof,
    };
    defer srv.replay.deinit(a);
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(a);
    var discarding = true;
    // while discarding, the NEXT complete line is consumed silently; the
    // one after it is a normal frame again
    try pending.appendSlice(a, "silent one\nsilent two\n");
    var d1 = false;
    const start = drainFrames(pa, &pending, &srv, 0, &discarding, 8, &d1);
    try std.testing.expectEqual(@as(usize, 22), start);
    try std.testing.expectEqual(false, discarding);
    // the caller compacts once per batch (residue to the base)
    const remaining = pending.items.len - start;
    std.mem.copyForwards(u8, pending.items[0..remaining], pending.items[start..]);
    pending.items.len = remaining;
    // a complete line longer than max_frame is still pushed (raw); the
    // short line after it is a normal frame
    try pending.appendSlice(a, "overlong frame payload\nnext\n");
    var d2 = false;
    const start2 = drainFrames(pa, &pending, &srv, 0, &discarding, 8, &d2);
    try std.testing.expect(start2 > 0);
    var silent: usize = 0;
    var overlong: usize = 0;
    var next: usize = 0;
    while (srv.popFrame()) |fr| {
        defer pa.free(fr.raw);
        if (std.mem.startsWith(u8, fr.raw, "silent two")) silent += 1;
        if (std.mem.startsWith(u8, fr.raw, "overlong")) overlong += 1;
        if (std.mem.eql(u8, fr.raw, "next\n")) next += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), silent);
    try std.testing.expectEqual(@as(usize, 1), overlong);
    try std.testing.expectEqual(@as(usize, 1), next);
}

pub const Frame = struct { raw: []u8 }; // page-owned; freed after dispatch
pub const INBOX_CAP: usize = 2048;

pub const Spin = struct {
    flag: std.atomic.Value(bool) = .{ .raw = false },
    pub fn lock(self: *Spin) void {
        while (self.flag.cmpxchgStrong(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
    }
    pub fn unlock(self: *Spin) void {
        _ = self.flag.swap(false, .release);
    }
};

pub const Inbox = struct {
    mu: Spin = .{},
    items: std.ArrayList(Frame) = .empty,
};

/// One editor conversation's working state:
/// agent.Session and the engine Ctx ride as real types (agent.zig, engine.zig).
/// Pack / Slot / GateBridge / Srv live in the serve section at the file tail.
pub const Pack = struct {
    a: Allocator,
    ctx: engine.Engine.Ctx,
    sess: agent.Session,
    roll: rollout.Rollout,
    shell: *tools_shell.Shell,
    fctx: *tools_fs.FsCtx,
    gb: *GateBridge,
    pol: *policy.Policy,
    mcp_sessions: ?*tools_mcp.Sessions = null,
    session_id: []u8,
    /// across prompts converges to a named stop. The Engine binds it by
    /// pointer every prompt (a struct copy does not share map state).
    usage: ?wire.Usage = null,
    totals: wire.Totals = .{},
    yolo: bool,
    show_thinking: bool = true,
    max_cont: ?u64 = null,
    max_tokens: ?u64 = null,
};

pub const Slot = struct {
    pack: ?*Pack = null, // null while a turn owns it
    cancel: *std.atomic.Value(bool),
    closing: bool = false,
};

pub const GateBridge = struct {
    const Self = @This();
    io: std.Io,
    eng: ?*engine.Engine = null,
    fn call(self: ?*anyopaque, al: Allocator, tool: []const u8, label: []const u8, path: []const u8) Allocator.Error!?engine.ToolResult {
        const g: *Self = @ptrCast(@alignCast(self));
        const e = g.eng orelse return null;
        return e.gateTool(al, tool, label, &.{path});
    }
};

pub const Srv = struct {
    a: Allocator,
    io: std.Io,
    cfg: config.Config,
    reg: []const engine.Tool,
    tool_names: []const []const u8,
    conn: *Conn,
    inbox: *Inbox,
    sessions: std.StringHashMapUnmanaged(Slot) = .empty,
    smu: *Spin,
    turn_slot: ?*std.atomic.Value(bool) = null,
    /// frames that arrived while a turn ran and were not responses:
    /// queued here, re-dispatched after the turn (nothing is dropped —
    /// a second session's prompt waits its turn instead of vanishing)
    replay: std.ArrayList(Frame) = .empty,
    can_elicit: bool = false,
    can_bool: bool = false,
    yolo_default: bool,
    /// the open-mode warning text, recorded in every session log (set by
    /// runAcp from the key/hardening state at startup)
    shell_open_warning: []const u8 = "",
    /// the operator opt-in that lets a client raise authority (yolo, cost)
    /// after startup. Off by default: the startup configuration is the
    /// ceiling, and a client may only narrow it.
    allow_escalation: bool = false,
    base_cwd: []const u8,
    base_url: []const u8,
    model: []const u8,
    mcp_servers: []const config.McpDecl,
    mcp_tool_names: []const []const u8,
    has_mcp: bool,
    skills: []const skills.SkillMeta,
    instructions: ?[]const u8,
    report_schema: ?std.json.Value,
    parent_env: *const std.process.Environ.Map,
    reader_eof: *std.atomic.Value(bool),
    sdir: []const u8 = "",
    max_frame_bytes: usize = 8 * 1024 * 1024,
    /// responses that arrived for a request the turn no longer waits on
    /// (withdrawn by a cancel, or an unknown id): counted, never silent
    dropped_responses: usize = 0,

    pub fn popFrame(self: *Srv) ?Frame {
        self.inbox.mu.lock();
        defer self.inbox.mu.unlock();
        if (self.inbox.items.items.len == 0) return null;
        return self.inbox.items.orderedRemove(0);
    }

    pub fn pushFrame(self: *Srv, fr: Frame) void {
        self.inbox.mu.lock();
        defer self.inbox.mu.unlock();
        if (self.inbox.items.items.len >= INBOX_CAP) {
            std.heap.page_allocator.free(fr.raw); // bounded queue: drop (editor retries)
            return;
        }
        self.inbox.items.append(std.heap.page_allocator, fr) catch {
            std.heap.page_allocator.free(fr.raw);
        };
    }

    pub fn findSlotCancel(self: *Srv, sid: []const u8) ?*std.atomic.Value(bool) {
        self.smu.lock();
        defer self.smu.unlock();
        if (self.sessions.get(sid)) |sl| return sl.cancel;
        return null;
    }
};

// ACP serve loop (framing + dispatch, single-mutable-owner port): the READER thread only duplicates bytes and wakes cancel flags; the MAIN thread parses every frame (owning the arena), dispatches, and runs turns inline (awaiting permission answers by pumping the inbox). ----

fn sleepMs(io: std.Io, ms: u64) void {
    (std.Io.Clock.Duration{ .raw = .{ .nanoseconds = @intCast(ms * std.time.ns_per_ms) }, .clock = .awake }).sleep(io) catch {};
}

const ReaderCtx = struct {
    srv: *Srv,
};

/// session id of a cancel frame, extracted without a JSON parse (the reader
/// thread must not touch the main arena). Exact-string scan of well-formed
/// frames; misses on weird whitespace are handled by the inbox path anyway.
fn cancelSid(line: []const u8) ?[]const u8 {
    if (std.mem.indexOf(u8, line, "\"session/cancel\"") == null) return null;
    const key = "\"sessionId\":\"";
    const i = std.mem.indexOf(u8, line, key) orelse return null;
    const start = i + key.len;
    const end = std.mem.indexOfScalarPos(u8, line, start, '"') orelse return null;
    return line[start..end];
}

fn readerLoop(rc: *ReaderCtx) void {
    const srv = rc.srv;
    var buf: [64 * 1024]u8 = undefined;
    var pending: std.ArrayList(u8) = .empty;
    const pa = std.heap.page_allocator;
    var discarding = false;
    const max_frame = srv.max_frame_bytes;
    // round-9 (r6/r9): every allocation failure here used to be a plain
    // `catch return` — the reader thread died SILENTLY, reader_eof stayed
    // false, and a turn parked in awaitAnswer (which never checked the
    // flag) waited for frames that would never come. An OOM death means
    // the same thing as EOF for every consumer: no more frames, ever (the
    // serve loop breaks on the cancel flag, so the daemon shuts
    // down gracefully). Arm the flag on every death path below.
    read_loop: while (true) {
        const n = std.c.read(0, &buf, buf.len);
        if (n <= 0) {
            if (pending.items.len > 0 and !discarding) {
                srv.pushFrame(.{ .raw = pa.dupe(u8, pending.items) catch {
                    srv.reader_eof.store(true, .monotonic);
                    break :read_loop;
                } });
            }
            srv.reader_eof.store(true, .monotonic);
            return;
        }
        pending.appendSlice(pa, buf[0..@intCast(n)]) catch {
            srv.reader_eof.store(true, .monotonic);
            break :read_loop;
        };
        var reader_dead = false;
        var start = drainFrames(pa, &pending, srv, 0, &discarding, max_frame, &reader_dead);
        if (reader_dead) {
            srv.reader_eof.store(true, .monotonic);
            break :read_loop;
        }
        // overlong tail without a newline: push it whole and discard
        // until the next complete line
        if (!discarding and pending.items.len - start > max_frame) {
            srv.pushFrame(.{ .raw = pa.dupe(u8, pending.items[start..]) catch {
                srv.reader_eof.store(true, .monotonic);
                break :read_loop;
            } });
            start = pending.items.len;
            discarding = true;
        }
        if (start > 0) {
            // compact once per batch: the residue moves to the base, so
            // items.ptr and capacity keep describing the same allocation
            //
            const remaining = pending.items.len - start;
            std.mem.copyForwards(u8, pending.items[0..remaining], pending.items[start..]);
            pending.items.len = remaining;
        }
    }
}

/// One read batch's frame consumption: scans the pending window from
/// `start`, pushes every complete frame, and returns the advanced start.
/// Never re-anchors `pending.items` — consuming moves a window offset,
/// and the caller compacts once per batch (see readerLoop's note).
/// A frame dupe that OOMs sets `dead` (round-9: an OOM in the reader
/// thread must arm reader_eof, not die silent); pushFrame itself is
/// infallible (it frees the dupe and drops when the inbox is full).
fn drainFrames(
    pa: Allocator,
    pending: *std.ArrayList(u8),
    srv: *Srv,
    start0: usize,
    discarding: *bool,
    max_frame: usize,
    dead: *bool,
) usize {
    var start = start0;
    while (std.mem.indexOfScalar(u8, pending.items[start..], '\n')) |nl| {
        const line = pending.items[start..][0 .. nl + 1];
        if (discarding.*) {
            start += nl + 1;
            discarding.* = false;
            continue;
        }
        if (line.len > max_frame) {
            srv.pushFrame(.{ .raw = pa.dupe(u8, line) catch {
                dead.* = true;
                return start;
            } });
            start += nl + 1;
            continue;
        }
        // cancel lands instantly (atomic store through the slot map) —
        // and still queues when it carried an id (must be answered)
        if (cancelSid(line)) |sid| {
            if (srv.findSlotCancel(sid)) |f| f.store(true, .monotonic);
        }
        srv.pushFrame(.{ .raw = pa.dupe(u8, line) catch {
            dead.* = true;
            return start;
        } });
        start += nl + 1;
    }
    return start;
}

/// flush queued outbound frames to stdout (the port has no writer thread —
/// drains happen at every point the daemon yields or emits)
fn drainOut(srv: *Srv) void {
    const c = srv.conn;
    var f = std.Io.File.stdout();
    while (c.out.items.len > 0) {
        const v = c.out.orderedRemove(0);
        var buf: std.ArrayList(u8) = .empty;
        var aw: std.Io.Writer.Allocating = .fromArrayList(srv.a, &buf);
        var sj = std.json.Stringify{ .writer = &aw.writer };
        sj.write(v) catch {};
        const line = srv.a.print("{s}\n", .{aw.written()}) catch {
            freeValue(srv.a, v);
            break;
        };
        f.writeStreamingAll(srv.io, line) catch {
            srv.reader_eof.store(true, .monotonic); // stdout gone: the editor left
        };
        freeValue(srv.a, v);
    }
}

pub fn serve(srv: *Srv) !void {
    const rc = try srv.a.create(ReaderCtx);
    rc.* = .{ .srv = srv };
    _ = std.Thread.spawn(.{}, readerLoop, .{rc}) catch return error.ThreadStartFailed;
    while (true) {
        var got = false;
        while (srv.popFrame()) |fr| {
            got = true;
            dispatchFrame(srv, fr) catch |e| {
                eprintAcp(srv.io, "Error: frame dispatch failed: {s}\n", .{@errorName(e)});
            };
            drainOut(srv);
            std.heap.page_allocator.free(fr.raw);
        }
        // frames queued mid-turn: re-dispatch, oldest first
        while (srv.replay.items.len > 0) {
            const fr = srv.replay.orderedRemove(0);
            got = true;
            dispatchFrame(srv, fr) catch |e| {
                eprintAcp(srv.io, "Error: frame dispatch failed: {s}\n", .{@errorName(e)});
            };
            drainOut(srv);
            std.heap.page_allocator.free(fr.raw);
        }
        if (!got) {
            if (srv.reader_eof.load(.monotonic)) break;
            sleepMs(srv.io, 10);
        }
    }
}

// dispatch + handlers ----

fn idOf(v: std.json.Value) ?std.json.Value {
    if (v != .object) return null;
    const iv = v.object.get("id") orelse return null;
    return switch (iv) {
        .integer, .string, .bool => iv,
        else => null,
    };
}

fn paramsOf(v: std.json.Value) std.json.Value {
    if (v != .object) return .{ .object = undefined };
    return v.object.get("params") orelse std.json.Value{ .object = .empty };
}

fn strField(v: std.json.Value, key: []const u8) ?[]const u8 {
    if (v != .object) return null;
    const x = v.object.get(key) orelse return null;
    return if (x == .string) x.string else null;
}

/// A strField result that must outlive the frame whose parse it points
/// into (round-9 D): the session id rides the sessions map across many
/// frames, so it is copied to the caller's allocator at the boundary.
fn ownedStrField(a: std.mem.Allocator, v: std.json.Value, key: []const u8) ?[]const u8 {
    const s = strField(v, key) orelse return null;
    return a.dupe(u8, s) catch null;
}

pub fn dispatchFrame(self: *Srv, fr: Frame) !void {
    // round-9 (q2 r9 #2, the accumulation third-round recurrence): the
    // frame's parse tree used to leaky-build into the process arena —
    // every inbound frame's Value tree lived until the daemon exited.
    // The parse and its derived builders live in a scratch arena that
    // dies here. What must outlive the frame is owned at the boundary:
    // the sessions-map keys and AcpUi.sid dupe via ownedStrField,
    // response frames deep-copy into the out queue at send
    // (see routeResponse), it dupes the answer into the pending
    // entry, and the prompt text is copied byte-wise into its list
    // before runTurn. A failed scratch build behaves like a malformed
    // frame: the id is salvaged, an error is answered, the queue drains
    // what it already holds.
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const c = self.conn;
    if (fr.raw.len > self.max_frame_bytes) {
        if (salvageId(fr.raw)) |i| {
            c.respondErr(std.json.Value{ .integer = i }, -32600, a.print("frame exceeds the {d}-byte limit (acp_max_frame_bytes)", .{self.max_frame_bytes}) catch return);
        }
        return;
    }
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, fr.raw, .{}) catch {
        if (salvageId(fr.raw)) |i| c.respondErr(std.json.Value{ .integer = i }, -32700, "malformed JSON frame");
        return;
    };
    if (v != .object) {
        if (salvageId(fr.raw)) |i| c.respondErr(std.json.Value{ .integer = i }, -32700, "malformed JSON frame");
        return;
    }
    const method_ = strField(v, "method");
    if (method_ == null) {
        _ = routeResponseMain(self, v);
        return;
    }
    const method = method_.?;
    const id = idOf(v);
    const params = paramsOf(v);
    if (id == null) return; // notifications: cancel honored by the reader; rest spec-ignored
    const idv = id.?;
    if (std.mem.eql(u8, method, "session/cancel")) {
        c.respond(idv, std.json.Value{ .object = .empty }); // request-form cancel owes an answer
        return;
    }
    if (std.mem.eql(u8, method, "initialize")) {
        const caps = if (params == .object) params.object.get("clientCapabilities") else null;
        if (caps) |cc| {
            if (cc == .object) {
                if (cc.object.get("elicitation")) |el| {
                    if (el == .object and el.object.get("form") != null) self.can_elicit = true;
                }
                if (cc.object.get("session")) |ss| {
                    if (ss == .object) {
                        if (ss.object.get("configOptions")) |co| {
                            if (co == .object and co.object.get("boolean") != null) self.can_bool = true;
                        }
                    }
                }
            }
        }
        var asked: u64 = ACP_PROTOCOL_VERSION;
        if (params == .object) {
            if (params.object.get("protocolVersion")) |pv| {
                if (pv == .integer and pv.integer > 0) asked = @intCast(pv.integer);
            }
        }
        if (asked < ACP_MIN_PROTOCOL_VERSION or asked > ACP_PROTOCOL_VERSION) {
            c.respondErr(idv, -32602, a.print("kabli implements ACP protocol version {d} (supports {d}-{d}); client asked for {d}. Upgrade or pin kabli.", .{ ACP_PROTOCOL_VERSION, ACP_MIN_PROTOCOL_VERSION, ACP_PROTOCOL_VERSION, asked }) catch return);
            return;
        }
        c.respond(idv, obj(a, &.{
            .{ "protocolVersion", std.json.Value{ .integer = @as(i64, @intCast(asked)) } },
            .{ "agentCapabilities", obj(a, &.{
                .{ "loadSession", std.json.Value{ .bool = true } },
                .{ "sessionCapabilities", obj(a, &.{.{ "close", std.json.Value{ .object = .empty } }}) },
                .{ "promptCapabilities", obj(a, &.{
                    .{ "image", std.json.Value{ .bool = false } },
                    .{ "audio", std.json.Value{ .bool = false } },
                    .{ "embeddedContext", std.json.Value{ .bool = false } },
                }) },
            }) },
            .{ "agentInfo", obj(a, &.{
                .{ "name", str("kabli") },
                .{ "title", str("Kabli") },
                .{ "version", str(help_text.version) },
                .{ "protocolVersion", std.json.Value{ .integer = ACP_PROTOCOL_VERSION } },
                .{ "protocolVersionMin", std.json.Value{ .integer = ACP_MIN_PROTOCOL_VERSION } },
            }) },
            .{ "authMethods", arr(a, &.{}) },
        }));
        return;
    }

    if (std.mem.eql(u8, method, "session/new")) {
        var cwd = self.base_cwd;
        if (strField(params, "cwd")) |p| {
            // round-9 D: the Pack and its rollout outlive this frame —
            // an absolute request cwd is owned before it is stored
            if (std.fs.path.isAbsolute(p)) cwd = self.a.dupe(u8, p) catch {
                c.respondErr(idv, -32603, "out of memory");
                return;
            };
        }
        var cbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (std.Io.Dir.cwd().realPathFile(self.io, cwd, &cbuf)) |cn| {
            cwd = std.heap.page_allocator.dupe(u8, cbuf[0..cn]) catch cwd; // canonical, must outlive frame
        } else |_| {}
        const ro = startRollout(self, cwd) catch |e| {
            c.respondErr(idv, -32603, a.print("{s}", .{@errorName(e)}) catch return);
            return;
        };
        var pack = newPack(self, ro, cwd) catch |e| {
            c.respondErr(idv, -32603, a.print("{s}", .{@errorName(e)}) catch return);
            return;
        };
        for (pack.sess.messages.items) |m| pack.roll.logMsg(self.io, m);
        const sid = pack.roll.id;
        const cancel = self.a.create(std.atomic.Value(bool)) catch {
            pack.roll.deinit(self.io);
            return;
        };
        cancel.* = .init(false);
        self.smu.lock();
        // round-7: the put failure used to be swallowed — the client was
        // answered a sessionId the server never recorded, the pack (rollout
        // included) was orphaned, and every later prompt for that sid
        // failed confusingly. Fail the request instead and tear the pack
        // down.
        self.sessions.put(self.a, sid, .{ .pack = pack, .cancel = cancel }) catch {
            self.smu.unlock();
            pack.roll.deinit(self.io);
            c.respondErr(idv, -32603, "out of memory registering the session");
            return;
        };
        self.smu.unlock();
        c.respond(idv, obj(a, &.{
            .{ "sessionId", str(sid) },
            .{ "modes", obj(a, &.{
                .{ "currentModeId", str(if (pack.yolo) "yolo" else "default") },
                .{ "availableModes", arr(a, &.{
                    obj(a, &.{ .{ "id", str("default") }, .{ "name", str("Ask") } }),
                    obj(a, &.{ .{ "id", str("yolo") }, .{ "name", str("Yolo") } }),
                }) },
            }) },
            .{ "configOptions", cfgOptions(self, pack) },
        }));
        // advertise loaded skills as /skill-name commands; the set is fixed
        // at startup, so one snapshot per session is enough. No skills, no
        // notification (the client keeps an empty menu).
        if (self.skills.len > 0) c.update(sid, availableCommands(a, self.skills));
        return;
    }
    if (std.mem.eql(u8, method, "session/load")) {
        // round-9 D: the frame's parse is about to die with the scratch
        // arena — the map key and everything downstream outlives it
        const sid = ownedStrField(a, params, "sessionId") orelse {
            c.respondErr(idv, -32602, "sessionId required");
            return;
        };
        self.smu.lock();
        const existing = self.sessions.get(sid);
        self.smu.unlock();
        if (existing) |sl| {
            const why = if (sl.closing) "session is closing: its last turn is still stopping; retry shortly" else "session already loaded";
            c.respondErr(idv, -32602, why);
            return;
        }
        const resumed = resumePack(self, sid) catch {
            c.respondErr(idv, -32602, a.print("no such session: {s}", .{sid}) catch return);
            return;
        };
        const pack = resumed;
        if (self.instructions) |ins| {
            if (agent.resumedInstructionsDiffer(pack.sess.messages.items, ins)) {
                eprintAcp(self.io, "warning: the configured instructions differ from the ones session {s} was started with; it keeps the system message from its log\n", .{sid});
            }
        }
        const cancel = self.a.create(std.atomic.Value(bool)) catch return;
        cancel.* = .init(false);
        self.smu.lock();
        // round-7: same shape as the new-session put below — a swallowed
        // failure leaves the resumed pack's open log unreachable; fail
        // the request instead.
        self.sessions.put(self.a, sid, .{ .pack = pack, .cancel = cancel }) catch {
            self.smu.unlock();
            pack.roll.deinit(self.io);
            c.respondErr(idv, -32603, "out of memory registering the session");
            return;
        };
        self.smu.unlock();
        c.respond(idv, obj(a, &.{
            .{ "configOptions", cfgOptions(self, pack) },
            .{ "modes", obj(a, &.{
                .{ "currentModeId", str(if (pack.yolo) "yolo" else "default") },
                .{ "availableModes", arr(a, &.{
                    obj(a, &.{ .{ "id", str("default") }, .{ "name", str("Ask") } }),
                    obj(a, &.{ .{ "id", str("yolo") }, .{ "name", str("Yolo") } }),
                }) },
            }) },
        }));
        // advertise loaded skills as /skill-name commands (same as session/new)
        if (self.skills.len > 0) c.update(sid, availableCommands(a, self.skills));
        // replay text history AFTER responding
        // GAP: replayed text is capped for the editor view only (the model
        // context is the stored log, untouched). The cap is operator-tunable
        // ([tuning] acp_replay_max_chars, default 8000); an ACP client cannot
        // set it — it may only drive prompts and answer permissions.
        for (pack.sess.messages.items) |m| {
            const ctxt = m.content orelse continue;
            if (std.mem.trim(u8, ctxt, " \t\r\n").len == 0) continue;
            if (std.mem.eql(u8, m.role, "user") and !rollout.isCwdNote(ctxt)) {
                self.conn.update(sid, obj(a, &.{
                    .{ "sessionUpdate", str("user_message_chunk") },
                    .{ "content", obj(a, &.{ .{ "type", str("text") }, .{ "text", str(capS(self, ctxt, self.cfg.tuning.acp_replay_max_chars)) } }) },
                }));
            } else if (std.mem.eql(u8, m.role, "assistant")) {
                self.conn.update(sid, obj(a, &.{
                    .{ "sessionUpdate", str("agent_message_chunk") },
                    .{ "content", obj(a, &.{ .{ "type", str("text") }, .{ "text", str(capS(self, ctxt, self.cfg.tuning.acp_replay_max_chars)) } }) },
                }));
            }
        }
        return;
    }

    if (std.mem.eql(u8, method, "session/prompt")) {
        handlePrompt(self, idv, params) catch {};
        return;
    }
    if (std.mem.eql(u8, method, "session/close")) {
        handleClose(self, idv, params);
        return;
    }
    if (std.mem.eql(u8, method, "session/set_config_option")) {
        handleSetConfig(self, idv, params);
        return;
    }
    if (std.mem.eql(u8, method, "session/set_mode")) {
        handleSetMode(self, idv, params);
        return;
    }
    c.respondErr(idv, -32601, a.print("method not found: {s}", .{method}) catch return);
}

fn eprintAcp(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    // stderr only (stdout is protocol-pure)
    var buf: [2048]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, fmt, args) catch return;
    var f = std.Io.File.stderr();
    var wb: [2048]u8 = undefined;
    var w = f.writerStreaming(io, &wb);
    w.interface.writeAll(line) catch {};
    w.interface.flush() catch {};
}

// prompt turn, ui bridge, remaining handlers, pack builders ----

pub const AcpUi = struct {
    srv: *Srv,
    sid: []const u8,
    cancel: *std.atomic.Value(bool),
    conn: *Conn,
    inbox: *Inbox,
};

fn acpToken(ctx: ?*anyopaque, s: []const u8) void {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("agent_message_chunk") },
        .{ "content", obj(u.srv.a, &.{ .{ "type", str("text") }, .{ "text", str(s) } }) },
    }));
    drainOut(u.srv);
}

fn acpThink(ctx: ?*anyopaque, s: []const u8) void {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("agent_thought_chunk") },
        .{ "content", obj(u.srv.a, &.{ .{ "type", str("text") }, .{ "text", str(s) } }) },
    }));
    drainOut(u.srv);
}

fn acpTextDone(_: ?*anyopaque, _: []const u8) void {}

fn acpToolStart(ctx: ?*anyopaque, id: []const u8, name: []const u8, args: []const u8) void {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    const title = u.srv.a.print("{s} {s}", .{ name, hintFromArgs(u.srv.a, args) }) catch return;
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("tool_call") },
        .{ "toolCallId", str(id) },
        .{ "title", str(capS(u.srv, title, 120)) },
        .{ "kind", str(toolKind(name)) },
        .{ "status", str("in_progress") },
        .{ "rawInput", parseArgs(u.srv.a, args) },
    }));
    drainOut(u.srv);
}

fn parseArgs(a: Allocator, raw: []const u8) std.json.Value {
    if (raw.len == 0) return std.json.Value{ .object = .empty };
    return std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{}) catch std.json.Value{ .object = .empty };
}

fn acpToolResult(ctx: ?*anyopaque, id: []const u8, name: []const u8, ok: bool, content: []const u8) void {
    _ = name;
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("tool_call_update") },
        .{ "toolCallId", str(id) },
        .{ "status", str(if (ok) "completed" else "failed") },
        .{ "content", arr(u.srv.a, &.{
            obj(u.srv.a, &.{
                .{ "type", str("content") },
                .{ "content", obj(u.srv.a, &.{ .{ "type", str("text") }, .{ "text", str(capHeadTail(u.srv.a, content, 4000)) } }) },
            }),
        }) },
    }));
    drainOut(u.srv);
}

fn acpTruncated(ctx: ?*anyopaque, id: []const u8, name: []const u8) void {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("tool_call_update") },
        .{ "toolCallId", str(id) },
        .{ "status", str("failed") },
        .{ "content", arr(u.srv.a, &.{
            obj(u.srv.a, &.{
                .{ "type", str("content") },
                .{ "content", obj(u.srv.a, &.{ .{ "type", str("text") }, .{ "text", str(u.srv.a.print("{s}: output hit max_tokens, not executed", .{name}) catch return) } }) },
            }),
        }) },
    }));
    drainOut(u.srv);
}

fn acpCapped(ctx: ?*anyopaque, id: []const u8, name: []const u8, ok: bool, raw_len: usize, capn: usize, source: []const u8) void {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    const txt = u.srv.a.print(
        "{s}: result was {d} bytes, over the {d} cap ([tuning] result_max_chars = {d}, from {s}). Raise it in the config, KABLI_TUNE_RESULT_MAX_CHARS, or --result-max-chars.",
        .{ name, raw_len, capn, capn, source },
    ) catch return;
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("tool_call_update") },
        .{ "toolCallId", str(id) },
        .{ "status", str(if (ok) "completed" else "failed") }, // mirrors tool_finish, never hardcodes completed
        .{ "content", arr(u.srv.a, &.{
            obj(u.srv.a, &.{
                .{ "type", str("content") },
                .{ "content", obj(u.srv.a, &.{ .{ "type", str("text") }, .{ "text", str(txt) } }) },
            }),
        }) },
    }));
    drainOut(u.srv);
}

fn acpNote(ctx: ?*anyopaque, s: []const u8) void {
    acpThink(ctx, s); // note → thought chunk (acp.rs)
}

/// the protocol-visible log row for a raced-in answer that died with its
/// withdrawn request: one thought-chunk update, queued for the next drain
/// (the cancel path yields at once, so no immediate drain is owed)
fn noteDroppedAnswer(u: *AcpUi) void {
    u.srv.conn.update(u.sid, obj(u.srv.a, &.{
        .{ "sessionUpdate", str("agent_thought_chunk") },
        .{ "content", obj(u.srv.a, &.{ .{ "type", str("text") }, .{ "text", str("[cancelled: a late answer arrived for a request the turn no longer waits on; it was dropped.]") } }) },
    }));
}

/// await a client answer for our outbound request, pumping the inbox while
/// waiting (permission & elicitation; request_cancel's select arms).
/// the wait is bounded by `await_reply_s` (0 = unbounded, the shipped
/// default) — an editor that never answers and never cancels used to park
/// the turn forever; the timed-out wait reads as.no (deny) and the
/// pending entry is taken with it, so a late answer cannot route.
fn awaitAnswer(u: *AcpUi, key: []const u8) ?std.json.Value {
    const c = u.conn;
    const window_ns: ?i96 = if (u.srv.cfg.tuning.await_reply_s == 0) null else blk: {
        // round-7: elapsed window on the jump-immune clock
        const start = Io.Clock.Timestamp.now(u.srv.io, .awake);
        break :blk start.raw.nanoseconds + @as(i96, @intCast(u.srv.cfg.tuning.await_reply_s * std.time.ns_per_s));
    };
    while (true) {
        sleepMs(u.srv.io, 20);
        // pump frames while the turn awaits the editor's answer
        while (u.srv.popFrame()) |fr| {
            inTurnFrame(u.srv, fr);
            drainOut(u.srv);
            std.heap.page_allocator.free(fr.raw);
        }
        if (c.pending.get(key)) |pp| {
            if (pp.answer != null) {
                // first-arrive-wins: the slot is checked before the flag.
                // takePending hands over the entry; the answer goes to the
                // caller, the entry itself dies here
                if (c.takePending(key)) |t| {
                    defer c.a.destroy(t);
                    if (t.answer) |ans| return ans;
                }
                return null;
            }
        }
        if (u.cancel.load(.monotonic)) {
            // the turn withdrew the request. If an answer raced into the
            // slot in the meantime, that result dies unclaimed — say so
            // where the editor can see it — never a silent drop.
            if (c.dropPending(key)) noteDroppedAnswer(u);
            return null;
        }
        if (u.srv.reader_eof.load(.monotonic)) {
            // round-9 (r8 HIGH, third-round recurrence): the editor is
            // gone (stdin closed, or the reader thread died on OOM since
            // r9 arming the flag on every death path). No answer can ever
            // arrive — the old shape waited forever with
            // await_reply_s=0 (the shipped default), wedging the daemon's
            // turn thread with the pending entry still in the map. The
            // slot-check order above keeps a raced answer first; this arm
            // the window elapsed: drop the entry, answer is the deny path.
            if (c.dropPending(key)) noteDroppedAnswer(u);
            return null;
        }
        if (window_ns) |dl| {
            // the declared window elapsed without an answer or a
            // cancel — the entry goes with the return and the wait
            // reads as no-answer (.no / null)
            const now = Io.Clock.Timestamp.now(u.srv.io, .awake);
            if (now.raw.nanoseconds > dl) {
                if (c.dropPending(key)) noteDroppedAnswer(u);
                return null;
            }
        }
    }
}

fn acpApprove(ctx: ?*anyopaque, call_id: ?[]const u8, cmd: []const u8) engine.Approval {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    const a = u.srv.a;
    const c = u.conn;
    const tool_call = if (call_id) |id|
        obj(a, &.{
            .{ "toolCallId", str(id) },
            .{ "title", str(capS(u.srv, cmd, 200)) },
            .{ "kind", str("execute") },
        })
    else blk: {
        const disp = c.dispId();
        break :blk obj(a, &.{
            .{ "toolCallId", str(a.print("perm-{d}", .{disp}) catch return .no) },
            .{ "title", str(capS(u.srv, cmd, 200)) },
            .{ "kind", str("execute") },
            .{ "status", str("pending") },
        });
    };
    const key = c.requestStart("session/request_permission", obj(a, &.{
        .{ "sessionId", str(u.sid) },
        .{ "toolCall", tool_call },
        .{ "options", arr(a, &.{
            obj(a, &.{ .{ "optionId", str("allow_once") }, .{ "name", str("Allow once") }, .{ "kind", str("allow_once") } }),
            obj(a, &.{ .{ "optionId", str("allow_always") }, .{ "name", str("Allow for session") }, .{ "kind", str("allow_always") } }),
            obj(a, &.{ .{ "optionId", str("reject_once") }, .{ "name", str("Reject") }, .{ "kind", str("reject_once") } }),
        }) },
    })) catch return .no;
    drainOut(u.srv); // deliver the permission request frame now
    // the answer's ownership passes here; the outcome string borrows from
    // it, so the free rides a defer and every use precedes it
    const ans = awaitAnswer(u, key) orelse return .no;
    defer freeValue(a, ans);
    var outcome: []const u8 = "reject_once";
    if (ans == .object) {
        if (ans.object.get("result")) |r| {
            if (r == .object) {
                if (r.object.get("outcome")) |o| {
                    if (o == .object) {
                        if (o.object.get("optionId")) |oi| {
                            if (oi == .string) outcome = oi.string;
                        }
                    }
                }
            }
        }
    }
    if (std.mem.eql(u8, outcome, "allow_once")) return .yes;
    if (std.mem.eql(u8, outcome, "allow_always")) return .yes_all;
    return .no;
}

fn acpAsk(ctx: ?*anyopaque, q: []const u8) ?[]const u8 {
    const u: *AcpUi = @ptrCast(@alignCast(ctx));
    if (!u.srv.can_elicit) return null;
    const a = u.srv.a;
    const c = u.conn;
    const key = c.requestStart("elicitation/create", obj(a, &.{
        .{ "sessionId", str(u.sid) },
        .{ "mode", str("form") },
        .{ "message", str(capS(u.srv, q, 500)) },
        .{ "requestedSchema", obj(a, &.{
            .{ "type", str("object") },
            .{ "properties", obj(a, &.{.{ "answer", obj(a, &.{.{ "type", str("string") }}) }}) },
            .{ "required", arr(a, &.{str("answer")}) },
        }) },
    })) catch return null;
    drainOut(u.srv); // deliver the elicitation request frame now
    // the answer's ownership passes here; the returned answer text is
    // copied out before the tree dies (the caller keeps it in history)
    const ans = awaitAnswer(u, key) orelse return null;
    defer freeValue(a, ans);
    if (ans == .object) {
        if (ans.object.get("result")) |r| {
            if (r == .object) {
                const act = r.object.get("action");
                if (act != null and act.? == .string and std.mem.eql(u8, act.?.string, "accept")) {
                    if (r.object.get("content")) |cnt| {
                        if (cnt == .object) {
                            if (cnt.object.get("answer")) |av| {
                                if (av == .string) return a.dupe(u8, av.string) catch null;
                                return "";
                            }
                        }
                    }
                    return "";
                }
            }
        }
    }
    return null;
}

// Srv methods: prompt, packs, remaining handlers ----

fn hintFromArgs(a: Allocator, args_json: []const u8) []const u8 {
    var cmd: ?[]const u8 = null;
    var pth: ?[]const u8 = null;
    var q: ?[]const u8 = null;
    if (std.json.parseFromSliceLeaky(std.json.Value, a, args_json, .{}) catch null) |v| {
        if (v == .object) {
            if (v.object.get("command")) |x| {
                if (x == .string) cmd = x.string;
            }
            if (v.object.get("path")) |x| {
                if (x == .string) pth = x.string;
            }
            if (v.object.get("question")) |x| {
                if (x == .string) q = x.string;
            }
        }
    }
    return agent.hint(a, cmd, pth, q, null) catch "";
}

pub fn capS(self: *Srv, s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    var e = max;
    while (e > 0 and (s[e] & 0xC0) == 0x80) e -= 1;
    return self.a.print("{s}\u{2026}", .{s[0..e]}) catch s[0..e];
}

/// round-9 (r8 #11): the console's tool-result renderer shows head AND
/// tail because the decisive lines of a shell result — the final `[exit=N
/// …]`, the panic line, the summary — sit at the END, and a head-only cut
/// hides exactly the line that decides whether the command worked. capS
/// was the ACP renderer's shape, so tool results read differently in the
/// two modes. Same property, same string the console prints.
fn capHeadTail(a: Allocator, s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    const head = 4 * max / 5;
    const tail = max - head;
    var he = head;
    while (he > 0 and (s[he] & 0xC0) == 0x80) he -= 1;
    var ts = s.len - tail;
    while (ts < s.len and (s[ts] & 0xC0) == 0x80) ts += 1;
    return a.print("{s}\n[... {d} bytes elided...]\n{s}", .{ s[0..he], ts - he, s[ts..] }) catch s[0..he];
}

pub fn popFrameInTurn(self: *Srv) ?Frame {
    return self.popFrame();
}

/// frames consumed while a turn awaits an editor answer: responses route to
/// pending entries; anything else is QUEUED for replay after the turn (a
/// second session's prompt executes then, instead of being dropped).
pub fn inTurnFrame(self: *Srv, fr: Frame) void {
    if (fr.raw.len > self.max_frame_bytes) return;
    var parsed = std.json.parseFromSlice(std.json.Value, self.a, fr.raw, .{}) catch return;
    defer parsed.deinit();
    if (parsed.value != .object) return;
    if (parsed.value.object.get("method") != null) {
        self.replay.append(self.a, fr) catch {};
        return;
    }
    // routeResponse stores its own dupe of the answer, so the owned parse
    // dies here and nothing leaks. A response with no waiting entry — a
    // request withdrawn by a cancel, or an unknown id — dies unclaimed:
    // count it and say so — never a silent drop.
    if (!self.conn.routeResponse(parsed.value)) {
        self.dropped_responses += 1;
        eprintAcp(self.io, "warning: a response arrived for a request kabli no longer waits on; it was dropped\n", .{});
    }
}

/// A JSON-RPC response (has no method, has id+result/error): deliver it to
/// the pending permission/elicitation entry if one exists.
pub fn routeResponseMain(self: *Srv, v: std.json.Value) bool {
    if (v != .object) return false;
    if (v.object.get("method") != null) return false;
    return self.conn.routeResponse(v);
}

fn localPolicyCfg(a: Allocator, decls: ?*const config.PolicyDecls) !policy.PolicyCfg {
    if (decls) |pd| {
        var trs: std.ArrayList(policy.ToolRule) = .empty;
        for (pd.tool_rules) |t| try trs.append(a, .{ .tool = t.tool, .path = t.path, .decision = t.decision });
        var rs: std.ArrayList(policy.Rule) = .empty;
        for (pd.rules) |r| try rs.append(a, .{ .pattern = r.pattern, .decision = r.decision });
        return .{ .rules = try rs.toOwnedSlice(a), .tool_rules = try trs.toOwnedSlice(a) };
    }
    return .{};
}

fn localChecks(a: Allocator, list: []const config.CheckCfg) ![]checks.CheckCfg {
    var out: std.ArrayList(checks.CheckCfg) = .empty;
    for (list) |c| {
        const kind = checks.CheckKind.parse(c.kind) orelse return error.BadKind;
        try out.append(a, .{ .name = c.name, .kind = kind, .command = c.command, .timeout_s = c.timeout_s });
    }
    return out.toOwnedSlice(a);
}

fn startRollout(self: *Srv, cwd: []const u8) !rollout.Rollout {
    const a = self.a;
    const dir = try config.sessionDirOf(a, self.cfg, cwd, config.processEnv, null);
    std.Io.Dir.cwd().createDirPath(self.io, dir) catch {};
    const ld = try std.Io.Dir.cwd().openDir(self.io, dir, .{});
    // start keeps only the log FILE — the dir handle closes here
    // (the old shape leaked one dir fd per new session in the daemon)
    defer ld.close(self.io);
    var mm = try std.json.ObjectMap.init(a, &.{}, &.{});
    try mm.put(a, "model", .{ .string = self.model });
    try mm.put(a, "base_url", .{ .string = self.base_url });
    try mm.put(a, "mode", .{ .string = "acp" });
    try mm.put(a, "shell", .{ .string = self.cfg.shell.asStr() });
    try mm.put(a, "cwd", .{ .string = cwd });
    var r = try rollout.Rollout.start(a, self.io, ld, .{ .object = mm });
    if (self.cfg.shell == .open) r.noteShellMode(self.io, self.shell_open_warning);
    return r;
}

fn newPack(self: *Srv, ro: rollout.Rollout, cwd: []const u8) !*Pack {
    const a = self.a;
    const sess = try agent.Session.withInstructions(a, cwd, self.tool_names, self.skills, self.instructions, self.has_mcp);
    const pol = try a.create(policy.Policy);
    const pcfg = try localPolicyCfg(a, self.cfg.policy);
    pol.* = try policy.Policy.init(a, pcfg, self.yolo_default);
    // The shell gate mode is the startup value carried on Srv.cfg; there is
    // no ACP method for it, so a client can never raise it.
    pol.setShellOpen(self.cfg.shell == .open);
    _ = pol.withSessionDir(try config.sessionDirOf(a, self.cfg, cwd, config.processEnv, null));
    _ = pol.withRootCanon(cwd);
    if (try config.keyFilePath(a, self.cfg, cwd)) |kp| {
        _ = pol.withKeyPath(kp);
        if (config.keyFileNlink(kp, self.io)) |nl| _ = pol.withKeyNlink(nl);
    }
    var ctx = engine.Engine.Ctx{
        .cwd = cwd,
        .tuning = self.cfg.tuning,
        .sources = self.cfg.sources,
        .mcp_tool_names = self.mcp_tool_names,
        .skills = self.skills,
        .report = self.report_schema,
        .mcp_servers = self.mcp_servers,
        .policy = pol,
        .parent_env = self.parent_env,
    };
    if (self.cfg.checks.len > 0) {
        const cst = try a.create(checks.ChecksState);
        cst.* = .{ .specs = try localChecks(a, self.cfg.checks) };
        ctx.checks = cst;
    }
    const sh = try a.create(tools_shell.Shell);
    sh.* = .{ .parent_environ = self.parent_env };
    const gb = try a.create(GateBridge);
    gb.* = .{ .io = self.io };
    const fctx = try a.create(tools_fs.FsCtx);
    fctx.* = .{ .cwd = cwd, .tuning = self.cfg.tuning, .io = self.io, .gate = GateBridge.call, .gate_ctx = gb };
    const p = try a.create(Pack);
    p.* = .{
        .a = a,
        .ctx = ctx,
        .sess = sess,
        .roll = ro,
        .shell = sh,
        .fctx = fctx,
        .gb = gb,
        .pol = pol,
        .mcp_sessions = null,
        .session_id = try client.newSessionId(a),
        .yolo = self.yolo_default,
    };
    // one text ledger per Pack and a fresh MCP session map
    // per session (/1010 — each session gets its own server
    // processes, so a browser keeps its own state)
    const mcp = try a.create(tools_mcp.Sessions);
    mcp.* = .{ .a = a, .io = self.io, .servers = self.mcp_servers, .parent_env = self.parent_env };
    p.mcp_sessions = mcp;
    return p;
}

fn resumePack(self: *Srv, sid: []const u8) !*Pack {
    const a = self.a;
    const dir = try config.sessionDirOf(a, self.cfg, self.base_cwd, config.processEnv, null);
    std.Io.Dir.cwd().createDirPath(self.io, dir) catch {};
    const ld = try std.Io.Dir.cwd().openDir(self.io, dir, .{});
    // the replay needs the dir only for the open — close it here
    // (the old shape leaked the fd per resumed session in the daemon)
    defer ld.close(self.io);
    var msgs: std.ArrayList(wire.ChatMessage) = .empty;
    var ro = rollout.Rollout{ .id = try a.dupe(u8, sid), .file = null, .allocator = a };
    // resumeRollout replays the msg rows AND leaves the log open for append
    // round-9 (r8 #8): a replay failure after resumeRollout assigned
    // ro.* (file + owned id) used to propagate without releasing either
    // — the acp daemon leaked an open log fd per failed resume attempt.
    rollout.Rollout.resumeRollout(a, self.io, ld, sid, &msgs, &ro) catch |e| {
        ro.deinit(self.io);
        return e;
    };
    var cwd = self.base_cwd;
    if (rollout.restoreCwd(msgs.items)) |c| cwd = c;
    var cbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (std.Io.Dir.cwd().realPathFile(self.io, cwd, &cbuf)) |cn| {
        // round-10 (r10 q2 #1 HIGH): the canonical path used to be the
        // frame-local cbuf, sliced straight into the Pack — ctx.cwd and
        // fctx.cwd outlive this function, so every later shell spawn and
        // file path read a dead stack frame (and could be steered by
        // whatever the next call wrote there). session/new has always
        // duped here ("canonical, must outlive frame"); the resume path
        // was the miss.
        cwd = a.dupe(u8, cbuf[0..cn]) catch cwd;
    } else |_| {}
    const p = try newPack(self, ro, cwd);
    p.sess = agent.Session{ .messages = msgs };
    return p;
}

pub fn handlePrompt(self: *Srv, idv: std.json.Value, params: std.json.Value) !void {
    const a = self.a;
    const c = self.conn;
    // round-9 D: the sid rides the sessions map and AcpUi across the
    // turn — own it before the frame's arena dies
    const sid = ownedStrField(a, params, "sessionId") orelse {
        c.respondErr(idv, -32602, "sessionId required");
        return;
    };
    // prompt blocks → text
    var text: std.ArrayList(u8) = .empty;
    var bad: ?[]const u8 = null;
    if (params == .object) {
        if (params.object.get("prompt")) |pv| {
            if (pv == .array) {
                for (pv.array.items) |b| {
                    const typ = if (b == .object) blk: {
                        const tv = b.object.get("type") orelse break :blk null;
                        break :blk if (tv == .string) tv.string else null;
                    } else null;
                    const push = struct {
                        fn p(t: *std.ArrayList(u8), al: Allocator, s: []const u8) void {
                            if (t.items.len > 0) t.append(al, '\n') catch {};
                            t.appendSlice(al, s) catch {};
                        }
                    }.p;
                    if (typ == null) continue;
                    if (std.mem.eql(u8, typ.?, "text")) {
                        const t = if (b == .object) (if (b.object.get("text")) |x| (if (x == .string) x.string else "") else "") else "";
                        push(&text, a, t);
                    } else if (std.mem.eql(u8, typ.?, "resource_link")) {
                        const nm = if (b == .object) (if (b.object.get("name")) |x| (if (x == .string) x.string else "file") else "file") else "file";
                        const uri = if (b == .object) (if (b.object.get("uri")) |x| (if (x == .string) x.string else "") else "") else "";
                        push(&text, a, a.print("{s} ({s})", .{ nm, uri }) catch return);
                    } else if (std.mem.eql(u8, typ.?, "resource")) {
                        var t: []const u8 = "";
                        if (b == .object) {
                            if (b.object.get("resource")) |rr| {
                                if (rr == .object) {
                                    if (rr.object.get("text")) |tx| {
                                        if (tx == .string) t = tx.string;
                                    }
                                    if (t.len == 0) {
                                        var uri_q: []const u8 = "?";
                                        if (rr.object.get("uri")) |uq| {
                                            if (uq == .string) uri_q = uq.string;
                                        }
                                        t = a.print("(resource {s})", .{uri_q}) catch return;
                                    }
                                }
                            }
                        }
                        push(&text, a, t);
                    } else {
                        bad = a.print("unsupported content type: {s}", .{typ.?}) catch "unsupported content type";
                        break;
                    }
                }
            }
        }
    }
    if (bad) |msg| {
        c.respondErr(idv, -32602, msg);
        return;
    }
    if (std.mem.trim(u8, text.items, " \t\r\n").len == 0) {
        c.respondErr(idv, -32602, "empty prompt");
        return;
    }
    // take the pack (busy/closing checks)
    self.smu.lock();
    const slot_opt = self.sessions.get(sid);
    if (slot_opt) |sl| {
        if (sl.closing) {
            self.smu.unlock();
            c.respondErr(idv, -32602, "no such session");
            return;
        }
        if (sl.pack == null) {
            self.smu.unlock();
            c.respondErr(idv, -32603, "session busy: a turn is already running");
            return;
        }
    } else {
        self.smu.unlock();
        c.respondErr(idv, -32602, "no such session");
        return;
    }
    var slot = slot_opt.?;
    const pack = slot.pack.?;
    slot.pack = null;
    const cancel = slot.cancel;
    self.sessions.put(self.a, sid, slot) catch {};
    self.turn_slot = cancel;
    self.smu.unlock();
    cancel.store(false, .monotonic);

    // fresh transport per prompt (gateway routing rides on the pack's id)
    const exec_key = self.cfg.apiKeyForWith(self.base_url, config.processEnv, null) catch {
        self.smu.lock();
        if (self.sessions.get(sid)) |sl2| {
            var s2 = sl2;
            s2.pack = pack;
            self.sessions.put(self.a, sid, s2) catch {};
        }
        self.turn_slot = null;
        self.smu.unlock();
        c.respondErr(idv, -32603, "API key is not available (check the env var named by api_key_env)");
        return;
    };
    if (config.cleartextKeyWarning(self.base_url, exec_key)) |w| eprintAcp(self.io, "{s}\n", .{w});
    const http = try a.create(client.HttpClientPost);
    // the per-prompt transport owns its teardown — client.deinit
    // frees the CA bundle and the connection pool. Safe only because the
    // stream teardown (ChunkStream.close / sendBytes' success release)
    // runs first, so Client.deinit's used-list assert holds.
    defer http.deinit();
    http.* = client.HttpClientPost.init(a, self.io, exec_key, self.cfg.tuning);
    _ = http.withSessionId(try a.dupe(u8, pack.session_id));
    const iface = try a.create(client.StreamPost);
    iface.* = http.streamPostIface();

    const ui_state = try a.create(AcpUi);
    ui_state.* = .{ .srv = self, .sid = sid, .cancel = cancel, .conn = c, .inbox = self.inbox };
    const ui = try a.create(engine.Ui);
    ui.* = .{
        .self = ui_state,
        .onToken = acpToken,
        .onThinking = acpThink,
        .onTextDone = acpTextDone,
        .onToolStart = acpToolStart,
        .onToolResult = acpToolResult,
        .onToolTruncated = acpTruncated,
        .onResultCapped = acpCapped,
        .onNote = acpNote,
        .onApproveCall = acpApprove,
        .onAsk = acpAsk,
    };
    pack.gb.eng = null; // set below after eng exists
    const eng = try a.create(engine.Engine);
    pack.gb.eng = eng;
    eng.* = .{
        .alloc = a,
        // the Pack owns the conversation's ladder state, its accounting
        // and its MCP session map: every per-prompt
        // Engine binds the same storage
        .totals = &pack.totals,
        .usage = &pack.usage,
        .cfg = &self.cfg,
        .model = self.model,
        .base_url = self.base_url,
        .post = iface,
        .io = self.io,
        .rollout_ref = &pack.roll,
        .mode = .acp,
        .ui = ui,
        .cancel = cancel,
        .show_thinking = pack.show_thinking,
        .session_dir = self.sdir,
        .budget = .{
            .max_steps = self.cfg.maxStepsOrDefault(),
            .max_cont = pack.max_cont orelse self.cfg.maxContinuationsOrDefault(),
            .max_tokens = pack.max_tokens orelse self.cfg.maxTokensOrDefault(),
        },
        .ctx = pack.ctx,
        .shell_ctx = pack.shell,
        .fs_ctx = pack.fctx,
        .mcp_ctx = pack.mcp_sessions,
    };

    const stop_res = agent.runTurn(a, eng, &pack.sess, self.reg, text.items);
    pack.ctx = eng.ctx; // engine may have moved cwd / set reported

    // supervision tail (supervise_turn, single-thread form):
    // note_end, then slot restore / closing removal, then the answer
    const report: ?std.json.Value = eng.ctx.reported;
    const rep_presence: ?[]const u8 = if (eng.ctx.report == null) null else if (report != null) "delivered" else "missing";
    if (stop_res) |s| {
        pack.roll.noteEnd(self.io, s.name(), null, rep_presence);
    } else |_| {
        pack.roll.noteEnd(self.io, "error", null, rep_presence);
    }
    self.smu.lock();
    var done_slot = self.sessions.get(sid) orelse Slot{ .pack = null, .cancel = cancel };
    if (done_slot.closing) {
        // the closing pack is dropped here — its rollout's fd dies
        // with it (the same leak shape handleClose fixes for idle packs)
        pack.roll.deinit(self.io);
        _ = self.sessions.remove(sid);
        self.turn_slot = null;
        self.smu.unlock();
    } else {
        done_slot.pack = pack;
        self.sessions.put(self.a, sid, done_slot) catch {};
        self.turn_slot = null;
        self.smu.unlock();
    }
    if (stop_res) |s| {
        if (s == .timeout) {
            // a person watching the editor sees why the turn stopped
            // (agent_message_chunk); the stop reason is "cancelled" and the
            // cause is in _meta
            self.conn.update(sid, obj(a, &.{
                .{ "sessionUpdate", str("agent_message_chunk") },
                .{ "content", obj(a, &.{ .{ "type", str("text") }, .{ "text", str("[time limit reached]") } }) },
            }));
            drainOut(self);
        }
        var result = obj(a, &.{.{ "stopReason", str(stopReason(s)) }});
        var meta: std.json.ObjectMap = .{};
        meta.put(a, "kabli/usage", usageMeta(a, &pack.totals)) catch {};
        if (s == .timeout) meta.put(a, "kabli/stop", str("timeout")) catch {};
        if (report) |rep| {
            meta.put(a, "kabli/report", rep) catch {};
        }
        if (result == .object) result.object.put(a, "_meta", .{ .object = meta }) catch {};
        c.respond(idv, result);
    } else |_| {
        c.respondErr(idv, -32603, "the turn failed; reload the session (its history is on disk)");
    }
}

pub fn handleClose(self: *Srv, idv: std.json.Value, params: std.json.Value) void {
    // round-9 D: the closing slot is re-put under this key — own it
    const sid = ownedStrField(self.a, params, "sessionId") orelse "";
    self.smu.lock();
    if (self.sessions.get(sid)) |sl| {
        if (sl.closing) {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "no such session");
            return;
        }
        sl.cancel.store(true, .monotonic);
        if (sl.pack) |pk| {
            // the pack is dropped here — its rollout's fd dies with it
            // (the old shape leaked one open session-log fd per closed
            // session in the daemon)
            pk.roll.deinit(self.io);
            _ = self.sessions.remove(sid); // idle: free at once (pack dropped: shell stays till process end)
        } else {
            var s2 = sl;
            s2.closing = true;
            self.sessions.put(self.a, sid, s2) catch {};
        }
        self.conn.respond(idv, std.json.Value{ .object = .empty });
    } else {
        self.smu.unlock();
        self.conn.respondErr(idv, -32602, "no such session");
        return;
    }
    self.smu.unlock();
}

/// A requested post-startup change, classified by the caller into the two
/// axes that can raise authority or cost. `null` means the request does not
/// touch that axis. The startup configuration is the ceiling: a client may
/// narrow at any time, but raising needs the operator's startup opt-in
/// (`--acp-allow-escalation`).
const EscalationReq = struct {
    /// set true when the change turns yolo on (false -> true only).
    yolo_raise: ?bool = null,
    /// the requested numeric value and the startup ceiling for that knob;
    /// set both when the change touches max_tokens / auto_continue.
    num_to: ?i64 = null,
    num_ceiling: ?i64 = null,
};

/// True when the change may proceed. A raise is allowed only with the
/// operator flag; a narrow (or no-op) is always allowed. A request that
/// names nothing classifiable is denied without the flag (fail-closed).
fn escalationAllowed(req: EscalationReq, allow: bool) bool {
    if (allow) return true;
    var raises = false;
    if (req.yolo_raise) |r| if (r) {
        raises = true;
    };
    if (req.num_to) |t| {
        const ceil = req.num_ceiling orelse 0;
        if (t > ceil) raises = true;
    }
    const names_nothing = req.yolo_raise == null and req.num_to == null;
    if (names_nothing) return false;
    return !raises;
}

pub fn handleSetConfig(self: *Srv, idv: std.json.Value, params: std.json.Value) void {
    const a = self.a;
    const sid = ownedStrField(a, params, "sessionId") orelse "";
    const cid = strField(params, "configId") orelse "";
    const value: std.json.Value = if (params == .object) (params.object.get("value") orelse std.json.Value{ .null = {} }) else std.json.Value{ .null = {} };
    self.smu.lock();
    const sl = self.sessions.get(sid);
    if (sl == null or sl.?.closing) {
        self.smu.unlock();
        self.conn.respondErr(idv, -32602, "no such session");
        return;
    }
    if (sl.?.pack == null) {
        self.smu.unlock();
        self.conn.respondErr(idv, -32603, "session busy: try again when the turn ends");
        return;
    }
    const p = sl.?.pack.?;
    var vlist = p;
    _ = &vlist;
    const bool_ok = self.can_bool;
    if (std.mem.eql(u8, cid, "mode")) {
        const vs = if (value == .string) value.string else "";
        if (std.mem.eql(u8, vs, "default") or std.mem.eql(u8, vs, "ask")) {
            p.yolo = false;
            p.pol.setYolo(false);
        } else if (std.mem.eql(u8, vs, "yolo")) {
            // GAP: same ceiling as session/set_mode — a client may turn yolo
            // off but may not turn it on past the startup default without
            // --acp-allow-escalation.
            const raising = !self.yolo_default and !p.yolo;
            if (!escalationAllowed(.{ .yolo_raise = raising }, self.allow_escalation)) {
                self.smu.unlock();
                self.conn.respondErr(idv, -32602, "escalation disabled: start kabli acp with --acp-allow-escalation to let a client enable yolo");
                return;
            }
            p.yolo = true;
            p.pol.setYolo(true);
            if (raising) {
                p.roll.noteEscalation(self.io, "config mode->yolo") catch {};
                eprintAcp(self.io, "note: session {s} escalated to yolo (operator allowed via --acp-allow-escalation)\n", .{sid});
            }
        } else {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be \"default\" or \"yolo\"");
            return;
        }
    } else if (std.mem.eql(u8, cid, "thinking")) {
        if (!bool_ok) {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "client did not advertise boolean config options");
            return;
        }
        if (value != .bool) {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be boolean");
            return;
        }
        p.show_thinking = value.bool;
    } else if (std.mem.eql(u8, cid, "auto_continue")) {
        const n = if (value == .string) std.fmt.parseInt(u64, value.string, 10) catch {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be a numeric option id");
            return;
        } else if (value == .integer) @as(u64, @intCast(@max(value.integer, 0))) else {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be a numeric option id");
            return;
        };
        // GAP: the startup continuation count is the ceiling; a client may
        // lower it or hold it, but raising cost needs --acp-allow-escalation.
        const ceil: i64 = @intCast(self.cfg.maxContinuationsOrDefault());
        if (!escalationAllowed(.{ .num_to = @intCast(n), .num_ceiling = ceil }, self.allow_escalation)) {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "escalation disabled: auto_continue above the startup maximum needs --acp-allow-escalation");
            return;
        }
        p.max_cont = n;
    } else if (std.mem.eql(u8, cid, "max_tokens")) {
        const n = if (value == .string) std.fmt.parseInt(u64, value.string, 10) catch {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be a positive token count");
            return;
        } else if (value == .integer) @as(u64, @intCast(@max(value.integer, 0))) else {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be a positive token count");
            return;
        };
        if (n == 0) {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "value must be a positive token count");
            return;
        }
        // GAP: same ceiling for cost — max_tokens above the startup value
        // needs --acp-allow-escalation.
        const ceil: i64 = @intCast(self.cfg.maxTokensOrDefault());
        if (!escalationAllowed(.{ .num_to = @intCast(n), .num_ceiling = ceil }, self.allow_escalation)) {
            self.smu.unlock();
            self.conn.respondErr(idv, -32602, "escalation disabled: max_tokens above the startup maximum needs --acp-allow-escalation");
            return;
        }
        p.max_tokens = n;
    } else if (std.mem.eql(u8, cid, "model")) {
        self.smu.unlock();
        self.conn.respondErr(idv, -32602, "model is display-only; change it in kabli config.toml");
        return;
    } else {
        self.smu.unlock();
        self.conn.respondErr(idv, -32602, a.print("unknown config option: {s}", .{cid}) catch return);
        return;
    }
    const opts = cfgOptions(self, p);
    self.smu.unlock();
    self.conn.respond(idv, obj(a, &.{.{ "configOptions", opts }}));
}

pub fn handleSetMode(self: *Srv, idv: std.json.Value, params: std.json.Value) void {
    const a = self.a;
    const sid = strField(params, "sessionId") orelse "";
    const mid = strField(params, "modeId");
    const want_yolo = mid != null and std.mem.eql(u8, mid.?, "yolo");
    self.smu.lock();
    const sl = self.sessions.get(sid);
    if (sl == null or sl.?.closing) {
        self.smu.unlock();
        self.conn.respondErr(idv, -32602, "no such session");
        return;
    }
    if (sl.?.pack == null) {
        self.smu.unlock();
        self.conn.respondErr(idv, -32603, "session busy: try again when the turn ends");
        return;
    }
    const p = sl.?.pack.?;
    // GAP: a mode switch that turns yolo on is a raise. The attached ACP
    // client is untrusted (it is the server from the browser's view), so it
    // may narrow authority at any time but may not raise it past the
    // startup default unless the operator started with
    // --acp-allow-escalation. Without that flag, reject and leave the pack
    // untouched; the next unmatched call still asks.
    const raising = want_yolo and !self.yolo_default;
    if (!escalationAllowed(.{ .yolo_raise = raising }, self.allow_escalation)) {
        self.smu.unlock();
        self.conn.respondErr(idv, -32602, "escalation disabled: start kabli acp with --acp-allow-escalation to let a client enable yolo");
        return;
    }
    p.yolo = want_yolo;
    p.pol.setYolo(want_yolo);
    if (raising) {
        p.roll.noteEscalation(self.io, "mode: default->yolo") catch {};
        eprintAcp(self.io, "note: session {s} escalated to yolo (operator allowed via --acp-allow-escalation)\n", .{sid});
    }
    self.conn.respond(idv, std.json.Value{ .object = .empty });
    self.conn.update(sid, obj(a, &.{
        .{ "sessionUpdate", str("config_option_update") },
        .{ "configOptions", cfgOptions(self, p) },
    }));
    self.smu.unlock();
}

/// availableCommands: the ACP `available_commands_update` payload that turns
/// each loaded skill into a `/skill-name` command. The name carries no slash;
/// description is required; input is omitted (no hint). The list is a full
/// snapshot — the client replaces its cache on every notification.
pub fn availableCommands(a: Allocator, metas: []const skills.SkillMeta) std.json.Value {
    var list = std.json.Array.init(a);
    for (metas) |m| list.append(obj(a, &.{
        .{ "name", str(m.name) },
        .{ "description", str(m.desc) },
    })) catch {};
    return obj(a, &.{
        .{ "sessionUpdate", str("available_commands_update") },
        .{ "availableCommands", std.json.Value{ .array = list } },
    });
}

/// cfg_options: the complete list echoed on every change.
pub fn cfgOptions(self: *Srv, p: *const Pack) std.json.Value {
    const a = self.a;
    const cont = p.max_cont orelse self.cfg.maxContinuationsOrDefault();
    const mt = p.max_tokens orelse self.cfg.maxTokensOrDefault();
    const sel = struct {
        fn f(al: Allocator, vals: []const struct { v: u64, n: []const u8 }, cur: u64) std.json.Value {
            var list = std.json.Array.init(al);
            for (vals) |x| list.append(obj(al, &.{
                .{ "value", str(al.print("{d}", .{x.v}) catch "") },
                .{ "name", str(x.n) },
            })) catch {};
            var has_cur = false;
            for (vals) |x| {
                if (x.v == cur) has_cur = true;
            }
            if (!has_cur) {
                list.insert(0, obj(al, &.{
                    .{ "value", str(al.print("{d}", .{cur}) catch "") },
                    .{ "name", str("config default") },
                })) catch {};
            }
            return std.json.Value{ .array = list };
        }
    }.f;
    const cont_opts = sel(a, &.{ .{ .v = 0, .n = "off" }, .{ .v = 1, .n = "once" }, .{ .v = 2, .n = "twice" }, .{ .v = 3, .n = "3x" }, .{ .v = 5, .n = "5x" } }, cont);
    const mt_opts = sel(a, &.{ .{ .v = 2048, .n = "2k" }, .{ .v = 8192, .n = "8k" }, .{ .v = 16384, .n = "16k" }, .{ .v = 32768, .n = "32k" } }, mt);
    var v = std.json.Array.init(a);
    v.append(obj(a, &.{
        .{ "id", str("mode") },
        .{ "name", str("Session Mode") },
        .{ "category", str("mode") },
        .{ "type", str("select") },
        .{ "currentValue", str(if (p.yolo) "yolo" else "default") },
        .{ "options", arr(a, &.{
            obj(a, &.{ .{ "value", str("default") }, .{ "name", str("Ask") }, .{ "description", str("ask before running commands outside the policy") } }),
            obj(a, &.{ .{ "value", str("yolo") }, .{ "name", str("Yolo") }, .{ "description", str("auto-allow commands and file tools") } }),
        }) },
    })) catch {};
    if (self.can_bool) {
        v.insert(1, obj(a, &.{
            .{ "id", str("thinking") },
            .{ "name", str("Show Thinking") },
            .{ "type", str("boolean") },
            .{ "description", str("stream model reasoning as thought chunks") },
            .{ "currentValue", std.json.Value{ .bool = p.show_thinking } },
        })) catch {};
    }
    v.append(obj(a, &.{
        .{ "id", str("auto_continue") },
        .{ "name", str("Auto-continue cut replies") },
        .{ "type", str("select") },
        .{ "currentValue", str(a.print("{d}", .{cont}) catch "") },
        .{ "options", cont_opts },
    })) catch {};
    v.append(obj(a, &.{
        .{ "id", str("max_tokens") },
        .{ "name", str("Output budget") },
        .{ "category", str("model_config") },
        .{ "type", str("select") },
        .{ "currentValue", str(a.print("{d}", .{mt}) catch "") },
        .{ "options", mt_opts },
    })) catch {};
    v.append(obj(a, &.{
        .{ "id", str("model") },
        .{ "name", str("Model") },
        .{ "category", str("model") },
        .{ "type", str("select") },
        .{ "currentValue", str(self.model) },
        .{ "options", arr(a, &.{obj(a, &.{
            .{ "value", str(self.model) },
            .{ "name", str(self.model) },
            .{ "description", str("fixed in kabli config.toml") },
        })}) },
    })) catch {};
    return std.json.Value{ .array = v };
}

test "capHeadTail keeps the decisive tail line (r8 #11)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a shell result: 5 KB of noise, then the line that decides everything
    const noise = a.alloc(u8, 5000) catch unreachable;
    @memset(noise, 'y');
    const s = a.print("{s}\n[exit=1 after 3 retries]", .{noise}) catch unreachable;
    const c = capHeadTail(a, s, 4000); // the head survives, the marker counts the cut, and — the whole
    // point — the exit line is at the END
    try std.testing.expect(c.len < s.len);
    try std.testing.expect(std.mem.startsWith(u8, c, noise[0..3000]));
    try std.testing.expect(std.mem.endsWith(u8, c, "[exit=1 after 3 retries]"));
    try std.testing.expect(std.mem.indexOf(u8, c, "bytes elided") != null);
    // short content passes through untouched; a cut never splits a
    // codepoint (the boundary walk is capS's)
    try std.testing.expectEqualStrings("ok", capHeadTail(a, "ok", 4000));
    const many = a.alloc(u8, 100) catch unreachable;
    var k: usize = 0;
    while (k < many.len) : (k += 2) {
        many[k] = 0xC3;
        many[k + 1] = 0xA9;
    }
    const cu = capHeadTail(a, many, 5);
    try std.testing.expect(std.unicode.utf8ValidateSlice(cu));
}

test "a frame dupe that OOMs reports the reader dead (r9 A2)" {
    // red state: the reader thread's allocation failures were plain
    // `catch return` — the thread died with reader_eof false, and a turn
    // parked in awaitAnswer waited forever (the r6/r8 hang). drainFrames
    // now reports death through the out-param; readerLoop arms
    // reader_eof on every path that carries it.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var c = Conn.init(std.testing.allocator);
    defer c.deinit();
    var inbox = Inbox{};
    var reof = std.atomic.Value(bool).init(false);
    var srv = mkRaceSrv(arena.allocator(), &c, &inbox, &reof);
    defer srv.replay.deinit(arena.allocator());
    // page_allocator-backed dupe never fails; swap in an allocator that
    // fails every allocation to drive the death path deterministically
    const Fail = struct {
        fn failAlloc(_: *anyopaque, _: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
            return null;
        }
        fn failResize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
            return false;
        }
        fn failRemap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
            return null;
        }
        fn failFree(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {}
        const vt: std.mem.Allocator.VTable = .{ .alloc = failAlloc, .resize = failResize, .remap = failRemap, .free = failFree };
        fn iface() std.mem.Allocator {
            return .{ .ptr = undefined, .vtable = &vt };
        }
    };
    var pending: std.ArrayList(u8) = .empty;
    const a = arena.allocator();
    try pending.appendSlice(a, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}\n");
    var discarding = false;
    var dead = false;
    // the real pa here is a failing one: the frame dupe OOMs, the window
    // advances zero, death is reported
    const start = drainFrames(Fail.iface(), &pending, &srv, 0, &discarding, srv.max_frame_bytes, &dead);
    try std.testing.expectEqual(@as(usize, 0), start);
    try std.testing.expect(dead);
    // the serve-loop contract: with death reported, reader_eof is the
    // flag every waiter checks (readerLoop arms it; awaitAnswer breaks on
    // it since A1). Simulate the arming here and prove the wait ends.
    srv.reader_eof.store(true, .monotonic);
    try std.testing.expect(reof.load(.monotonic));
}

test "escalationAllowed: raising needs the operator opt-in, narrowing never does" {
    // yolo raise (false->true) needs the flag; narrowing/no-op never does.
    try std.testing.expect(!escalationAllowed(.{ .yolo_raise = true }, false));
    try std.testing.expect(escalationAllowed(.{ .yolo_raise = true }, true));
    try std.testing.expect(escalationAllowed(.{ .yolo_raise = false }, false));
    // numeric ceiling: to <= ceiling always ok; above only with the flag.
    try std.testing.expect(escalationAllowed(.{ .num_to = 4096, .num_ceiling = 8192 }, false));
    try std.testing.expect(escalationAllowed(.{ .num_to = 8192, .num_ceiling = 8192 }, false));
    try std.testing.expect(!escalationAllowed(.{ .num_to = 16000, .num_ceiling = 8192 }, false));
    try std.testing.expect(escalationAllowed(.{ .num_to = 16000, .num_ceiling = 8192 }, true));
    // an unclassifiable request is denied (fail-closed) without the flag.
    try std.testing.expect(!escalationAllowed(.{}, false));
    try std.testing.expect(escalationAllowed(.{}, true));
}

test "availableCommands: full snapshot, camelCase, one entry per skill, no slash, no input" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const al = arena.allocator();
    const metas = [_]skills.SkillMeta{
        .{ .name = @constCast("phishing-investigation"), .desc = @constCast("Research phishing pages."), .path = @constCast("/s/a.md") },
        .{ .name = @constCast("review-rubric"), .desc = @constCast("Grade a draft."), .path = @constCast("/s/b.md") },
    };
    const upd = availableCommands(al, &metas);
    // the update object carries the discriminator (snake) and the list (camel)
    try std.testing.expectEqualStrings("available_commands_update", upd.object.get("sessionUpdate").?.string);
    const list = upd.object.get("availableCommands").?.array;
    try std.testing.expectEqual(@as(usize, 2), list.items.len);
    const first = list.items[0].object;
    try std.testing.expectEqualStrings("phishing-investigation", first.get("name").?.string);
    try std.testing.expectEqualStrings("Research phishing pages.", first.get("description").?.string);
    // name carries no leading slash
    try std.testing.expect(std.mem.indexOfScalar(u8, first.get("name").?.string, '/') == null);
    // no input object when there is no hint to give
    try std.testing.expect(first.get("input") == null);
    try std.testing.expectEqualStrings("review-rubric", list.items[1].object.get("name").?.string);

    // empty set: still a valid update with an empty list (the emitter decides
    // whether to send it; the builder always returns the shape)
    const empty = availableCommands(al, &.{});
    try std.testing.expectEqualStrings("available_commands_update", empty.object.get("sessionUpdate").?.string);
    try std.testing.expectEqual(@as(usize, 0), empty.object.get("availableCommands").?.array.items.len);
}

test "shell mode: newPack builds the policy from Srv.cfg.shell and nothing can raise it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var cbuf: [std.fs.max_path_bytes]u8 = undefined;
    const cwd = try a.dupe(u8, cbuf[0..try tmp.dir.realPath(std.testing.io, &cbuf)]);
    var smu = Spin{};
    var inbox = Inbox{};
    var c = Conn.init(a);
    var reof = std.atomic.Value(bool).init(false);
    var cfg = config.Config{};
    cfg.shell = .open;
    var srv = Srv{
        .a = a,
        .io = std.testing.io,
        .cfg = cfg,
        .reg = &.{},
        .tool_names = &.{},
        .conn = &c,
        .inbox = &inbox,
        .smu = &smu,
        .yolo_default = false,
        .base_cwd = cwd,
        .base_url = "http://h:1/v1",
        .model = "m",
        .mcp_servers = &.{},
        .mcp_tool_names = &.{},
        .has_mcp = false,
        .skills = &.{},
        .instructions = null,
        .report_schema = null,
        .parent_env = undefined,
        .reader_eof = &reof,
    };
    defer srv.replay.deinit(a);
    var ro = try startRollout(&srv, cwd);
    defer ro.deinit(std.testing.io);
    const pack = try newPack(&srv, ro, cwd);
    // open came from the startup config
    try testing.expect(pack.pol.shell_open);

    // repl-class (acp): open lifts unmatched (no rule applies)
    try testing.expect(pack.pol.decide("ls -la") == .allow);
    // gated startup: the same call is also ask, but a substitution is an ask
    // too in repl-class; the difference shows in exec only, and the ACP
    // policy is never exec-class. The binding check is the field wiring.
    srv.cfg.shell = .gated;
    var ro2 = try startRollout(&srv, cwd);
    defer ro2.deinit(std.testing.io);
    const pack2 = try newPack(&srv, ro2, cwd);
    try testing.expect(!pack2.pol.shell_open);
}
