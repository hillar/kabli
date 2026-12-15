//! blurb: Per-request wire dump for live-endpoint debugging.
//! wire_dump.zig — the `--dump-wire` / `KABLI_DUMP_WIRE=1` side channel.
//!
//! When enabled, the exec pipeline writes one file per model request to
//! `<session-dir>/wire-<id>-<n>.json`: the exact request body and the
//! streamed reply, split into `content` and `reasoning`, with the active
//! api key redacted. It never changes the run: a failed write is ignored,
//! and when the switch is off every entry point is a no-op.
//!
//! The reply text arrives through the token/reasoning sinks while the
//! request streams. The agent layer tells this module when a request
//! starts (`begin`), appends each chunk by channel (`content`/`reasoning`),
//! and after the call hands over the request body and identity (`flush`).

const std = @import("std");
const wire = @import("wire.zig");

/// Switch (`--dump-wire` or KABLI_DUMP_WIRE). Set once at startup, then
/// refined from the parsed flag.
pub var enabled: bool = false;

/// Directory the dumps land in, set by the exec/repl/acp entry that
/// resolves the session dir. Empty means "nowhere to write": flush is a
/// no-op.
pub var dir: []const u8 = "";

/// Active api key, redacted out of every written byte. Empty means no key.
pub var secret: []const u8 = "";

/// Per-request captured reply. `content` is the answer stream, `reason`
/// the reasoning channel; both are appended by the sink wrappers and
/// cleared at the next `begin`. `message` is the parsed assistant message
/// (tool_calls included), set once before flush.
var content: std.ArrayList(u8) = .empty;
var reason: std.ArrayList(u8) = .empty;
var message_json: std.ArrayList(u8) = .empty;

/// Monotonic per-process request counter, so file names never collide even
/// across steps and retries.
var seq: usize = 0;

/// The current run's session id (set at begin), used by the in-flight record
/// that is written BEFORE the stream so a killed turn still leaves proof.
var cur_id: []const u8 = "run";

var buf_alloc: std.mem.Allocator = undefined;
var started: bool = false;

/// Point the dumper at the process arena once; harmless to repeat.
pub fn init(a: std.mem.Allocator) void {
    if (started) return;
    buf_alloc = a;
    started = true;
}

/// Start a fresh request capture. Cheap no-op when disabled. `id` is the
/// session id (the run's rollout id) used to name the in-flight record.
pub fn begin(a: std.mem.Allocator, id: []const u8) void {
    if (!enabled) return;
    init(a);
    cur_id = id;
    content.clearRetainingCapacity();
    reason.clearRetainingCapacity();
    message_json.clearRetainingCapacity();
}

/// Write a light "request in flight" record BEFORE the stream runs, so a
/// turn killed mid-request (the watchdog SIGKILL, a hard crash) still leaves
/// proof of exactly what was sent. One file, overwritten by the next begin;
/// the completed request's `flush` supersedes it. No-op when disabled.
pub fn inflight(io: std.Io, base: []const u8, request_body: []const u8) void {
    if (!enabled or dir.len == 0) return;
    const a = buf_alloc;
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = std.mem.printSentinel(&name_buf, "wire-inflight-{s}.json", .{cur_id}, 0) catch return;
    const d = std.Io.Dir.cwd().openDir(io, dir, .{}) catch return;
    defer d.close(io);
    const f = d.createFile(io, name, .{}) catch return;
    defer f.close(io);
    writeRecord(a, f, io, base, request_body, "in-flight", null) catch {};
}

/// Append answer-stream bytes. No-op when disabled.
pub fn emitContent(s: []const u8) void {
    if (!enabled or !started or s.len == 0) return;
    content.appendSlice(buf_alloc, s) catch {};
}

/// Append reasoning-stream bytes. No-op when disabled.
pub fn emitReasoning(s: []const u8) void {
    if (!enabled or !started or s.len == 0) return;
    reason.appendSlice(buf_alloc, s) catch {};
}

/// Record the parsed assistant message (tool_calls included) for the dump.
/// No-op when disabled. The message carries what the token sinks cannot:
/// a turn that is all tool calls has empty content and reasoning.
pub fn setMessage(msg: *const wire.ChatMessage) void {
    if (!enabled or !started) return;
    message_json.clearRetainingCapacity();
    // fromArrayList empties the list into the writer; toArrayList hands the
    // bytes back after the write.
    var aw: std.Io.Writer.Allocating = .fromArrayList(buf_alloc, &message_json);
    var s = std.json.Stringify{ .writer = &aw.writer };
    msg.jsonStringify(&s) catch {
        message_json = aw.toArrayList();
        message_json.clearRetainingCapacity();
        return;
    };
    message_json = aw.toArrayList();
}

/// Write the captured request and reply to `<dir>/wire-<id>-<n>.json`.
/// `request_body` is the exact JSON the client sent. A failure is ignored:
/// the dump is a side channel, never a reason to stop the run.
pub fn flush(io: std.Io, id: []const u8, base: []const u8, request_body: []const u8) void {
    if (!enabled or !started) return;
    if (dir.len == 0) return;
    seq += 1;
    const a = buf_alloc;
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = std.mem.printSentinel(&name_buf, "wire-{s}-{d}.json", .{ id, seq }, 0) catch return;
    const d = std.Io.Dir.cwd().openDir(io, dir, .{}) catch return;
    defer d.close(io);
    const f = d.createFile(io, name, .{}) catch return;
    defer f.close(io);
    writeRecord(a, f, io, base, request_body, "reply", null) catch {};
}

/// Flush a request that ENDED IN ERROR (stall / transport / cut stream /
/// rejected POST). The success flush used to be the only one, so exactly the
/// failing requests left no dump — the instrument had a hole at the failure
/// class it should document. `err` names the error for the record.
pub fn flushError(io: std.Io, id: []const u8, base: []const u8, request_body: []const u8, err: []const u8) void {
    if (!enabled or !started) return;
    if (dir.len == 0) return;
    seq += 1;
    const a = buf_alloc;
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = std.mem.printSentinel(&name_buf, "wire-{s}-{d}.json", .{ id, seq }, 0) catch return;
    const d = std.Io.Dir.cwd().openDir(io, dir, .{}) catch return;
    defer d.close(io);
    const f = d.createFile(io, name, .{}) catch return;
    defer f.close(io);
    writeRecord(a, f, io, base, request_body, "error", err) catch {};
}

/// Shared writer: one JSON record with base_url, the request body, whatever
/// stream bytes were captured, the parsed message (reply only), a `status`
/// tag, and an optional `error` string. All key-redacted.
fn writeRecord(a: std.mem.Allocator, f: std.Io.File, io: std.Io, base: []const u8, request_body: []const u8, status: []const u8, err: ?[]const u8) !void {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try buf.appendSlice(a, "{\"base_url\":\"");
    try writeJsonEscaped(&buf, a, base);
    try buf.appendSlice(a, "\",\"status\":\"");
    try writeJsonEscaped(&buf, a, status);
    try buf.appendSlice(a, "\",\"request\":\"");
    try writeRedactedEscaped(&buf, a, request_body, secret);
    try buf.appendSlice(a, "\",\"content\":\"");
    try writeRedactedEscaped(&buf, a, content.items, secret);
    try buf.appendSlice(a, "\",\"reasoning\":\"");
    try writeRedactedEscaped(&buf, a, reason.items, secret);
    try buf.appendSlice(a, "\"");
    if (err) |e| {
        try buf.appendSlice(a, ",\"error\":\"");
        try writeRedactedEscaped(&buf, a, e, secret);
        try buf.appendSlice(a, "\"");
    }
    try buf.appendSlice(a, ",\"message\":");
    if (status.len == 4 and std.mem.eql(u8, status, "reply") and message_json.items.len > 0) {
        try writeRedactedRaw(&buf, a, message_json.items, secret);
    } else {
        try buf.appendSlice(a, "null");
    }
    try buf.appendSlice(a, "}\n");
    try f.writeStreamingAll(io, buf.items);
}

/// JSON-escape `s` into `buf`, replacing every occurrence of `secret` with
/// REDACTED first. One pass: on a secret hit emit the mask, otherwise
/// escape the byte. An empty secret just escapes.
fn writeRedactedEscaped(buf: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8, secret_key: []const u8) !void {
    var i: usize = 0;
    while (i < s.len) {
        if (secret_key.len > 0 and std.mem.startsWith(u8, s[i..], secret_key)) {
            try buf.appendSlice(a, "REDACTED");
            i += secret_key.len;
            continue;
        }
        try escapeByte(buf, a, s[i]);
        i += 1;
    }
}

/// Raw (already-JSON) copy with the secret replaced by REDACTED in place, no
/// re-escaping — used for the nested `message` value so it stays valid JSON.
fn writeRedactedRaw(buf: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8, secret_key: []const u8) !void {
    var i: usize = 0;
    while (i < s.len) {
        if (secret_key.len > 0 and std.mem.startsWith(u8, s[i..], secret_key)) {
            try buf.appendSlice(a, "REDACTED");
            i += secret_key.len;
            continue;
        }
        try buf.append(a, s[i]);
        i += 1;
    }
}

fn writeJsonEscaped(buf: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8) !void {
    for (s) |c| try escapeByte(buf, a, c);
}

fn escapeByte(buf: *std.ArrayList(u8), a: std.mem.Allocator, c: u8) !void {
    switch (c) {
        '"' => try buf.appendSlice(a, "\\\""),
        '\\' => try buf.appendSlice(a, "\\\\"),
        '\n' => try buf.appendSlice(a, "\\n"),
        '\r' => try buf.appendSlice(a, "\\r"),
        '\t' => try buf.appendSlice(a, "\\t"),
        else => if (c < 0x20) {
            try buf.print(a, "\\u{x:0>4}", .{c});
        } else try buf.append(a, c),
    }
}

// ---- tests ---------------------------------------------------------------

const testing = std.testing;

test "redaction removes the secret wherever it appears" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try writeRedactedEscaped(&buf, testing.allocator, "pre sk-SECRET mid sk-SECRET end", "sk-SECRET");
    try testing.expectEqualStrings("pre REDACTED mid REDACTED end", buf.items);
    try testing.expect(std.mem.indexOf(u8, buf.items, "sk-SECRET") == null);
}

test "escaping covers quote, backslash, newline, control" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try writeJsonEscaped(&buf, testing.allocator, "a\"b\\c\nd\x01");
    try testing.expectEqualStrings("a\\\"b\\\\c\\nd\\u0001", buf.items);
}

test "empty secret does not corrupt the body" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try writeRedactedEscaped(&buf, testing.allocator, "hello", "");
    try testing.expectEqualStrings("hello", buf.items);
}

test "redacted raw keeps JSON structure and masks the key" {
    // The message value is already JSON; redaction must not re-escape it, so
    // it stays a valid nested object.
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    const msg = "{\"role\":\"assistant\",\"content\":\"key sk-ABC in text\"}";
    try writeRedactedRaw(&buf, testing.allocator, msg, "sk-ABC");
    try testing.expectEqualStrings("{\"role\":\"assistant\",\"content\":\"key REDACTED in text\"}", buf.items);
    // still parses as JSON
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, buf.items, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value == .object);
}

test "flushError writes a status:error record with the error and streamed bytes" {
    // RED: the success flush used to be the only one, so a request that
    // ended in a stall/transport error left no dump at all. flushError must
    // write a record tagged status:"error" carrying the error and whatever
    // bytes streamed before the cut.
    var t = std.Io.Threaded.init(testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // wire_dump is process-global; set it up for this dir and restore after.
    const old_enabled = enabled;
    const old_dir = dir;
    const old_secret = secret;
    defer {
        enabled = old_enabled;
        dir = old_dir;
        secret = old_secret;
        // the globals were allocated under testing.allocator for this test;
        // free them and reset so a later init re-allocates under its own.
        content.deinit(testing.allocator);
        reason.deinit(testing.allocator);
        message_json.deinit(testing.allocator);
        content = .empty;
        reason = .empty;
        message_json = .empty;
        started = false;
    }
    init(testing.allocator);
    enabled = true;
    secret = "sk-K";
    buf_alloc = testing.allocator;
    var dpath_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dpath = try std.fmt.bufPrint(&dpath_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path[0..]});
    dir = dpath;
    begin(testing.allocator, "sessX");
    emitContent("partial answer sk-K leaked");
    inflight(io, "http://h/v1", "{\"req\":1}");
    flushError(io, "sessX", "http://h/v1", "{\"req\":1}", "Transport");

    // the in-flight record exists (survives a kill)
    const inflight_txt = try tmp.dir.readFileAlloc(io, "wire-inflight-sessX.json", testing.allocator, .limited(1 << 20));
    defer testing.allocator.free(inflight_txt);
    try testing.expect(std.mem.indexOf(u8, inflight_txt, "in-flight") != null);

    // the error record exists, is tagged error, names Transport, masks the key
    const err_txt = try tmp.dir.readFileAlloc(io, "wire-sessX-1.json", testing.allocator, .limited(1 << 20));
    defer testing.allocator.free(err_txt);
    try testing.expect(std.mem.indexOf(u8, err_txt, "\"status\":\"error\"") != null);
    try testing.expect(std.mem.indexOf(u8, err_txt, "\"error\":\"Transport\"") != null);
    try testing.expect(std.mem.indexOf(u8, err_txt, "sk-K") == null); // redacted
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, err_txt, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value == .object);
}
