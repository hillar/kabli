//! blurb: Wire types for the model API (messages, usage).
//! wire.zig — wire types for the model API.
//! Serialization glue, by hand:
//! Missing keys → Zig struct field defaults (std.json falls back to
//! the field default when the key is missing).
//! Renamed fields → the Zig field is `kind`; parse/stringify
//! glue maps it to the wire name "type" by hand.
//! Null fields → hand-written
//! `jsonStringify` that omits null fields (G10: write through the passed
//! `jw`, never construct a second Stringify inside the glue).
//! Skipped fields stay on the struct but glue never writes them.
//! Ownership (R1 arena convention): ChatMessage owns nothing.
//! Constructors (`system`/`user`/`assistant`/`toolResult`) store static
//! literals; `fromJson`/`clone`/`AssistantAcc.finish` dupe into the caller's
//! arena, so one arena deinit frees everything — including the `tool_calls`
//! backing slice and every ToolCall inside it. `FnCall.deinit`,
//! `ToolCall.deinit` and `ChatMessage.deinit` are therefore NO-OPs kept for
//! API compat (deprecated for arena use). `AssistantAcc` owns its buffers
//! and frees them in `deinit`. `finish` only dupes into the caller's
//! allocator and never frees accumulator memory, so the accumulator and the
//! returned message never mix allocators.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const FnCall = struct {
    name: []const u8 = "",
    arguments: []const u8 = "", // default: empty when absent

    /// Deprecated for arena use (R1): name/arguments are arena-owned, so
    /// freeing here would double-free. No-op kept for API compat.
    pub fn deinit(self: *FnCall, a: Allocator) void {
        _ = self;
        _ = a;
    }
};

pub const ToolCall = struct {
    id: []const u8 = "",
    kind: []const u8 = "function", // wire name is "type"
    function: FnCall = .{},

    /// Deprecated for arena use (R1): id/kind/function strings and the
    /// tool_calls slice holding this call are arena-owned, so freeing here
    /// would double-free. No-op kept for API compat.
    pub fn deinit(self: *ToolCall, a: Allocator) void {
        _ = self;
        _ = a;
    }

    /// J2 glue: `kind` is written under the wire name "type".
    pub fn jsonStringify(self: *const ToolCall, jw: anytype) !void {
        try jw.beginObject();
        try jw.objectField("id");
        try jw.write(self.id);
        try jw.objectField("type");
        try jw.write(self.kind);
        try jw.objectField("function");
        try jw.write(self.function);
        try jw.endObject();
    }
};

/// Make `s` valid UTF-8 for the wire: each byte sequence that is not valid
/// UTF-8 becomes U+FFFD. Returns `s` itself when already valid (no copy).
/// Why it matters: `std.json.Stringify` writes a `[]u8` as a JSON *array of
/// integers* when the bytes are not valid UTF-8 (it takes the string path
/// only when `utf8ValidateSlice` passes). A summary or tool result carrying a
/// stray invalid byte would then ship as `"content":[91,99,...]` and a strict
/// server rejects the whole request (seen live: NVIDIA 400 "did not match any
/// variant of... UserMessageContent"). Sanitizing here keeps every content a
/// JSON string regardless of the source bytes.
pub fn sanitizeUtf8(a: Allocator, s: []const u8) Allocator.Error![]const u8 {
    if (std.unicode.utf8ValidateSlice(s)) return s;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var i: usize = 0;
    while (i < s.len) {
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch {
            try out.appendSlice(a, "\u{FFFD}");
            i += 1;
            continue;
        };
        if (i + len <= s.len and std.unicode.utf8ValidateSlice(s[i .. i + len])) {
            try out.appendSlice(a, s[i .. i + len]);
            i += len;
        } else {
            try out.appendSlice(a, "\u{FFFD}");
            i += 1;
        }
    }
    return out.toOwnedSlice(a);
}

pub const ChatMessage = struct {
    role: []const u8 = "",
    content: ?[]const u8 = null, // optional; omitted when null
    tool_calls: ?[]ToolCall = null, // optional; omitted when null
    tool_call_id: ?[]const u8 = null, // optional; omitted when null
    /// local marker: generation stopped at max_tokens (never sent to server)
    truncated: bool = false, // not serialized
    /// model's chain-of-thought stream (display-only, never sent to server)
    reasoning: []const u8 = "", // not serialized

    pub fn system(s: []const u8) ChatMessage {
        return .{ .role = "system", .content = s };
    }
    pub fn user(s: []const u8) ChatMessage {
        return .{ .role = "user", .content = s };
    }
    pub fn assistant(content: ?[]const u8, tool_calls: ?[]ToolCall) ChatMessage {
        return .{ .role = "assistant", .content = content, .tool_calls = tool_calls };
    }
    pub fn toolResult(id: []const u8, content: []const u8) ChatMessage {
        return .{ .role = "tool", .content = content, .tool_call_id = id };
    }

    /// Deep-copy constructor: takes ownership of freshly allocated copies of
    /// every string (deep-copy shape). Caller passes an arena; no
    /// per-message free is needed (`deinit` is a no-op). `role` is not
    /// copied: constructors store static literals.
    pub fn clone(self: ChatMessage, a: Allocator) Allocator.Error!ChatMessage {
        var m = ChatMessage{ .role = self.role };
        errdefer m.deinit(a);
        if (self.content) |c| m.content = try a.dupe(u8, c);
        if (self.tool_call_id) |t| m.tool_call_id = try a.dupe(u8, t);
        m.reasoning = try a.dupe(u8, self.reasoning);
        m.truncated = self.truncated;
        if (self.tool_calls) |tcs| {
            const out = try a.alloc(ToolCall, tcs.len);
            errdefer a.free(out);
            for (tcs, 0..) |tc, i| {
                out[i] = .{
                    .id = try a.dupe(u8, tc.id),
                    .kind = try a.dupe(u8, tc.kind),
                    .function = .{
                        .name = try a.dupe(u8, tc.function.name),
                        .arguments = try a.dupe(u8, tc.function.arguments),
                    },
                };
            }
            m.tool_calls = out;
        }
        return m;
    }

    /// Deprecated for arena use (R1): every string AND the `tool_calls`
    /// slice are arena-owned (static literals or caller-arena dupes), so
    /// freeing here would double-free. No-op kept for API compat.
    pub fn deinit(self: *ChatMessage, a: Allocator) void {
        _ = self;
        _ = a;
    }

    /// Manual glue (no derive): parse from a std.json.Value by wire
    /// name. All strings are duped into the caller's arena; `deinit` is a
    /// no-op. `truncated`/`reasoning` are skipped: they
    /// are never read from the wire and keep their defaults.
    pub fn fromJson(a: Allocator, v: std.json.Value) (Allocator.Error || error{BadShape})!ChatMessage {
        const o = v.object;
        const role_v = o.get("role") orelse return error.BadShape;
        if (role_v != .string) return error.BadShape;
        var m = ChatMessage{ .role = try a.dupe(u8, role_v.string) };
        errdefer m.deinit(a);
        if (o.get("content")) |c| {
            if (c == .string) m.content = try a.dupe(u8, c.string);
        }
        if (o.get("tool_call_id")) |t| {
            if (t == .string) m.tool_call_id = try a.dupe(u8, t.string);
        }
        if (o.get("tool_calls")) |tcs| {
            if (tcs == .array) {
                const out = try a.alloc(ToolCall, tcs.array.items.len);
                errdefer a.free(out);
                var n: usize = 0;
                for (tcs.array.items) |tc_v| {
                    out[n] = try parseToolCall(a, tc_v);
                    n += 1;
                }
                m.tool_calls = out[0..n];
            }
        }
        return m;
    }

    /// Manual glue (no derive): null content/tool_calls/tool_call_id are omitted,
    /// and the skipped fields (truncated, reasoning) are never written —
    /// display-only fields stay off-wire so local flags can never invalidate
    /// the server prefix cache.
    pub fn jsonStringify(self: *const ChatMessage, jw: anytype) !void {
        try jw.beginObject();
        try jw.objectField("role");
        try jw.write(self.role);
        if (self.content) |c| {
            try jw.objectField("content");
            try jw.write(c);
        }
        if (self.tool_calls) |tcs| {
            try jw.objectField("tool_calls");
            try jw.write(tcs);
        }
        if (self.tool_call_id) |t| {
            try jw.objectField("tool_call_id");
            try jw.write(t);
        }
        try jw.endObject();
    }
};

fn parseToolCall(a: Allocator, v: std.json.Value) (Allocator.Error || error{BadShape})!ToolCall {
    const o = v.object;
    var tc = ToolCall{ .id = try dupeStr(a, o.get("id")) };
    errdefer tc.deinit(a);
    // wire name is "type" with default "function":
    tc.kind = if (o.get("type")) |k| try dupeStr(a, k) else try a.dupe(u8, "function");
    if (o.get("function")) |f| {
        if (f == .object) {
            const fo = f.object;
            tc.function = .{
                .name = try dupeStr(a, fo.get("name")),
                .arguments = try dupeStr(a, fo.get("arguments")),
            };
        }
    }
    return tc;
}

fn dupeStr(a: Allocator, v: ?std.json.Value) Allocator.Error![]const u8 {
    const s = v orelse return "";
    if (s != .string) return "";
    return a.dupe(u8, s.string);
}

pub const PromptDetails = struct {
    cached_tokens: ?u64 = null, // optional with default
};

pub const CompletionDetails = struct {
    reasoning_tokens: ?u64 = null, // optional with default
};

pub const Usage = struct {
    prompt_tokens: u64 = 0, // optional with default
    completion_tokens: u64 = 0, // optional with default
    /// server-supplied grand total (prompt + completion); absent when the
    /// server omits it — the footer derives prompt + out then
    total_tokens: ?u64 = null, // optional with default
    /// sglang-style flat counter
    prompt_cache_hit_tokens: ?u64 = null, // optional with default
    /// OpenAI-style nested counter
    prompt_tokens_details: ?PromptDetails = null, // optional with default
    /// OpenAI-style nested thinking-token counter: of `completion_tokens`,
    /// how many were reasoning. The efficiency number the video argues for
    /// needs this split — "wrote 766k thinking, delivered nothing".
    completion_tokens_details: ?CompletionDetails = null, // optional with default
    /// some endpoints report time-to-first-token (seconds) in the usage
    /// block; kept when present so a run can show the input stall
    time_to_first_token: ?f64 = null, // optional with default
    /// true when the counters were synthesized, not read off the wire: a
    /// stream that died before the server's usage trailer (cancel, stall,
    /// transport cut, repetition fuse) still leaves a marked estimate
    estimated: bool = false,

    pub fn cached(self: Usage) u64 {
        if (self.prompt_cache_hit_tokens) |c| return c;
        if (self.prompt_tokens_details) |d| {
            if (d.cached_tokens) |c| return c;
        }
        return 0;
    }
    pub fn uncachedInput(self: Usage) u64 {
        return self.prompt_tokens -| self.cached();
    }
    /// thinking tokens of `completion_tokens`, or 0 when the server does
    /// not report the split
    pub fn reasoning(self: Usage) u64 {
        if (self.completion_tokens_details) |d| {
            if (d.reasoning_tokens) |r| return r;
        }
        return 0;
    }
};

/// First `max` bytes of `s` without splitting a UTF-8 sequence.
/// Use this instead of `s[0..@min(s.len, n)]`, which can slice mid-codepoint
/// on non-boundary error bodies.
pub fn headStr(s: []const u8, max: usize) []const u8 {
    var e = @min(s.len, max);
    // a char boundary: the byte at index e is not a UTF-8 continuation byte
    while (e > 0 and e < s.len and (s[e] & 0xC0) == 0x80) e -= 1;
    return s[0..e];
}

/// Running totals across all API calls of one session run.
pub const Totals = struct {
    calls: u64 = 0,
    /// calls whose usage was synthesized, not reported (aborted streams)
    estimated_calls: u64 = 0,
    uncached_in: u64 = 0,
    cached_in: u64 = 0,
    out: u64 = 0,
    /// thinking tokens within `out`, summed across calls (0 when no server
    /// reports the split)
    reasoning_out: u64 = 0,
    /// grand total tokens: the server's own when supplied, else prompt+out
    total_tokens: u64 = 0,
    /// Bytes of tool output that arrived over the `result_max_chars` cap
    /// and were cut. Counted only where a cut happened, so the pair with
    /// `tool_shown_bytes` is the honest shape of the caps' work: raw
    /// produced vs bytes the model actually saw.
    tool_raw_bytes: u64 = 0,
    tool_shown_bytes: u64 = 0,
    /// thinking-stream strikes across the whole run (not per turn): a model
    /// that loops its reasoning once per turn evades the per-turn strike
    /// bound, so the run-scoped count is what stops it
    thinking_strikes_run: u64 = 0,

    pub fn add(self: *Totals, u: Usage) void {
        self.calls += 1;
        if (u.estimated) self.estimated_calls += 1;
        self.cached_in += u.cached();
        self.uncached_in += u.uncachedInput();
        self.out += u.completion_tokens;
        self.reasoning_out += u.reasoning();
        self.total_tokens += u.total_tokens orelse (u.prompt_tokens + u.completion_tokens);
    }

    /// answer tokens: all output minus thinking
    pub fn answerOut(self: Totals) u64 {
        return self.out -| self.reasoning_out;
    }
};

const Call = struct {
    id: []u8 = &.{}, // id, name, arguments — mirrors wire.rs's (String, String, String)
    name: []u8 = &.{},
    arguments: []u8 = &.{},

    fn deinit(self: *Call, a: Allocator) void {
        a.free(self.id);
        a.free(self.name);
        a.free(self.arguments);
        self.* = .{};
    }
};

const DeltaToolFn = struct {
    name: ?[]const u8 = null, // optional with default
    arguments: ?[]const u8 = null, // optional with default
};

/// Upper bound on a streamed tool-call `index`. `AssistantAcc.apply` grows
/// `calls` up to the index, so an absurd peer value (a routing proxy's bug,
/// not a real server's) would allocate unboundedly. A real turn never has
/// anywhere near this many tool calls in flight.
const tool_index_max: usize = 1024;

/// Peer-supplied JSON integer → non-negative u64, or null when negative.
/// `std.json.Value.integer` is i64 and a bare `@intCast` into u64 traps
/// ("integer does not fit in destination type") and aborts the whole run;
/// a malformed counter is dropped (left at its default), never fatal.
fn nonNegU64(v: i64) ?u64 {
    return if (v < 0) null else @intCast(v);
}

/// Peer-supplied tool-call index → usize clamped to `tool_index_max`.
/// Negative is treated as absent (null), which `apply` already defines as
/// "append in arrival order"; a huge value is clamped so it cannot amplify
/// allocations.
fn toolIndexOf(v: i64) ?usize {
    if (v < 0) return null;
    return @intCast(@min(@as(u64, @intCast(v)), tool_index_max));
}

const DeltaToolCall = struct {
    /// Optional, not merely defaulted. This was the only field in
    /// the whole parse surface without field defaults, so a chunk whose
    /// tool call omitted `index` failed the *entire* `Chunk` parse — taking
    /// that frame's `content`, `reasoning_content` and `usage` down with
    /// it, silently, as a line-drop counter increment. Defaulting to 0
    /// would be worse than the bug: every such call would overwrite the
    /// previous one at index 0. `null` is carried through so `apply` can
    /// append instead of index.
    index: ?usize = null, // optional with default
    id: ?[]const u8 = null, // optional with default
    function: ?DeltaToolFn = null, // optional with default
};

const Delta = struct {
    content: ?[]const u8 = null, // optional with default
    reasoning_content: ?[]const u8 = null, // optional with default
    tool_calls: ?[]DeltaToolCall = null, // optional with default
};

const Choice = struct {
    delta: ?Delta = null, // optional with default
    finish_reason: ?[]const u8 = null, // optional with default
};

const Chunk = struct {
    choices: []Choice = &.{}, // optional with default
    usage: ?Usage = null, // optional with default
};

/// Accumulates streamed deltas into a final assistant message.
pub const AssistantAcc = struct {
    content: std.ArrayList(u8) = .empty,
    reasoning: std.ArrayList(u8) = .empty,
    truncated: bool = false,
    /// server refused on policy grounds (finish_reason content_filter):
    /// never auto-continued, surfaced as an explicit marker instead
    refused: bool = false,
    /// malformed `data:` lines dropped mid-stream (visibility for debugging)
    dropped: u64 = 0,
    calls: std.ArrayList(Call) = .empty, // id, name, arguments
    usage: ?Usage = null,

    pub fn deinit(self: *AssistantAcc, a: Allocator) void {
        self.content.deinit(a);
        self.reasoning.deinit(a);
        for (self.calls.items) |*c| c.deinit(a);
        self.calls.deinit(a);
        self.* = .{};
    }

    fn apply(self: *AssistantAcc, a: Allocator, c: Chunk) Allocator.Error!void {
        if (c.usage) |u| {
            // single terminal usage frame (OpenAI shape) passes through
            // unchanged; servers that stream interim usage get completion
            // tokens summed and the latest prompt-side counters kept
            if (self.usage) |*prev| {
                prev.completion_tokens +|= u.completion_tokens;
                prev.prompt_tokens = u.prompt_tokens;
                if (u.total_tokens) |tt| prev.total_tokens = tt;
                prev.prompt_cache_hit_tokens = u.prompt_cache_hit_tokens orelse prev.prompt_cache_hit_tokens;
                prev.prompt_tokens_details = u.prompt_tokens_details orelse prev.prompt_tokens_details;
                if (u.completion_tokens_details) |cd| {
                    // reasoning is part of completion_tokens, so it sums too;
                    // keep the running count when either side had one
                    var merged = prev.completion_tokens_details orelse CompletionDetails{};
                    if (cd.reasoning_tokens) |r| {
                        const was = merged.reasoning_tokens orelse 0;
                        merged.reasoning_tokens = was + r;
                    }
                    prev.completion_tokens_details = merged;
                }
                if (u.time_to_first_token) |ttft| prev.time_to_first_token = ttft;
            } else {
                self.usage = u;
            }
        }
        for (c.choices) |ch| {
            if (ch.finish_reason) |fr| {
                if (std.mem.eql(u8, fr, "length")) self.truncated = true;
                // a policy refusal is not a length cut: flag it so the
                // agent reports instead of auto-continuing into a wall
                if (std.mem.eql(u8, fr, "content_filter")) self.refused = true;
            }
            const d = ch.delta orelse continue;
            if (d.content) |t| try self.content.appendSlice(a, t);
            if (d.reasoning_content) |t| try self.reasoning.appendSlice(a, t);
            const tcs = d.tool_calls orelse &.{};
            for (tcs) |tc| {
                // An absent index appends rather than overwrites,
                // so a sloppy server's calls all survive in arrival order.
                const i = tc.index orelse self.calls.items.len;
                while (self.calls.items.len <= i) {
                    try self.calls.append(a, .{});
                }
                const e = &self.calls.items[i];
                if (tc.id) |id| {
                    a.free(e.id);
                    e.id = try a.dupe(u8, id);
                }
                if (tc.function) |f| {
                    if (f.name) |n| {
                        a.free(e.name);
                        e.name = try a.dupe(u8, n);
                    }
                    if (f.arguments) |arg| {
                        const merged = try a.alloc(u8, e.arguments.len + arg.len);
                        @memcpy(merged[0..e.arguments.len], e.arguments);
                        @memcpy(merged[e.arguments.len..], arg);
                        a.free(e.arguments);
                        e.arguments = merged;
                    }
                }
            }
        }
    }

    /// Builds the final assistant message, duping every string and the
    /// tool_calls slice into the passed allocator (R1: caller's arena owns
    /// the result; `ChatMessage.deinit` is a no-op). The accumulator is NOT
    /// consumed: its buffers stay owned by whichever allocator fed it and
    /// are freed by `deinit` with that same allocator.
    pub fn finish(self: *AssistantAcc, a: Allocator) Allocator.Error!ChatMessage {
        // ids must be unique within the turn: servers that omit them get
        // `al_`-prefixed synthesized ids, and explicit duplicates (which
        // strict servers would reject on echo) get suffixed. the dedupe
        // pass covers both, so history stays self-consistent either way.
        var synths: std.StringHashMapUnmanaged(usize) = .empty;
        defer {
            var kit = synths.keyIterator();
            while (kit.next()) |k| a.free(k.*);
            synths.deinit(a);
        }
        var used: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = used.keyIterator();
            while (kit.next()) |k| a.free(k.*);
            used.deinit(a);
        }

        var calls: std.ArrayList(ToolCall) = .empty;
        errdefer {
            for (calls.items) |*tc| tc.deinit(a);
            calls.deinit(a);
        }

        for (self.calls.items) |*c| {
            if (c.name.len == 0) continue; // filter(|(_, n, _)| !n.is_empty())
            var id: []const u8 = c.id;
            if (id.len == 0) {
                // the map owns its key
                const base = try a.print("al_{s}", .{c.name});
                const gop = try synths.getOrPut(a, base);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try a.dupe(u8, base);
                    gop.value_ptr.* = 0;
                }
                a.free(base);
                gop.value_ptr.* += 1;
                const count = gop.value_ptr.*;
                id = if (count == 1)
                    try a.print("al_{s}", .{c.name})
                else
                    try a.print("al_{s}_{d}", .{ c.name, count });
            }
            // Unique against every id already handed out, not just against
            // the raw ids seen so far: suffixing `c1` to `c1~2` collided
            // with a server that had itself sent `c1~2`.
            var unique: []u8 = try a.dupe(u8, id);
            a.free(id);
            var n: usize = 1;
            while (true) {
                const gop = try used.getOrPut(a, unique);
                if (!gop.found_existing) {
                    // the map owns its key: `unique` moves into the ToolCall
                    gop.key_ptr.* = try a.dupe(u8, unique);
                    break;
                }
                n += 1;
                const next = try a.print("{s}~{d}", .{ unique, n });
                a.free(unique);
                unique = next;
            }
            try calls.append(a, .{
                .id = unique,
                .kind = try a.dupe(u8, "function"),
                .function = .{
                    // deep copy out of the accumulator's buffers
                    .name = try a.dupe(u8, c.name),
                    .arguments = try a.dupe(u8, c.arguments),
                },
            });
        }

        var content: ?[]const u8 = null;
        if (self.content.items.len == 0) {
            // an empty refusal is a wall, not a turn: say so in history
            // instead of banking a blank assistant message
            if (self.refused and calls.items.len == 0) {
                content = try a.dupe(u8, "[content filtered by server policy — rephrase and retry]");
            }
        } else {
            content = try a.dupe(u8, self.content.items);
        }
        var m = ChatMessage.assistant(
            content,
            if (calls.items.len == 0) null else try calls.toOwnedSlice(a),
        );
        m.truncated = self.truncated;
        m.reasoning = try a.dupe(u8, self.reasoning.items);
        return m;
    }
};

/// Feed one complete SSE line to the accumulator. Returns true on [DONE].
/// Parse errors are counted on `acc.dropped` and the line is skipped.
pub fn feedLine(a: Allocator, line: []const u8, acc: *AssistantAcc) Allocator.Error!bool {
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    const rest = std.mem.trimStart(u8, trimmed, " \t");
    if (!std.mem.startsWith(u8, rest, "data:")) return false;
    var payload = rest["data:".len..];
    payload = std.mem.trim(u8, payload, " \t");
    if (std.mem.eql(u8, payload, "[DONE]")) return true;
    // parseFromSlice hands back a Parsed(Value) whose arena owns the whole
    // tree; free it once the chunk is extracted. (Leaky parse into the
    // caller's allocator would strand every string in the stream buffer.)
    // round-7: an OutOfMemory is NOT a malformed chunk — counting it as
    // dropped silently shortened the assistant reply mid-turn; it
    // propagates instead.
    var parsed = std.json.parseFromSlice(std.json.Value, a, payload, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            acc.dropped += 1;
            return false;
        },
    };
    defer parsed.deinit();
    const value = parsed.value;
    const chunk = parseChunk(a, value) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            acc.dropped += 1;
            return false;
        },
    };
    defer freeChunk(a, chunk);
    try acc.apply(a, chunk);
    return false;
}

/// Fuse-aware drain for the mid-stream repetition cut (/// drain_lines_fuse): complete lines only — an unterminated line can still
/// grow into `[DONE]` (feedLine treats any `data:`-prefixed line as a
/// candidate), so it is returned for the caller to hold and re-drain on the
/// next chunk, never fed early.
pub fn drainLinesFused(
    a: Allocator,
    buf: *std.ArrayList(u8),
    acc: *AssistantAcc,
    fresh: *std.ArrayList(u8),
) Allocator.Error!bool {
    var done = false;
    while (std.mem.indexOfScalar(u8, buf.items, '\n')) |pos| {
        const line = buf.items[0 .. pos + 1];
        const line_copy = try a.dupe(u8, line);
        defer a.free(line_copy);
        buf.replaceRange(a, 0, pos + 1, &.{}) catch unreachable;
        const trimmed = std.mem.trimEnd(u8, line_copy, " \t\r\n");
        if (try feedLine(a, trimmed, acc)) {
            done = true;
            break;
        }
    }
    if (!done and buf.items.len > 0) {
        try fresh.appendSlice(a, buf.items);
        buf.clearRetainingCapacity();
    }
    return done;
}

test "the fuse drain holds a partial line until it completes" {
    // the held-partial contract (the_fuse_drain_holds...): a line
    // that spans chunks comes back whole when the caller re-injects the
    // held bytes ahead of the next chunk. A long tool-call line (a 30 KB
    // arguments string) lives or dies by exactly this — the wire half of
    // the client-level split-chunk regression.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(a);
    var k: usize = 0;
    while (k < 3000) : (k += 1) try content.append(a, 'y');
    const args2 = try a.print("{{\"path\":\"out.md\",\"content\":\"{s}\"}}", .{content.items});
    const line = try a.print(
        "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"c1\",\"function\":{{\"name\":\"pw\",\"arguments\":{s}}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}",
        .{args2},
    );
    const mid = line.len / 2;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    var fresh: std.ArrayList(u8) = .empty;
    defer fresh.deinit(a);
    // chunk 1: first half, no newline yet
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try buf.appendSlice(a, line[0..mid]);
    try std.testing.expect(!try drainLinesFused(a, &buf, &acc, &fresh));
    try std.testing.expectEqualStrings(line[0..mid], fresh.items);
    try std.testing.expectEqual(@as(usize, 0), buf.items.len);
    // chunk 2: the caller re-injects the held head, then the tail
    var buf2: std.ArrayList(u8) = .empty;
    defer buf2.deinit(a);
    try buf2.appendSlice(a, fresh.items);
    try buf2.appendSlice(a, line[mid..]);
    try buf2.appendSlice(a, "\n\ndata: [DONE]\n\n");
    try std.testing.expect(try drainLinesFused(a, &buf2, &acc, &fresh));
    var m = try acc.finish(a);
    defer m.deinit(a);
    const calls = m.tool_calls orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("pw", calls[0].function.name);
    try std.testing.expectEqualStrings("c1", calls[0].id);
}

/// Drain complete '\n'-terminated lines from a byte buffer into the
/// accumulator. Partial trailing lines stay in the buffer. Returns true on
/// [DONE].
pub fn drainLines(a: Allocator, buf: *std.ArrayList(u8), acc: *AssistantAcc) Allocator.Error!bool {
    var done = false;
    while (std.mem.indexOfScalar(u8, buf.items, '\n')) |pos| {
        const line = buf.items[0 .. pos + 1];
        const line_copy = try a.dupe(u8, line);
        defer a.free(line_copy);
        buf.replaceRange(a, 0, pos + 1, &.{}) catch unreachable;
        const trimmed = std.mem.trimEnd(u8, line_copy, " \t\r\n");
        if (try feedLine(a, trimmed, acc)) {
            // `[DONE]` ends the stream. Anything after it in the same chunk
            // is not part of this response and must not be banked.
            done = true;
            break;
        }
    }
    return done;
}

/// Parse one SSE data payload into a `Chunk`. All strings are duped with
/// `a`; free the chunk with `freeChunk`. A non-object payload surfaces as
/// `error.BadShape` and counts as a dropped line upstream.
fn parseChunk(a: Allocator, v: std.json.Value) (Allocator.Error || error{BadShape})!Chunk {
    if (v != .object) return error.BadShape;
    const o = v.object;
    var c = Chunk{};
    if (o.get("usage")) |u| {
        if (u == .object) c.usage = try parseUsage(u);
    }
    if (o.get("choices")) |chs| {
        if (chs == .array) {
            const out = try a.alloc(Choice, chs.array.items.len);
            errdefer a.free(out);
            var n: usize = 0;
            for (chs.array.items) |ch_v| {
                if (ch_v != .object) continue;
                const co = ch_v.object;
                var ch = Choice{};
                if (co.get("finish_reason")) |fr| {
                    if (fr == .string) ch.finish_reason = try a.dupe(u8, fr.string);
                }
                if (co.get("delta")) |d| {
                    if (d == .object) ch.delta = try parseDelta(a, d);
                }
                out[n] = ch;
                n += 1;
            }
            if (n == 0) a.free(out) else c.choices = out[0..n];
        }
    }
    return c;
}

fn parseDelta(a: Allocator, v: std.json.Value) Allocator.Error!Delta {
    const o = v.object;
    var d = Delta{};
    if (o.get("content")) |c| {
        if (c == .string) d.content = try a.dupe(u8, c.string);
    }
    if (o.get("reasoning_content")) |c| {
        if (c == .string) d.reasoning_content = try a.dupe(u8, c.string);
    }
    if (o.get("tool_calls")) |tcs| {
        if (tcs == .array) {
            const out = try a.alloc(DeltaToolCall, tcs.array.items.len);
            errdefer a.free(out);
            var n: usize = 0;
            for (tcs.array.items) |tc_v| {
                if (tc_v != .object) continue;
                const to = tc_v.object;
                var tc = DeltaToolCall{};
                if (to.get("index")) |ix| {
                    if (ix == .integer) tc.index = toolIndexOf(ix.integer);
                }
                if (to.get("id")) |idv| {
                    if (idv == .string) tc.id = try a.dupe(u8, idv.string);
                }
                if (to.get("function")) |f| {
                    if (f == .object) {
                        const fo = f.object;
                        var dfn = DeltaToolFn{};
                        if (fo.get("name")) |nv| {
                            if (nv == .string) dfn.name = try a.dupe(u8, nv.string);
                        }
                        if (fo.get("arguments")) |av| {
                            if (av == .string) dfn.arguments = try a.dupe(u8, av.string);
                        }
                        tc.function = dfn;
                    }
                }
                out[n] = tc;
                n += 1;
            }
            if (n == 0) a.free(out) else d.tool_calls = out[0..n];
        }
    }
    return d;
}

fn parseUsage(v: std.json.Value) Allocator.Error!Usage {
    const o = v.object;
    var u = Usage{};
    if (o.get("prompt_tokens")) |t| {
        if (t == .integer) if (nonNegU64(t.integer)) |n| {
            u.prompt_tokens = n;
        };
    }
    if (o.get("completion_tokens")) |t| {
        if (t == .integer) if (nonNegU64(t.integer)) |n| {
            u.completion_tokens = n;
        };
    }
    if (o.get("total_tokens")) |t| {
        if (t == .integer) u.total_tokens = nonNegU64(t.integer);
    }
    if (o.get("prompt_cache_hit_tokens")) |t| {
        if (t == .integer) u.prompt_cache_hit_tokens = nonNegU64(t.integer);
    }
    if (o.get("time_to_first_token")) |t| {
        if (t == .float) u.time_to_first_token = t.float;
        if (t == .integer) u.time_to_first_token = @floatFromInt(t.integer);
    }
    if (o.get("prompt_tokens_details")) |t| {
        if (t == .object) {
            var pd = PromptDetails{};
            if (t.object.get("cached_tokens")) |ct| {
                if (ct == .integer) pd.cached_tokens = nonNegU64(ct.integer);
            }
            u.prompt_tokens_details = pd;
        }
    }
    if (o.get("completion_tokens_details")) |t| {
        if (t == .object) {
            var cd = CompletionDetails{};
            if (t.object.get("reasoning_tokens")) |rt| {
                if (rt == .integer) cd.reasoning_tokens = nonNegU64(rt.integer);
            }
            u.completion_tokens_details = cd;
        }
    }
    return u;
}

fn freeChunk(a: Allocator, c: Chunk) void {
    for (c.choices) |ch| {
        if (ch.finish_reason) |fr| a.free(fr);
        if (ch.delta) |d| {
            if (d.content) |s| a.free(s);
            if (d.reasoning_content) |s| a.free(s);
            if (d.tool_calls) |tcs| {
                for (tcs) |tc| {
                    if (tc.id) |s| a.free(s);
                    if (tc.function) |f| {
                        if (f.name) |s| a.free(s);
                        if (f.arguments) |s| a.free(s);
                    }
                }
                a.free(tcs);
            }
        }
    }
    if (c.choices.len > 0) a.free(c.choices);
}

// tests

const testing = std.testing;

test "accumulates split tool call" {
    const a = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var acc = AssistantAcc{};
    defer acc.deinit(aa);
    const l1 = "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"O\"}}]}";
    const l2 = "data: {\"choices\":[{\"delta\":{\"content\":\"K\"}}]}";
    const l3 = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"comm\"}}]}}]}";
    const l4 = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"and\\\":\\\"ls\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}";
    const l5 = "data: [DONE]";
    var buf: std.ArrayList(u8) = .empty;
    // buf is arena-backed (aa below); arena.deinit frees it — never `a`.
    for ([_][]const u8{ l1, l2, l3, l4, l5 }) |l| {
        try buf.appendSlice(aa, l);
        try buf.append(aa, '\n');
    }
    const done = try drainLines(aa, &buf, &acc);
    try testing.expect(done);
    try testing.expectEqual(@as(usize, 0), buf.items.len);
    // finish(aa) dupes into the arena: the arena owns m, no deinit
    const m = try acc.finish(aa);
    try testing.expectEqualStrings("OK", m.content.?);
    const calls = m.tool_calls.?;
    try testing.expectEqual(@as(usize, 1), calls.len);
    try testing.expectEqualStrings("shell", calls[0].function.name);
    try testing.expectEqualStrings("{\"command\":\"ls\"}", calls[0].function.arguments);
}

test "frames after done are not banked" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try buf.appendSlice(a, "data: {\"choices\":[{\"delta\":{\"content\":\"real\"}}]}\n" ++
        "data: [DONE]\n" ++
        "data: {\"choices\":[{\"delta\":{\"content\":\" STRAY\"}}]}\n");
    try testing.expect(try drainLines(a, &buf, &acc));
    try testing.expectEqualStrings("real", acc.content.items);
}

test "partial line is buffered" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    const full = "data: {\"choices\":[{\"delta\":{\"content\":\"AB\"}}]}";
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try buf.appendSlice(a, full[0..15]);
    try testing.expect(!try drainLines(a, &buf, &acc));
    try buf.appendSlice(a, full[15..]);
    try buf.append(a, '\n');
    try testing.expect(!try drainLines(a, &buf, &acc));
    try testing.expectEqualStrings("AB", acc.content.items);
}

test "message roundtrips" {
    const a = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const calls = try a.alloc(ToolCall, 1);
    defer a.free(calls);
    calls[0] = .{ .id = "c1", .function = .{ .name = "x", .arguments = "{}" } };
    const m = ChatMessage.assistant(null, calls);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try std.json.Stringify.value(m, .{}, &out.writer);
    const j = out.writer.buffered();
    try testing.expect(std.mem.indexOf(u8, j, "\"tool_calls\"") != null);
    try testing.expect(std.mem.indexOf(u8, j, "tool_call_id") == null);
    var scratch: std.heap.ArenaAllocator = .init(a);
    defer scratch.deinit();
    var back = try ChatMessage.fromJson(aa, try parseValue(scratch.allocator(), j));
    defer back.deinit(aa);
    try testing.expectEqual(@as(usize, 1), back.tool_calls.?.len);
}

test "feedLine propagates an OOM instead of counting it as a drop (round-7)" {
    // red state: every parseFromSlice error — OutOfMemory included —
    // bumped acc.dropped and returned false, so an allocation failure
    // mid-stream silently shortened the assistant reply instead of
    // failing the turn.
    const a = testing.allocator;
    var k: usize = 1;
    while (k <= 12) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = k });
        var acc = AssistantAcc{};
        defer acc.deinit(a);
        const line = try a.print("data: {{\"choices\":[{{\"delta\":{{\"content\":\"hi {d}\"}}}}]}}", .{k});
        defer a.free(line);
        const r = feedLine(fail.allocator(), line, &acc);
        if (r) |_| {
            // past the failing index the chunk parses clean
            try testing.expectEqual(@as(usize, 0), acc.dropped);
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            // the failure is NOT accounted as a dropped malformed chunk
            try testing.expectEqual(@as(usize, 0), acc.dropped);
        }
    }
}

test "synthesized call ids are unique" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}},{\"index\":1,\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}},{\"index\":2,\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]}}]}", &acc));
    // finish results are arena-owned (R1): scope them inside an arena
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    const calls = m.tool_calls.?;
    try testing.expectEqualStrings("al_shell", calls[0].id);
    try testing.expectEqualStrings("al_shell_2", calls[1].id);
    try testing.expectEqualStrings("al_read_file", calls[2].id);
}

test "duplicate explicit ids are suffixed" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}},{\"index\":1,\"id\":\"c1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}}]}}]}", &acc));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    const calls = m.tool_calls.?;
    try testing.expectEqualStrings("c1", calls[0].id);
    try testing.expectEqualStrings("c1~2", calls[1].id);
}

test "a suffixed id never collides with a server id" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"a\",\"arguments\":\"{}\"}},{\"index\":1,\"id\":\"c1\",\"function\":{\"name\":\"a\",\"arguments\":\"{}\"}},{\"index\":2,\"id\":\"c1~2\",\"function\":{\"name\":\"a\",\"arguments\":\"{}\"}}]}}]}", &acc));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    const calls = m.tool_calls.?;
    try testing.expectEqualStrings("c1", calls[0].id);
    try testing.expectEqualStrings("c1~2", calls[1].id);
    try testing.expectEqualStrings("c1~2~2", calls[2].id);
}

test "content filter becomes a marker not a blank" {
    const a = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var acc = AssistantAcc{};
    defer acc.deinit(aa);
    try testing.expect(!try feedLine(aa, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"content_filter\"}]}", &acc));
    var m = try acc.finish(aa);
    defer m.deinit(aa);
    try testing.expect(!m.truncated); // refusals must never auto-continue
    try testing.expectEqualStrings("[content filtered by server policy — rephrase and retry]", m.content.?);
}

test "usage merges across frames" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":10}}", &acc));
    try testing.expect(!try feedLine(a, "data: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":25}}", &acc));
    const u = acc.usage.?;
    try testing.expectEqual(@as(u64, 35), u.completion_tokens);
    try testing.expectEqual(@as(u64, 100), u.prompt_tokens);
}

test "malformed lines are counted" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {not json", &acc));
    try testing.expect(!try feedLine(a, ": keep-alive", &acc));
    try testing.expectEqual(@as(u64, 1), acc.dropped);
}

test "tool call without index keeps the whole chunk" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    // content, reasoning AND an indexless tool call in one frame
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"content\":\"keep me\",\"reasoning_content\":\"think\",\"tool_calls\":[{\"id\":\"c1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]}}]}", &acc));
    try testing.expectEqual(@as(u64, 0), acc.dropped); // the frame must not count as malformed
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    try testing.expectEqualStrings("keep me", m.content.?);
    try testing.expectEqualStrings("think", m.reasoning);
    const calls = m.tool_calls.?;
    try testing.expectEqual(@as(usize, 1), calls.len);
    try testing.expectEqualStrings("read_file", calls[0].function.name);
}

test "indexless tool calls append rather than overwrite" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"c1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]}}]}", &acc));
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"c2\",\"function\":{\"name\":\"grep\",\"arguments\":\"{}\"}}]}}]}", &acc));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const m = try acc.finish(aa);
    const calls = m.tool_calls.?;
    try testing.expectEqualStrings("read_file", calls[0].function.name);
    try testing.expectEqualStrings("grep", calls[1].function.name);

    // an explicit index still routes by index, not by arrival order
    var acc2 = AssistantAcc{};
    defer acc2.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"b\",\"function\":{\"name\":\"grep\",\"arguments\":\"{}\"}}]}}]}", &acc2));
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]}}]}", &acc2));
    const m2 = try acc2.finish(aa);
    try testing.expectEqualStrings("read_file", m2.tool_calls.?[0].function.name);
    try testing.expectEqualStrings("grep", m2.tool_calls.?[1].function.name);
}

test "reasoning accumulates and stays off wire" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a); // acc buffers are testing.allocator-owned here
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"th\"}}]}", &acc));
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"ought\",\"content\":\"hi\"},\"finish_reason\":\"length\"}]}", &acc));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    try testing.expectEqualStrings("thought", m.reasoning);
    try testing.expect(m.truncated);
    try testing.expectEqualStrings("hi", m.content.?);
    // no end-marker text anymore: recovery lives in the agent loop
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try std.json.Stringify.value(m, .{}, &out.writer);
    const j = out.writer.buffered();
    try testing.expect(std.mem.indexOf(u8, j, "token limit") == null);
    try testing.expect(std.mem.indexOf(u8, j, "continue") == null);
    try testing.expect(std.mem.indexOf(u8, j, "reasoning") == null);
    try testing.expect(std.mem.indexOf(u8, j, "truncated") == null);
}

test "head_str never splits utf8" {
    try testing.expectEqualStrings("hello", headStr("hello", 400));
    try testing.expectEqualStrings("hel", headStr("hello", 3));
    // 2-byte chars: backs off to the boundary instead of panicking
    try testing.expectEqualStrings("é", headStr("éèabc", 3));
    try testing.expectEqualStrings("éè", headStr("éèabc", 4));
}

test "usage parses total_tokens and reasoning_tokens" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":40,\"total_tokens\":140,\"completion_tokens_details\":{\"reasoning_tokens\":30}}}", &acc));
    const u = acc.usage.?;
    try testing.expectEqual(@as(u64, 100), u.prompt_tokens);
    try testing.expectEqual(@as(u64, 40), u.completion_tokens);
    try testing.expectEqual(@as(u64, 140), u.total_tokens.?);
    try testing.expectEqual(@as(u64, 30), u.reasoning());
}

test "usage without thinking or total reads zero" {
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}", &acc));
    const u = acc.usage.?;
    try testing.expectEqual(@as(u64, 0), u.reasoning());
    try testing.expect(u.total_tokens == null);
}

test "time to first token rides out of one usage frame" {
    // a server may report time-to-first-token in the usage block; it is
    // kept as a float when present and absent otherwise
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"time_to_first_token\":0.25}}", &acc));
    try testing.expectEqual(@as(?f64, 0.25), acc.usage.?.time_to_first_token);
}

test "negative usage counters are dropped, never trapped" {
    // red state: a negative token count from the server hit a bare
    // `@intCast` into u64 and aborted the whole run with "integer does not
    // fit in destination type". A bad counter is left at its default.
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"usage\":{\"prompt_tokens\":-1,\"completion_tokens\":-5,\"total_tokens\":-3,\"prompt_cache_hit_tokens\":-9,\"prompt_tokens_details\":{\"cached_tokens\":-2},\"completion_tokens_details\":{\"reasoning_tokens\":-4}}}", &acc));
    const u = acc.usage.?;
    try testing.expectEqual(@as(u64, 0), u.prompt_tokens);
    try testing.expectEqual(@as(u64, 0), u.completion_tokens);
    try testing.expect(u.total_tokens == null);
    try testing.expect(u.prompt_cache_hit_tokens == null);
    try testing.expect(u.prompt_tokens_details.?.cached_tokens == null);
    try testing.expect(u.completion_tokens_details.?.reasoning_tokens == null);
}

test "negative tool index does not trap and appends" {
    // red state: a negative tool-call index hit a bare `@intCast` into usize.
    // Now it is treated as absent, which appends in arrival order.
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":-1,\"id\":\"c1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}}]}}]}", &acc));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    const calls = m.tool_calls orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 1), calls.len);
    try testing.expectEqualStrings("shell", calls[0].function.name);
}

test "a huge tool index is clamped and cannot amplify allocation" {
    // a routing proxy spelling index=10_000_000 would otherwise grow
    // AssistantAcc.calls to 10M empty entries; the index is capped.
    const a = testing.allocator;
    var acc = AssistantAcc{};
    defer acc.deinit(a);
    try testing.expect(!try feedLine(a, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":10000000,\"id\":\"c1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}}]}}]}", &acc));
    try testing.expect(acc.calls.items.len <= tool_index_max + 1);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const m = try acc.finish(arena.allocator());
    const calls = m.tool_calls orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 1), calls.len);
    try testing.expectEqualStrings("shell", calls[0].function.name);
}

test "totals sum reasoning and total across calls" {
    const one = Usage{ .prompt_tokens = 100, .completion_tokens = 40, .total_tokens = 140, .completion_tokens_details = .{ .reasoning_tokens = 30 } };
    const two = Usage{ .prompt_tokens = 50, .completion_tokens = 10, .total_tokens = 60, .completion_tokens_details = .{ .reasoning_tokens = 8 } };
    var t = Totals{};
    t.add(one);
    t.add(two);
    try testing.expectEqual(@as(u64, 38), t.reasoning_out);
    try testing.expectEqual(@as(u64, 200), t.total_tokens);
    // answer tokens = all out minus thinking
    try testing.expectEqual(@as(u64, 12), t.answerOut());
}

test "totals accumulate both cache shapes" {
    const flat = Usage{ .prompt_tokens = 1000, .completion_tokens = 50, .prompt_cache_hit_tokens = 800 };
    const nested = Usage{ .prompt_tokens = 500, .completion_tokens = 20, .prompt_tokens_details = .{ .cached_tokens = 300 } };
    var t = Totals{};
    t.add(flat);
    t.add(nested);
    try testing.expectEqual(@as(u64, 2), t.calls);
    try testing.expectEqual(@as(u64, 400), t.uncached_in);
    try testing.expectEqual(@as(u64, 1100), t.cached_in);
    try testing.expectEqual(@as(u64, 70), t.out);
}

fn parseValue(a: Allocator, text: []const u8) std.json.ParseError(std.json.Scanner)!std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, a, text, .{});
}
