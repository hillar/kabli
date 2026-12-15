//! blurb: Fit-bound arithmetic and the prompt budget.
//! compact.zig — fit-bound arithmetic, zone
//! scans, outcome ledger types, and prompt constants.
//! Geometry seam: the window and token caps come off
//! Config; the Zig Config (config.zig) carries them as top-level scalars, so
//! the fold math takes them through a small `Fit` value built by the caller.
//! Tuning fields are the compiled `config.Tuning`.

const std = @import("std");
const wire = @import("wire.zig");
const config = @import("config.zig");
const Allocator = std.mem.Allocator;

const ChatMessage = wire.ChatMessage;

// ── machine ledger ─────────────────────────────────────────────────────────
// ledger_section, push_counted, ledger_entry.
// Geometry seam: tool-call arguments are read as raw JSON text; a tiny
// scanner pulls the one string field each of the three fixed shapes
// carries ({"path":…}, {"patch":…}, {"command":…}) — no JSON dependency.

/// Marker the tools module writes before a spill-file pointer inside a tool
/// result: "[full output kept at <path> — <n> bytes; grep it for
/// specifics]". The ledger scans tool-role messages for it. Kept in sync
/// with engine.zig's spill formatting (SPILL_MARK).
pub const SPILL_MARK = "[full output kept at ";

/// Opener of a folded summary message.
pub const SUMMARY_MARK = "[context summary";

/// Separator between the spill path and the byte count inside the marker.
const SPILL_SEP = " — ";

/// Per-section entry cap and the per-entry byte cut (MAX_ENTRIES
/// and ledger_entry's 80).
const MAX_ENTRIES: usize = 8;
const ENTRY_MAX_BYTES: usize = 80;

/// One counted ledger item: the sanitized text plus how many times it was
/// seen. Dedup happens in push_counted.
pub const Counted = struct {
    text: []const u8,
    count: u32 = 1,
};

/// A fixed-capacity counted list (files / commands / spills). Text is a
/// slice of the caller's message strings — no allocation, so no teardown.
pub const CountedList = struct {
    items: [MAX_ENTRIES]Counted = undefined,
    len: usize = 0,
    /// Total pushes seen (dedup bumps included) — the ledger kept an
    /// unbounded Vec and displayed "+N more" from its true length; the
    /// capped storage needs this to compute the same tail.
    total: usize = 0,

    pub fn slice(self: *const CountedList) []const Counted {
        return self.items[0..self.len];
    }
};

/// Control characters out (arguments are model-written strings that reach a
/// `user`-role message as one line), then a char-boundary-safe 80-byte cut,
/// then whitespace trim. Allocates the flat
/// copy in the caller's (scratch) arena.
pub fn ledger_entry(a: std.mem.Allocator, s: []const u8) std.mem.Allocator.Error![]const u8 {
    var flat: std.ArrayList(u8) = .empty;
    errdefer flat.deinit(a);
    for (s) |c| try flat.append(a, if (c < 0x20 or c == 0x7f) ' ' else c);
    var e: usize = @min(ENTRY_MAX_BYTES, flat.items.len);
    while (e > 0 and !std.unicode.utf8ValidateSlice(flat.items[0..e])) e -= 1;
    var start: usize = 0;
    var end = e;
    while (start < end and flat.items[start] <= ' ') start += 1;
    while (end > start and flat.items[end - 1] <= ' ') end -= 1;
    return flat.items[start..end];
}

/// Dedup-and-count push: empty strings dropped, an existing equal text
/// bumps its count, otherwise a new slot (capacity-capped at MAX_ENTRIES).
pub fn push_counted(v: *CountedList, s: []const u8) void {
    if (s.len == 0) return;
    v.total += 1;
    for (v.items[0..v.len]) |*it| {
        if (std.mem.eql(u8, it.text, s)) {
            it.count += 1;
            return;
        }
    }
    if (v.len < MAX_ENTRIES) {
        v.items[v.len] = .{ .text = s };
        v.len += 1;
    }
}

/// Pull a string field out of a flat JSON object body: finds `"key"` then
/// the following `:"..."` value. Handles \" \\ \/ escapes; \uXXXX passes
/// through as raw bytes (these paths are used as raw text). Returns null
/// when the key is absent or the value is not a string.
fn json_string_field(args: []const u8, key: []const u8) ?[]const u8 {
    var needle_buf: [64]u8 = undefined;
    if (key.len + 4 > needle_buf.len) return null;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{key}) catch return null;
    const kpos = std.mem.indexOf(u8, args, needle) orelse return null;
    var i = kpos + needle.len;
    while (i < args.len and (args[i] == ' ' or args[i] == ':')) i += 1;
    if (i >= args.len or args[i] != '"') return null;
    i += 1;
    const vstart = i;
    while (i < args.len) : (i += 1) {
        if (args[i] == '\\') {
            i += 1; // skip the escaped char
            continue;
        }
        if (args[i] == '"') return args[vstart..i];
    }
    return null;
}

/// Decode JSON string escapes into an allocated buffer: \n \t \r \b \f
/// \" \\ \/ verbatim; \uXXXX becomes the UTF-8 replacement char (exact
/// \u decoding is out of scope for ledger paths — honest gap). A JSON
/// parser would get this for free; here the scanner passes it through.
fn decode_json_string(a: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        if (raw[i] != '\\') {
            try out.append(a, raw[i]);
            continue;
        }
        i += 1;
        if (i >= raw.len) break;
        switch (raw[i]) {
            'n' => try out.append(a, '\n'),
            't' => try out.append(a, '\t'),
            'r' => try out.append(a, '\r'),
            'b' => try out.append(a, 0x08),
            'f' => try out.append(a, 0x0c),
            '"', '\\', '/' => try out.append(a, raw[i]),
            'u' => {
                try out.appendSlice(a, "\xef\xbf\xbd");
                i += 4;
                if (i >= raw.len) break;
            },
            else => try out.append(a, raw[i]),
        }
    }
    return out.toOwnedSlice(a);
}

/// What the machine ledger guarantees a fold summary keeps: file paths the
/// fold range wrote to, shell commands it ran, and spill files it produced.
/// The summarizer is prose and can drop a path; this list is extracted from
/// the tool calls themselves and cannot forget what it saw.
/// Returns an allocated section string like
/// "\n[machine ledger · files: a.zig, b.zig ×2 · commands: make build]"
/// or null when the fold range holds nothing ledger-worthy.
pub fn ledger_section(
    a: std.mem.Allocator,
    old: []const ChatMessage,
) std.mem.Allocator.Error!?[]const u8 {
    // Decoded argument strings live in a scratch arena; only the returned
    // section is allocated from `a`.
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();
    var files = CountedList{};
    var cmds = CountedList{};
    var spills = CountedList{};
    for (old) |m| {
        if (m.tool_calls) |cs| {
            for (cs) |c| {
                const args = c.function.arguments;
                if (std.mem.eql(u8, c.function.name, "write_file")) {
                    if (json_string_field(args, "path")) |raw| {
                        const p = try decode_json_string(sa, raw);
                        push_counted(&files, try ledger_entry(sa, p));
                    }
                } else if (std.mem.eql(u8, c.function.name, "apply_patch")) {
                    if (json_string_field(args, "patch")) |raw| {
                        const patch = try decode_json_string(sa, raw);
                        var it = std.mem.splitScalar(u8, patch, '\n');
                        while (it.next()) |line| {
                            inline for ([_][]const u8{
                                "*** Add File: ",
                                "*** Update File: ",
                                "*** Delete File: ",
                            }) |op| {
                                if (std.mem.startsWith(u8, line, op)) {
                                    push_counted(&files, try ledger_entry(sa, line[op.len..]));
                                }
                            }
                        }
                    }
                } else if (std.mem.eql(u8, c.function.name, "shell")) {
                    if (json_string_field(args, "command")) |raw| {
                        const cmd = try decode_json_string(sa, raw);
                        push_counted(&cmds, try ledger_entry(sa, cmd));
                    }
                }
            }
        }
        if (std.mem.eql(u8, m.role, "tool")) {
            if (m.content) |content| {
                var it = std.mem.splitSequence(u8, content, SPILL_MARK);
                _ = it.next(); // skip the part before the first marker
                while (it.next()) |seg| {
                    if (std.mem.indexOf(u8, seg, SPILL_SEP)) |end| {
                        push_counted(&spills, try ledger_entry(sa, seg[0..end]));
                    }
                }
            }
        }
    }
    if (files.len == 0 and cmds.len == 0 and spills.len == 0) {
        return null;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, "\n[machine ledger");
    try part(a, &out, "files", &files);
    try part(a, &out, "commands", &cmds);
    try part(a, &out, "spill files", &spills);
    try out.append(a, ']');
    return try out.toOwnedSlice(a);
}

/// One " · label: item, item ×2" section; an empty list is skipped. Over
/// MAX_ENTRIES a "+N more" tail is appended.
fn part(
    a: std.mem.Allocator,
    out: *std.ArrayList(u8),
    label: []const u8,
    v: *const CountedList,
) std.mem.Allocator.Error!void {
    if (v.len == 0) return;
    try out.appendSlice(a, " \xc2\xb7 ");
    try out.appendSlice(a, label);
    try out.appendSlice(a, ": ");
    for (v.items[0..v.len], 0..) |it, i| {
        if (i > 0) try out.appendSlice(a, ", ");
        try out.appendSlice(a, it.text);
        if (it.count > 1) {
            var nbuf: [16]u8 = undefined;
            const ns = std.fmt.bufPrint(&nbuf, " \xc3\x97{d}", .{it.count}) catch unreachable;
            try out.appendSlice(a, ns);
        }
    }
    if (v.total > MAX_ENTRIES) {
        var nbuf: [16]u8 = undefined;
        const ns = std.fmt.bufPrint(&nbuf, ", +{d} more", .{v.total - MAX_ENTRIES}) catch unreachable;
        try out.appendSlice(a, ns);
    }
}

// ── ledger tests (─────────────────────────────────────

/// Test helper `asst_calls`: an assistant message carrying tool calls.
fn asst_calls(calls: []const wire.ToolCall) ChatMessage {
    return ChatMessage.assistant("", @constCast(calls));
}

test "the machine ledger names files commands and spill files" {
    const a = std.testing.allocator;
    const old = [_]ChatMessage{
        asst_calls(&[_]wire.ToolCall{
            .{ .id = "c0", .function = .{ .name = "write_file", .arguments = "{\"path\":\"src/a.rs\",\"content\":\"x\"}" } },
            .{ .id = "c1", .function = .{ .name = "apply_patch", .arguments = "{\"patch\":\"*** Begin Patch\\n*** Add File: new.md\\n+hi\\n*** Update File: src/a.rs\\n@@\\n*** End Patch\\n\"}" } },
            .{ .id = "c2", .function = .{ .name = "shell", .arguments = "{\"command\":\"cargo test --locked\"}" } },
            .{ .id = "c3", .function = .{ .name = "shell", .arguments = "{\"command\":\"cargo test --locked\"}" } },
            .{ .id = "c4", .function = .{ .name = "shell", .arguments = "{\"command\":\"git status\"}" } },
        }),
        ChatMessage.toolResult("c2", "out\n" ++ SPILL_MARK ++ " spill/spill-1.txt — 12400 bytes; grep it for specifics]"),
    };
    const l = (try ledger_section(a, &old)).?;
    defer a.free(l);
    try std.testing.expect(std.mem.startsWith(u8, l, "\n[machine ledger"));
    // write_file touched src/a.rs, then the patch updated it: counted, not duplicated
    try std.testing.expect(std.mem.indexOf(u8, l, "files: src/a.rs \xc3\x972, new.md") != null);
    try std.testing.expect(std.mem.indexOf(u8, l, "commands: cargo test --locked \xc3\x972, git status") != null);
    try std.testing.expect(std.mem.indexOf(u8, l, "spill files: spill/spill-1.txt") != null);
    // nothing to extract: no ledger at all
    const quiet = [_]ChatMessage{ChatMessage.user("hi")};
    try std.testing.expectEqual(@as(?[]const u8, null), try ledger_section(a, &quiet));
    // shell args without a command key are skipped, not a panic
    const odd = [_]ChatMessage{asst_calls(&[_]wire.ToolCall{
        .{ .id = "c0", .function = .{ .name = "shell", .arguments = "{}" } },
    })};
    try std.testing.expectEqual(@as(?[]const u8, null), try ledger_section(a, &odd));
}

test "ledger entries are sanitized and capped" {
    const a = std.testing.allocator;
    var calls: [12]wire.ToolCall = undefined;
    for (&calls, 0..) |*c, i| {
        c.* = .{ .id = "c", .function = .{
            .name = "write_file",
            .arguments = std.heap.page_allocator.print("{{\"path\":\"f{d}.md\",\"content\":\"x\"}}", .{i}) catch unreachable,
        } };
    }
    defer std.heap.page_allocator.free(calls[0].function.arguments);
    const l = (try ledger_section(a, &[_]ChatMessage{asst_calls(&calls)})).?;
    defer a.free(l);
    try std.testing.expect(std.mem.indexOf(u8, l, "+4 more") != null); // 12 files capped at 8
    try std.testing.expect(std.mem.indexOf(u8, l, "f11.md") == null); // beyond the cap
    // control characters are flattened: the JSON carries real \n and \t
    const weird = [_]ChatMessage{asst_calls(&[_]wire.ToolCall{
        .{ .id = "c0", .function = .{ .name = "shell", .arguments = "{\"command\":\"echo 'a\\nb\\tc'\"}" } },
    })};
    const l2 = (try ledger_section(a, &weird)).?;
    defer a.free(l2);
    const cmds_part = std.mem.indexOf(u8, l2, "commands:").?;
    const tail = l2[cmds_part..];
    try std.testing.expect(std.mem.indexOfScalar(u8, tail, '\n') == null); // control chars flattened
    try std.testing.expect(std.mem.indexOf(u8, tail, "echo 'a b c'") != null);
}

// (estimator + threshold) and (prompt fit)

/// Bytes/4 + 4 per message, tool-call text counted (est_tokens).
pub fn estTokens(msgs: []const wire.ChatMessage) usize {
    var sum: usize = 0;
    for (msgs) |m| {
        var c: usize = if (m.content) |x| x.len else 0;
        if (m.tool_calls) |cs| {
            for (cs) |x| c += x.function.name.len + x.function.arguments.len;
        }
        sum += c / 4 + 4;
    }
    return sum;
}

/// min(pct of window, window − output − headroom), floored — the HARD
/// backstop; saturating math because every input is operator-set.
pub fn compactionThreshold(cfg: config.Config) usize {
    const t = cfg.tuning;
    const w: usize = @intCast(cfg.contextWindowOrDefault());
    const o: usize = @intCast(cfg.maxTokensOrDefault());
    return @max(
        @min(w *| t.compact_pct / 100, (w -| o) -| t.compact_headroom),
        t.compact_floor,
    );
}

pub const PromptFit = union(enum) {
    fits,
    never_compacts: struct { prompt: usize, threshold: usize },
    too_big: struct { request: usize, window: usize },
};

/// a first request that cannot fit is a startup error; a
/// prompt over the (hard) threshold only warns: opening messages are never
/// summarized, so compaction cannot save it either.
pub fn checkPromptFit(
    a: Allocator,
    cfg: config.Config,
    opening: []const wire.ChatMessage,
    prompt: []const u8,
    tools_json: ?std.json.Value,
) !PromptFit {
    const prompt_msgs = [_]wire.ChatMessage{wire.ChatMessage.user(prompt)};
    const prompt_tokens = estTokens(&prompt_msgs);
    var request = estTokens(opening) + prompt_tokens;
    if (tools_json) |tj| {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
        defer aw.deinit();
        var s = std.json.Stringify{ .writer = &aw.writer };
        try s.write(tj);
        try aw.writer.flush();
        request +|= aw.written().len / 4;
    }
    request +|= @intCast(cfg.maxTokensOrDefault());
    const window: usize = @intCast(cfg.contextWindowOrDefault());
    if (request > window) return .{ .too_big = .{ .request = request, .window = window } };
    const threshold = compactionThreshold(cfg);
    if (prompt_tokens > threshold) return .{ .never_compacts = .{ .prompt = prompt_tokens, .threshold = threshold } };
    return .fits;
}

// ── prompt budget ──────────────────────────────────────────────────────────

/// The serialized byte size of the FIXED part of a request — the system
/// message plus the tool definitions, written exactly as the request body
/// writes them (the same custom stringify, the same skip-nulls glue; the
/// constant `tool_choice` is not a tool description and is not counted).
pub fn fixedPromptBytes(
    a: Allocator,
    system_msg: ChatMessage,
    tools_json: ?std.json.Value,
) (Allocator.Error || std.json.Stringify.Error)!usize {
    var n: usize = 0;
    {
        var buf: std.ArrayList(u8) = .empty;
        var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
        defer aw.deinit();
        var s = std.json.Stringify{ .writer = &aw.writer };
        try s.write(&system_msg);
        try aw.writer.flush();
        n +|= aw.written().len;
    }
    if (tools_json) |tj| {
        if (tj == .array and tj.array.items.len > 0) {
            var buf: std.ArrayList(u8) = .empty;
            var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
            defer aw.deinit();
            var s = std.json.Stringify{ .writer = &aw.writer };
            try s.write(tj);
            try aw.writer.flush();
            n +|= aw.written().len;
        }
    }
    return n;
}

pub const PromptBudgetVerdict = union(enum) {
    fits,
    over: struct { fixed: usize, budget: usize },
};

/// prompt_budget — the fixed prompt (system message + tool definitions)
/// must stay under one declared byte budget. The budget counts the
/// serialized bytes of the request as sent, not the size of the source
/// files. The default is a real ceiling (65536): every tool description is
/// paid on every request, so it must earn its tokens.
pub fn checkPromptBudget(
    a: Allocator,
    system_msg: ChatMessage,
    tools_json: ?std.json.Value,
    budget: usize,
) (Allocator.Error || std.json.Stringify.Error)!PromptBudgetVerdict {
    if (budget == 0) return .fits;
    const fixed = try fixedPromptBytes(a, system_msg, tools_json);
    if (fixed > budget) return .{ .over = .{ .fixed = fixed, .budget = budget } };
    return .fits;
}

test "the fixed prompt budget counts the serialized request as sent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sys = ChatMessage.system("you are kabli");
    const tools = try std.json.parseFromSlice(std.json.Value, a, "[{\"type\":\"function\",\"function\":{\"name\":\"shell\"}}]", .{});
    // {"role":"system","content":"you are kabli"} = 43 bytes
    try std.testing.expectEqual(@as(usize, 43), try fixedPromptBytes(a, sys, null));
    // + [{"type":"function","function":{"name":"shell"}}] = 49 bytes
    try std.testing.expectEqual(@as(usize, 92), try fixedPromptBytes(a, sys, tools.value));
    // escaping is counted: a quote in the content costs its backslash
    const q = ChatMessage.system("a\"b");
    const plain = ChatMessage.system("aXb");
    try std.testing.expectEqual(
        (try fixedPromptBytes(a, plain, null)) + 1,
        try fixedPromptBytes(a, q, null),
    );
    // an empty or missing tools value adds nothing
    const empty = try std.json.parseFromSlice(std.json.Value, a, "[]", .{});
    try std.testing.expectEqual(@as(usize, 43), try fixedPromptBytes(a, sys, empty.value));
}

test "a declared prompt budget refuses an over-budget fixed prompt; zero disables" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sys = ChatMessage.system("you are kabli");
    const tools = try std.json.parseFromSlice(std.json.Value, a, "[{\"type\":\"function\",\"function\":{\"name\":\"shell\"}}]", .{});
    try std.testing.expectEqualStrings("fits", @tagName(try checkPromptBudget(a, sys, tools.value, 0)));
    const v = try checkPromptBudget(a, sys, tools.value, 10);
    try std.testing.expectEqualStrings("over", @tagName(v));
    try std.testing.expectEqual(@as(usize, 92), v.over.fixed);
    try std.testing.expectEqual(@as(usize, 10), v.over.budget);
    try std.testing.expectEqualStrings("fits", @tagName(try checkPromptBudget(a, sys, tools.value, 92)));
}

test "m8: checkPromptFit says fits for a small opening and prompt" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    cfg.context_window = 100_000;
    cfg.max_tokens = 1_000;
    const opening = [_]wire.ChatMessage{wire.ChatMessage.system("be brief")};
    const v = try checkPromptFit(a, cfg, &opening, "list the files", null);
    try std.testing.expectEqualStrings("fits", @tagName(v));
}

test "m8: checkPromptFit refuses a first request larger than the window" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    cfg.context_window = 50;
    cfg.max_tokens = 10;
    // real prose: the sample contract's opening from EKI "Väikesed
    // tarbetekstid" (keeleabi.eki.ee, vaikesed_tarbetekstid2.pdf);
    // ~340 bytes ≈ 85 tokens, plus system and prompt tokens over the 50 window
    const excerpt =
        \\Tartu, 6. veebruar 2014.
        \\Tööhõiveministeerium, registrikood 70003156, asukoht Tina 17, 50093 Tartu
        \\(edaspidi: tellija), keda esindab kantsler Ivo Raag, ja Tambet Lepik,
        \\isikukood 37908010274, elukoht Värava 5-3, 80011 Pärnu, arvelduskonto
        \\EE141010010010010011, liitunud pensionikindlustusega (edaspidi: töövõtja),
        \\sõlmivad järgmise lepingu.
    ;
    const opening = [_]wire.ChatMessage{
        wire.ChatMessage.system("Tere"),
        wire.ChatMessage.user(excerpt),
    };
    const v = try checkPromptFit(a, cfg, &opening, "Kinnita leping", null);
    try std.testing.expectEqualStrings("too_big", @tagName(v));
    try std.testing.expect(v.too_big.request > v.too_big.window);
    try std.testing.expectEqual(@as(usize, 50), v.too_big.window);
}

test "m8: checkPromptFit warns when the prompt alone can never compact" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    cfg.context_window = 4_000;
    cfg.max_tokens = 10;
    // threshold = max(min(window*pct/100, (window-max_tokens)-headroom), floor);
    // with pct 5, headroom 0 and floor 0 it is 200. The real excerpt
    // (the outdoor-fire safety clauses from the same EKI handbook,
    // ~1.1 KB ≈ 270 tokens) sits over the threshold, far under the window.
    cfg.tuning.compact_pct = 5;
    cfg.tuning.compact_headroom = 0;
    cfg.tuning.compact_floor = 0;
    const excerpt =
        \\2.2. Õues tule tegemisel tuleb lähtuda ohutusnõuetest ja arvestada järgmist.
        \\2.2.1. Tuld tohib teha ainult tuulevaikse ilmaga. Tuli peab paiknema
        \\vähemalt 15 m kaugusel mis tahes ehitisest või põlevmaterjali
        \\lahtisest hoiukohast ja vähemalt 30 m kaugusel metsast. Tuld ei
        \\tohi jätta järelevalveta.
        \\2.2.2. Avaliku lõkke tegemiseks tuleb taotleda vallavalitsuselt luba ning
        \\lõkke tegemine tuleb kooskõlastada maakonna päästeteenistusega. Lõkke
        \\koht peab paiknema mis tahes ehitisest, põlevmaterjali hoiukohast või
        \\metsast vähemalt 50 m kaugusel.
        \\2.2.3. Pärast tule tegemist tuleb põlemisjäägid veega üle valada või
        \\katta mulla või liivaga.
        \\2.2.4. Kulu põletamine on lubatud kevadel kahe nädala jooksul pärast
        \\lume sulamist. Kulu tohib põletada päeva ajal tuulevaikse ilmaga ning
        \\kulu põletajal peavad kaasas olema tulekustutusvahendid. Tee- või
        \\hooneäärse kulu põletamisel tuleb tee välisserv või hoone ümbrus
        \\enne märjaks kasta. Kulu ei tohi põletada puude ja põõsastega alal.
    ;
    const opening = [_]wire.ChatMessage{wire.ChatMessage.system("Tere")};
    const v = try checkPromptFit(a, cfg, &opening, excerpt, null);
    try std.testing.expectEqualStrings("never_compacts", @tagName(v));
    try std.testing.expect(v.never_compacts.prompt > v.never_compacts.threshold);
}
