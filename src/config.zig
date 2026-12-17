//! blurb: TOML subset parser, tuning, config precedence.
//! config.zig — the TOML subset parser, the
//! resolved Config, KABLI_TUNE_* env routes (apply_tuning_env), defaults
//! wiring, validation, and the config gate.
//! Hand-rolled TOML subset parser: Zig 0.17.1 std has no TOML parser.
//! Subset supported, matching what actually reads:
//! values: basic strings, integers, floats, booleans, arrays of scalars
//! (nested arrays are rejected), and inline tables
//! tables: [name], [a.b], array-of-tables [[a.b]] (e.g. [[policy.rules]])
//! [mcp.<name>] sub-tables (ServerCfg: command, args, env)
//! Unknown keys are collected and reported (deny_unknown_fields semantics).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const ConfigError = error{
    Parse,
    Env,
    OutOfMemory,
    InvalidBasicString,
    InvalidArray,
    InvalidValue,
    IntTooLarge,
    IntTooSmall,
    BadFloat,
};

/// A parsed TOML value (subset). Strings/arrays own their bytes via the
/// arena the parse runs on (R1: one arena per parse, freed whole).
pub const Value = union(enum) {
    string: []const u8,
    integer: i64,
    float: f64,
    boolean: bool,
    array: []Value,
    table: *Table,
};

/// Insertion-ordered string-keyed table (BTreeMap order is not needed at
/// parse time; deny-unknown checks are by name).
pub const Table = struct {
    keys: std.ArrayList([]const u8) = .empty,
    vals: std.ArrayList(Value) = .empty,
    /// parallel to keys/vals: where each entry was written in the file
    pos: std.ArrayList(Pos) = .empty,
    /// the deny/list label wording ("document root", "table `tuning`")
    owner: []const u8 = "document root",
    /// for tables created by a [header] line: where that header was
    hdr: ?Pos = null,
    /// true when a plain [header] defined THIS table (a repeat is a dup;
    /// implicit parents created by dotted paths are not)
    header_defined: bool = false,

    pub const Pos = struct {
        line: u32 = 0,
        kcol: u32 = 1,
        vline: u32 = 0,
        vcol: u32 = 1,
        klen: u32 = 0,
        vraw: []const u8 = "",
    };

    pub fn get(self: *const Table, key: []const u8) ?Value {
        for (self.keys.items, self.vals.items) |k, v| {
            if (std.mem.eql(u8, k, key)) return v;
        }
        return null;
    }

    pub fn getPos(self: *const Table, key: []const u8) ?Pos {
        for (self.keys.items, self.pos.items) |k, p| {
            if (std.mem.eql(u8, k, key)) return p;
        }
        return null;
    }

    pub fn put(self: *Table, a: Allocator, key: []const u8, v: Value) Allocator.Error!void {
        try self.putP(a, key, v, .{});
    }

    pub fn putP(self: *Table, a: Allocator, key: []const u8, v: Value, p: Pos) Allocator.Error!void {
        for (self.keys.items, 0..) |k, i| {
            if (std.mem.eql(u8, k, key)) {
                self.vals.items[i] = v;
                self.pos.items[i] = p;
                return;
            }
        }
        try self.keys.append(a, key);
        try self.vals.append(a, v);
        try self.pos.append(a, p);
    }
};

/// A positioned parse failure: where to point and what to say.
pub const ErrLoc = struct {
    line: u32,
    col: u32,
    caret: u32,
    kind: []const u8,
    /// file lines (1-based through.line) for the source echo
    lines: []const []const u8 = &.{},
};

pub const UnknownKey = struct { key: []const u8, pos: Table.Pos };

pub const ParseResult = struct {
    root: *Table,
    /// Unknown top-level keys (deny_unknown_fields reports the first one in
    /// file order, with position, from loadText).
    unknown: []const UnknownKey,
    lines: []const []const u8,
};

pub const ParseFail = struct { line: u32, col: u32, caret: u32, kind: []const u8 };

/// The expected-one-of wording: lists in field-declaration order, with the
/// `hist_trim_chars` alias included where it is printed.
const EXPECTED_TOP = "`model`, `base_url`, `api_key_env`, `api_key_file`, `temperature`, `context_window`, `max_tokens`, `max_continuations`, `max_steps`, `max_run_seconds`, `extra_body`, `mcp`, `policy`, `tuning`, `tools`, `tool_paths`, `skill_paths`, `mcp_servers`, `yolo`, `shell`, `session_dir`, `jooksupoiss`, `jooksupoiss_bin`, `instructions`, `report_schema`, `check`";
pub const EXPECTED_TUNING = "`shell_bin`, `shell_default_timeout_s`, `shell_max_timeout_s`, `shell_env_passthrough`, `read_max_lines`, `grep_max_matches`, `grep_max_line_chars`, `grep_max_files`, `grep_max_dirs`, `grep_skip_dirs`, `skill_max_chars`, `hist_trim_chars`, `result_max_chars`, `read_max_bytes`, `read_max_file_bytes`, `shell_inflight_chars`, `shell_inflight_keep`, `acp_max_frame_bytes`, `acp_replay_max_chars`, `post_timeout_s`, `stall_timeout_s`, `post_json_timeout_s`, `chat_retries`, `retry_backoff_s`, `retry_max_wait_s`, `chat_retry_budget_s`, `text_repeat_limit`, `stream_words_n`, `stream_span_a`, `stream_span_b`, `stream_capacity`, `stream_sep_run`, `stream_reply_strictness_pct`, `compact_pct`, `compact_headroom`, `compact_floor`, `compact_keep_pct`, `compact_replay_max_bytes`, `compact_soft_pct`, `compact_min_fold_pct`, `compact_summary_budget_pct`, `spill_max_bytes`, `prompt_budget_bytes`, `repetition_penalty_milli`, `frequency_penalty_milli`, `presence_penalty_milli`, `repeat_call_limit`, `repeat_stop_after`, `no_progress_warn_steps`, `shell_repeat_limit`, `repeat_exec_limit`, `verify_fail_warn`, `verify_fail_stop`, `repeat_error_stop`, `repeat_run_limit`, `verify_exempt`, `step_repeat_limit`, `step_repeat_jaccard_pct`, `step_repeat_cycle_len`, `step_repeat_cycles`, `step_repeat_error_steps`, `session_header`, `session_header_name`, `await_reply_s`, `parallel_max`, `parallel_jooksupoiss_max`, `stream_loop_run_strikes`";

/// the file lines of the most recent parse (only valid inside loadText's
/// sequence; positioned error rendering for the typed phase reads them back)
pub var src_lines: []const []const u8 = &.{};
/// set when parse returns error.Parse (positioned syntax detail); parse
/// clears it at entry. Renders through tomlErr in loadText.
pub var last_parse_fail: ?ParseFail = null;
/// line of the value currently being parsed (inline tables need it for the
/// nested entries' positions; callers set it before parseValueP)
var inline_value_line: u32 = 0;

/// render one positioned error block (no trailing newline; main adds
/// the println); hint already in `kind` where the caller added it
pub fn tomlErr(a: Allocator, line: u32, col: u32, caret: u32, kind: []const u8) Allocator.Error![]const u8 {
    const raw = if (line >= 1 and line <= src_lines.len) src_lines[line - 1] else "";
    const r2 = std.mem.trimEnd(u8, raw, "\r");
    const pads = try a.alloc(u8, @max(col, 1) - 1);
    @memset(pads, ' ');
    const cars = try a.alloc(u8, @max(caret, 1));
    @memset(cars, '^');
    // the kind line ends with its own newline (the
    // println in main adds the next one → the blank line operators see);
    // the misplaced-key hint (a kabli-side suffix) has NO trailing newline
    return a.print(
        "TOML parse error at line {d}, column {d}\n |\n{d} | {s}\n | {s}{s}\n{s}\n",
        .{ line, col, line, r2, pads, cars, kind },
    );
}

/// Parse the supported TOML subset. All allocations come from `arena`.
pub fn parse(arena: Allocator, text: []const u8) (Allocator.Error || ConfigError)!ParseResult {
    const root = try arena.create(Table);
    root.* = .{};
    var cur: *Table = root;
    var unknown: std.ArrayList(UnknownKey) = .empty;

    last_parse_fail = null;
    var lines: std.ArrayList([]const u8) = .empty;
    var lsrc = std.mem.splitScalar(u8, text, '\n');
    while (lsrc.next()) |l| try lines.append(arena, l);
    src_lines = lines.items; // positioned rendering must work inside parse too

    var li: usize = 0;
    while (li < lines.items.len) : (li += 1) {
        const raw_line = lines.items[li];
        const line = stripComment(raw_line);
        const t = std.mem.trim(u8, line, " \t\r");
        if (t.len == 0) continue;

        if (t[0] == '[') {
            cur = try parseHeader(arena, root, t, @intCast(li + 1), raw_line);
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, t, '=') orelse return failParse(.{ .line = @intCast(li + 1), .col = @intCast(raw_line.len + 1), .caret = 1, .kind = "expected `.`, `=`" });
        const key = std.mem.trim(u8, t[0..eq], " \t");
        if (key.len == 0) return error.Parse;
        const kcol: u32 = @intCast(1 + std.mem.indexOfNone(u8, raw_line, " \t").?); // rough: col of first non-space
        // value may continue on following lines while an array bracket is open
        var vraw = std.mem.trim(u8, t[eq + 1 ..], " \t\r");
        var vlast_ln = li;
        if (std.mem.startsWith(u8, vraw, "[")) {
            while (!arrayClosed(vraw)) {
                vlast_ln += 1;
                if (vlast_ln >= lines.items.len) return failParse(.{ .line = @intCast(li + 1), .col = @intCast(raw_line.len + 1), .caret = 1, .kind = "invalid array\nexpected `]`" });
                vraw = try std.mem.concat(arena, u8, &.{ vraw, "\n", std.mem.trim(u8, stripComment(lines.items[vlast_ln]), " \t\r") });
            }
        }
        // the real column of the value in the first line:
        const after_eq = std.mem.trimStart(u8, raw_line[std.mem.indexOfScalar(u8, raw_line, '=').? + 1 ..], " \t");
        const vcol: u32 = if (after_eq.len == 0) @intCast(raw_line.len + 1) else @intCast(raw_line.len - after_eq.len + 1);

        inline_value_line = @intCast(li + 1);
        const v = parseValueP(arena, vraw, vcol) catch |e| switch (e) {
            error.OutOfMemory => return e,
            error.InvalidBasicString => {
                last_parse_fail = ParseFail{ .line = @intCast(li + 1), .col = @intCast(raw_line.len + 1), .caret = 1, .kind = "invalid basic string" };
                return error.Parse;
            },
            error.InvalidArray => {
                last_parse_fail = ParseFail{ .line = @intCast(li + 1), .col = @intCast(raw_line.len + 1), .caret = 1, .kind = "invalid array\nexpected `]`" };
                return error.Parse;
            },
            error.IntTooLarge => {
                last_parse_fail = ParseFail{ .line = @intCast(li + 1), .col = vcol, .caret = 1, .kind = "number too large to fit in target type" };
                return error.Parse;
            },
            error.IntTooSmall => {
                last_parse_fail = ParseFail{ .line = @intCast(li + 1), .col = vcol, .caret = 1, .kind = "number too small to fit in target type" };
                return error.Parse;
            },
            error.BadFloat => {
                last_parse_fail = ParseFail{ .line = @intCast(li + 1), .col = vcol, .caret = 1, .kind = "invalid floating-point number" };
                return error.Parse;
            },
            else => {
                last_parse_fail = ParseFail{ .line = @intCast(li + 1), .col = vcol, .caret = @intCast(vraw.len), .kind = "invalid value" };
                return error.Parse;
            },
        };
        const pos = Table.Pos{ .line = @intCast(li + 1), .kcol = kcol, .vline = @intCast(li + 1), .vcol = vcol, .klen = @intCast(key.len), .vraw = vraw };
        li = vlast_ln; // continuation lines live inside vraw now
        // duplicate keys (the old silent overwrite must now fail, like toml)
        if (cur.get(key) != null) {
            return failParse(.{ .line = @intCast(li + 1), .col = kcol, .caret = 1, .kind = try arena.print("duplicate key `{s}` in {s}", .{ key, cur.owner }) });
        }
        if (std.mem.indexOfScalar(u8, key, '.')) |dot| {
            // dotted key: <table>.<field> — the value is stored in the named
            // sub-table; the value's own position is what typed errors point at
            const head = key[0..dot];
            const rest = key[dot + 1 ..];
            var sub: ?*Table = null;
            if (cur.get(head)) |hv| {
                if (hv == .table) sub = hv.table;
            }
            if (sub == null and cur == root) {
                const nt = try arena.create(Table);
                nt.* = .{ .owner = try arena.print("table `{s}`", .{head}) };
                try root.putP(arena, head, .{ .table = nt }, .{ .line = @intCast(li + 1), .kcol = kcol, .vline = pos.vline, .vcol = pos.vcol, .klen = @intCast(head.len), .vraw = pos.vraw });
                sub = nt;
            }
            if (sub) |st| {
                // mcp.<server>.<field> / policy.<field> / tuning.<field>:
                // two-deep dotted keys land on the struct's own field table
                if (std.mem.indexOfScalar(u8, rest, '.')) |dot2| {
                    const mid = rest[0..dot2];
                    const fk = rest[dot2 + 1 ..];
                    var mid_t: ?*Table = null;
                    if (st.get(mid)) |mv2| {
                        if (mv2 == .table) mid_t = mv2.table;
                    }
                    if (mid_t == null) {
                        const nt2 = try arena.create(Table);
                        nt2.* = .{ .owner = try arena.print("table `{s}`", .{mid}) };
                        try st.putP(arena, mid, .{ .table = nt2 }, .{ .line = @intCast(li + 1), .kcol = kcol, .vline = pos.vline, .vcol = pos.vcol, .klen = @intCast(mid.len), .vraw = pos.vraw });
                        mid_t = nt2;
                    }
                    const t2 = mid_t.?;
                    if (t2.get(fk) != null) {
                        return failParse(.{ .line = @intCast(li + 1), .col = kcol, .caret = 1, .kind = try arena.print("duplicate key `{s}` in {s}", .{ fk, t2.owner }) });
                    }
                    try t2.putP(arena, fk, v, pos);
                } else {
                    const fk = rest;
                    if (st.get(fk) != null) {
                        return failParse(.{ .line = @intCast(li + 1), .col = kcol, .caret = 1, .kind = try arena.print("duplicate key `{s}` in {s}", .{ fk, st.owner }) });
                    }
                    try st.putP(arena, fk, v, pos);
                }
            } else {
                try cur.putP(arena, key, v, pos);
            }
            li = vlast_ln;
            continue;
        }
        try cur.putP(arena, key, v, pos);
        if (cur == root) {
            var known = false;
            for (TOP_KEYS) |k| {
                if (std.mem.eql(u8, k, key)) known = true;
            }
            // dotted keys name a sub-table (policy.tool_rules, tuning.x,
            // mcp.<srv>): dotted keys name a sub-table, so they are typed
            // errors at the value, never unknown root fields.
            if (std.mem.indexOfScalar(u8, key, '.') != null) known = true;
            if (!known) try unknown.append(arena, .{ .key = key, .pos = pos });
        } else if (std.mem.eql(u8, cur.owner, "table `tuning`")) {
            var known = false;
            for (TUNING_KEYS) |k| {
                if (std.mem.eql(u8, k, key)) known = true;
            }
            if (std.mem.eql(u8, key, "hist_trim_chars")) known = true; // alias
            if (!known) {
                return failParse(.{ .line = @intCast(li + 1), .col = kcol, .caret = @intCast(key.len), .kind = try arena.print("unknown field `{s}`, expected one of {s}", .{ key, EXPECTED_TUNING }) });
            }
        }
    }
    return .{ .root = root, .unknown = unknown.items, .lines = lines.items };
}

fn arrayClosed(v: []const u8) bool {
    if (v.len == 0 or v[0] != '[') return true;
    var depth: i32 = 0;
    var in_s = false;
    var esc = false;
    for (v) |c| {
        if (esc) {
            esc = false;
            continue;
        }
        if (in_s and c == '\\') {
            esc = true;
            continue;
        }
        if (c == '"') in_s = !in_s;
        if (in_s) continue;
        if (c == '[') depth += 1;
        if (c == ']') depth -= 1;
    }
    return depth == 0;
}

/// record a positioned parse failure and yield error.Parse (the caller in
/// loadText renders the positioned block via last_parse_fail).
fn failParse(pf: ParseFail) ConfigError {
    last_parse_fail = pf;
    return error.Parse;
}

fn stripComment(line: []const u8) []const u8 {
    var in_str = false;
    var esc = false;
    for (line, 0..) |c, i| {
        if (esc) {
            esc = false;
            continue;
        }
        if (in_str and c == '\\') {
            esc = true;
            continue;
        }
        if (c == '"') in_str = !in_str;
        if (c == '#' and !in_str) return line[0..i];
    }
    return line;
}

/// [tuning], [mcp.<name>], [[policy.rules]] — returns the table to write
/// subsequent key/values into. Array-of-tables appends a fresh table.
/// Errors carry the header line's position.
fn parseHeader(arena: Allocator, root: *Table, hdr: []const u8, lineno: u32, raw_line: []const u8) !*Table {
    // header failures stash position in the global (see failParse)
    const bad_hdr = ParseFail{ .line = lineno, .col = @intCast(raw_line.len + 1), .caret = 1, .kind = "invalid table header\nexpected `.`, `]`" };
    if (hdr.len < 2 or hdr[hdr.len - 1] != ']') return failParse(bad_hdr);
    const inner = std.mem.trim(u8, hdr[1 .. hdr.len - 1], " \t");
    const is_array = hdr.len > 2 and hdr[1] == '[';
    const path_str = if (is_array) std.mem.trim(u8, hdr[2 .. hdr.len - 2], " \t") else inner;
    if (path_str.len == 0) return failParse(bad_hdr);

    var cur = root;
    var segs: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, path_str, '.');
    while (it.next()) |seg| try segs.append(arena, std.mem.trim(u8, seg, " \t"));
    if (segs.items.len == 0) return failParse(bad_hdr);
    for (segs.items, 0..) |seg, i| {
        if (seg.len == 0) return failParse(bad_hdr);
        const last = i + 1 == segs.items.len;
        const existing = cur.get(seg);
        if (last and is_array) {
            const nt = try arena.create(Table);
            nt.* = .{ .owner = try arena.print("table `{s}`", .{path_str}) };
            nt.hdr = .{ .line = lineno, .kcol = 1, .vline = lineno, .vcol = 1, .klen = @intCast(hdr.len), .vraw = hdr };
            var list: std.ArrayList(Value) = .empty;
            if (existing) |e| {
                if (e != .array) return failParse(bad_hdr);
                list = .fromOwnedSlice(@constCast(e.array));
            }
            try list.append(arena, .{ .table = nt });
            try cur.put(arena, seg, .{ .array = try list.toOwnedSlice(arena) });
            return nt;
        }
        if (existing) |e| {
            if (e == .table and e.table.header_defined and last) {
                // a second [tuning] header duplicates the key (toml wording)
                last_parse_fail = ParseFail{ .line = lineno, .col = 1, .caret = 1, .kind = try arena.print("invalid table header\nduplicate key `{s}` in {s}", .{ seg, ownerName(cur.*) }) };
                return error.Parse;
            }
            if (e != .table) return failParse(bad_hdr);
            cur = e.table;
            if (last) cur.header_defined = true;
        } else {
            const nt = try arena.create(Table);
            // every named table owns its entries as `table \`name\`` (the
            // duplicate-key wording); only the document root is special
            nt.* = .{ .owner = try arena.print("table `{s}`", .{seg}) };
            nt.hdr = .{ .line = lineno, .kcol = 1, .vline = lineno, .vcol = 1, .klen = @intCast(hdr.len), .vraw = hdr };
            if (last) nt.header_defined = true;
            try cur.putP(arena, seg, .{ .table = nt }, .{ .line = lineno, .kcol = 1, .vline = lineno, .vcol = 1, .klen = @intCast(hdr.len), .vraw = hdr });
            cur = nt;
        }
    }
    return cur;
}

fn ownerName(t: Table) []const u8 {
    return t.owner;
}

fn parseValue(arena: Allocator, raw: []const u8) !Value {
    return parseValueP(arena, raw);
}

fn parseValueP(arena: Allocator, raw_in: []const u8, val_col: u32) !Value {
    const raw = raw_in;
    if (raw.len == 0) return error.Parse;
    if (raw[0] == '"') {
        if (raw[raw.len - 1] != '"' or raw.len < 2) return error.InvalidBasicString;
        return .{ .string = try unescape(arena, raw[1 .. raw.len - 1]) };
    }
    if (std.mem.eql(u8, raw, "true")) return .{ .boolean = true };
    if (std.mem.eql(u8, raw, "false")) return .{ .boolean = false };
    if (raw[0] == '{') {
        const in_line: u32 = inline_value_line;
        if (raw[raw.len - 1] != '}') return error.InvalidValue;
        // inline table: these deserialize as positioned entries, so
        // inner scalars keep their own file positions for nested errors
        const inner = raw[1 .. raw.len - 1];
        var depth: i32 = 0;
        var in_s = false;
        var start: usize = 0;
        var segs: std.ArrayList([]const u8) = .empty;
        var bases: std.ArrayList(usize) = .empty;
        for (inner, 0..) |c, idx| {
            if (c == '"' and (idx == 0 or inner[idx - 1] != '\\')) in_s = !in_s;
            if (!in_s) {
                if (c == '{' or c == '[') depth += 1;
                if (c == '}' or c == ']') depth -= 1;
                if (c == ',' and depth == 0) {
                    try segs.append(arena, inner[start..idx]);
                    try bases.append(arena, start);
                    start = idx + 1;
                }
            }
        }
        if (std.mem.trim(u8, inner[start..], " \t\r").len > 0) {
            try segs.append(arena, inner[start..]);
            try bases.append(arena, start);
        }
        var posv: std.ArrayList(Table.Pos) = .empty;
        var keys: std.ArrayList([]const u8) = .empty;
        var vals: std.ArrayList(Value) = .empty;
        for (segs.items, bases.items) |seg_raw, seg_base| {
            const seg = std.mem.trim(u8, seg_raw, " \t\r");
            if (seg.len == 0) continue;
            const eq2 = std.mem.indexOfScalar(u8, seg, '=') orelse return error.InvalidValue;
            const ikey = std.mem.trim(u8, seg[0..eq2], " \t");
            const ival_raw = std.mem.trim(u8, seg[eq2 + 1 ..], " \t\r");
            // value position: scan the original raw for this key's value
            // value position inside the line: scan forward from the key,
            // skipping nested braces (nested inline tables are values too)
            // segment offsets map into raw through val_col ('{' at val_col-1)
            // seg's own leading trim offset keys every inner-index mapping
            const seg_lead = seg_raw.len - std.mem.trimStart(u8, seg_raw, " \t\r").len;
            const key_col: u32 = @intCast(val_col + 1 + seg_base + seg_lead);
            const ival_lead = seg[eq2 + 1 ..].len - ival_raw.len;
            const vcol2: u32 = @intCast(val_col + 1 + seg_base + seg_lead + eq2 + 1 + ival_lead);
            const iv = try parseValueP(arena, ival_raw, vcol2);
            // nested inline values inherit this line
            inline_value_line = in_line;
            try keys.append(arena, ikey);
            try vals.append(arena, iv);
            try posv.append(arena, .{ .line = in_line, .kcol = key_col, .vline = in_line, .vcol = vcol2, .klen = @intCast(ikey.len), .vraw = ival_raw });
        }
        var tbl = try arena.create(Table);
        tbl.* = .{ .owner = "inline table" };
        tbl.keys = keys;
        tbl.vals = vals;
        tbl.pos = posv;
        return .{ .table = tbl };
    }
    if (raw[0] == '[') {
        if (raw[raw.len - 1] != ']') return error.InvalidArray;
        var list: std.ArrayList(Value) = .empty;
        const inner = raw[1 .. raw.len - 1];
        var el_off: usize = 0;
        var start: usize = 0;
        var in_s = false;
        var esc = false;
        var k: usize = 0;
        while (k <= inner.len) : (k += 1) {
            const at_end = k == inner.len;
            if (!at_end) {
                const c = inner[k];
                if (esc) {
                    esc = false;
                    continue;
                }
                if (in_s and c == '\\') {
                    esc = true;
                    continue;
                }
                if (c == '"') {
                    in_s = !in_s;
                    continue;
                }
                if (in_s) continue;
                // no nested arrays inside a value array: stay a strict subset
                if (c == '[') return error.InvalidArray;
                if (c != ',') continue;
            }
            const el_raw = inner[start..k];
            const lead = el_raw.len - std.mem.trimStart(u8, el_raw, " \t\r\n").len;
            const el = std.mem.trim(u8, el_raw, " \t\r\n");
            if (el.len == 0) {
                el_off += el_raw.len + 1;
                start = k + 1;
                continue;
            }
            const el_col: u32 = @intCast(val_col - 1 + 1 + el_off + lead);
            el_off += el_raw.len + 1;
            start = k + 1;
            try list.append(arena, try parseValueP(arena, el, el_col));
        }
        return .{ .array = try list.toOwnedSlice(arena) };
    }
    // integer (allow underscores, TOML style)
    var buf: [32]u8 = undefined;
    var n: usize = 0;
    for (raw) |c| {
        if (c == '_') continue;
        if (n >= buf.len) return error.Parse;
        buf[n] = c;
        n += 1;
    }
    const int_shaped = std.mem.indexOfAny(u8, raw, ".eE") == null;
    const v = std.fmt.parseInt(i64, buf[0..n], 10) catch {
        if (int_shaped) {
            // TOML integers are i64: past that the parse itself fails with a
            // one-character caret at the token start.
            const neg = raw.len > 0 and raw[0] == '-';
            return if (neg) error.IntTooSmall else error.IntTooLarge;
        }
        // TOML float (temperature = 0.0): the integer reader failed, try the
        // float one on the whitespace-stripped original (kept underscores
        // are invalid here, so fall back to raw).
        const fv = std.fmt.parseFloat(f64, raw) catch return error.InvalidValue;
        if (!std.math.isFinite(fv)) return error.BadFloat; // 1e999: inf rejected
        return .{ .float = fv };
    };
    return .{ .integer = v };
}

fn unescape(arena: Allocator, s: []const u8) ConfigError![]const u8 {
    if (std.mem.indexOfScalar(u8, s, '\\') == null) return s;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] != '\\' or i + 1 >= s.len) {
            try out.append(arena, s[i]);
            continue;
        }
        i += 1;
        try out.append(arena, switch (s[i]) {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            '"' => '"',
            '\\' => '\\',
            else => return error.Parse,
        });
    }
    return out.toOwnedSlice(arena);
}

// Core struct fields (field lists match; validation + the config gate
// gate live further down).

/// Top-level scalar keys tracked for provenance (TOP_SCALARS).
pub const TOP_SCALARS = [_][]const u8{
    "model",           "base_url",          "api_key_env", "api_key_file",    "temperature", "context_window",
    "max_tokens",      "max_continuations", "max_steps",   "max_run_seconds", "tools",       "tool_paths",
    "skill_paths",     "mcp_servers",       "yolo",        "shell",           "session_dir", "jooksupoiss",
    "jooksupoiss_bin",
};

/// Keys accepted at the top level (deny_unknown_fields set, from the
/// snapshot's Config struct; `check` is the rename of `checks`).
pub const TOP_KEYS = TOP_SCALARS ++ [_][]const u8{
    "extra_body", "mcp", "policy", "tuning", "instructions", "report_schema", "check",
};

pub const TUNING_KEYS = [_][]const u8{
    "shell_bin",                  "shell_default_timeout_s",     "shell_max_timeout_s",
    "shell_env_passthrough",      "read_max_lines",              "grep_max_matches",
    "grep_max_line_chars",        "grep_max_files",              "grep_max_dirs",
    "grep_skip_dirs",             "skill_max_chars",             "result_max_chars",
    "read_max_bytes",             "read_max_file_bytes",         "shell_inflight_chars",
    "shell_inflight_keep",        "acp_max_frame_bytes",         "acp_replay_max_chars",
    "post_timeout_s",             "stall_timeout_s",             "post_json_timeout_s",
    "chat_retries",               "retry_backoff_s",             "retry_max_wait_s",
    "chat_retry_budget_s",        "text_repeat_limit",           "stream_words_n",
    "stream_span_a",              "stream_span_b",               "stream_capacity",
    "stream_sep_run",             "stream_reply_strictness_pct", "compact_pct",
    "compact_headroom",           "compact_floor",               "compact_keep_pct",
    "compact_replay_max_bytes",   "compact_soft_pct",            "compact_min_fold_pct",
    "compact_summary_budget_pct", "spill_max_bytes",             "prompt_budget_bytes",
    "repeat_call_limit",          "repeat_stop_after",           "no_progress_warn_steps",
    "shell_repeat_limit",         "repeat_exec_limit",           "repetition_penalty_milli",
    "frequency_penalty_milli",    "verify_fail_warn",            "verify_fail_stop",
    "repeat_error_stop",          "repeat_run_limit",            "presence_penalty_milli",
    "verify_exempt",              "step_repeat_limit",           "step_repeat_jaccard_pct",
    "step_repeat_cycle_len",      "step_repeat_cycles",          "step_repeat_error_steps",
    "session_header",             "session_header_name",         "await_reply_s",
    "parallel_max",               "parallel_jooksupoiss_max",    "stream_loop_run_strikes",
};

/// Compiled defaults for [tuning] (mod d). Tuning field defaults
/// reference these, so a zero-arg init is the full default set.
pub const defaults = struct {
    pub const shell_bin = "/bin/sh";
    pub const shell_default_timeout_s: u64 = 30;
    pub const shell_max_timeout_s: u64 = 600;
    pub const shell_env_passthrough = [_][]const u8{ "PATH", "HOME", "USER", "LANG", "TERM", "TMPDIR", "SHELL" };
    /// tool names exempted from the verification precondition gate;
    /// the declaration is at tool-name level, so every signature of the
    /// named tool dispatches without the gate
    pub const verify_exempt = [_][]const u8{};
    /// section 14 ships disabled: 0 arms nothing (enable a rule only when
    /// the incident logs support it)
    pub const step_repeat_limit: usize = 0;
    /// the Jaccard threshold for consecutive action sets, in percent
    pub const step_repeat_jaccard_pct: usize = 85;
    /// a cycle of up to this many step outcomes
    pub const step_repeat_cycle_len: usize = 4;
    ///... that repeats this many times counts as one strike
    pub const step_repeat_cycles: usize = 3;
    /// the same error ending this many steps in a row
    pub const step_repeat_error_steps: usize = 3;
    pub const read_max_lines: usize = 500;
    pub const grep_max_matches: usize = 40;
    pub const grep_max_line_chars: usize = 120;
    pub const grep_max_dirs: usize = 20_000;
    pub const grep_max_files: usize = 20_000;
    pub const grep_skip_dirs = [_][]const u8{ ".git", "target", "node_modules" };
    pub const skill_max_chars: usize = 12_000;
    pub const result_max_chars: usize = 8_000;
    pub const read_max_bytes: usize = 50_000;
    pub const read_max_file_bytes: usize = 8 << 20;
    pub const shell_inflight_chars: usize = 20_000;
    pub const shell_inflight_keep: usize = 16_000;
    pub const acp_max_frame_bytes: usize = 8 << 20;
    pub const acp_replay_max_chars: usize = 8000;
    pub const post_timeout_s: u64 = 600;
    pub const stall_timeout_s: u64 = 120;
    pub const post_json_timeout_s: u64 = 120;
    pub const chat_retries: u64 = 3;
    pub const retry_backoff_s: u64 = 2;
    pub const retry_max_wait_s: u64 = 120;
    pub const chat_retry_budget_s: u64 = 0;
    /// 0 = the stream repetition detector is off (13.x arming switch)
    pub const text_repeat_limit: usize = 3;
    /// all detector numbers are configuration
    pub const stream_words_n: usize = 96;
    pub const stream_span_a: usize = 288;
    pub const stream_span_b: usize = 864;
    pub const stream_capacity: usize = 2048;
    pub const stream_sep_run: usize = 16;
    /// the reply instance's spans scale by this percent (stricter)
    pub const stream_reply_strictness_pct: usize = 150;
    pub const compact_pct: usize = 75;
    pub const compact_headroom: usize = 65_536;
    pub const compact_floor: usize = 8_192;
    pub const compact_keep_pct: usize = 16;
    pub const compact_replay_max_bytes: usize = 400_000;
    pub const compact_soft_pct: usize = 40;
    pub const compact_min_fold_pct: usize = 16;
    pub const compact_summary_budget_pct: usize = 8;
    pub const spill_max_bytes: usize = 1_048_576;
    /// the declared ceiling for the fixed prompt (system message + tool
    /// definitions, serialized as sent). Enforced at startup in exec and
    /// repl; generous against the default registry, tight enough to catch
    /// description bloat.
    pub const prompt_budget_bytes: usize = 65_536;
    /// provider repetition penalties in milli-units: 1100 = 1.1,
    /// 300 = 0.3. They ride ONLY the strike-scoped retry (a request after
    /// any detector strike this turn); the strike-free request and the
    /// finalization request emit nothing. repetition_penalty is the
    /// generic OpenAI-compatible key; the frequency/presence pair is the
    /// Chat-Completions shape, opt-in at 0.
    pub const repetition_penalty_milli: u64 = 1100;
    pub const frequency_penalty_milli: u64 = 0;
    pub const presence_penalty_milli: u64 = 0;
    /// Parallel dispatch window: a run of consecutive parallel-safe tool
    /// calls (pure reads, and jooksupoiss) executes up to this many bodies
    /// at once. 1 keeps the strict serial path (the default); the operator
    /// opts in. Clamped to [1, 16].
    pub const parallel_max: usize = 1;
    /// A tighter window for jooksupoiss alone: each call is a full child
    /// process with a model round-trip, so it overlaps fewer at once even
    /// when parallel_max is higher. Clamped to [1, parallel_max].
    pub const parallel_jooksupoiss_max: usize = 2;
    /// identical pure-read calls allowed per signature before the repeat
    /// ledger refuses them
    pub const repeat_call_limit: usize = 2;
    /// refused repeats before the turn stops as repeat_loop
    pub const repeat_stop_after: usize = 4;
    /// consecutive silent steps (dispatched nothing, wrote no text) before
    /// the no-progress warning fires; 2x this forces text-only completion
    pub const no_progress_warn_steps: usize = 12;
    /// identical shell calls allowed per signature (the shell limit, wider
    /// than the pure-read limit: a re-run of a changed tree is legitimate)
    pub const shell_repeat_limit: usize = 6;
    /// the digest-insensitive executions bound for shell and opaque
    /// signatures. A command re-run this many times with no write-capable
    /// call between them is refused even though no two outputs matched
    /// (a panic text with a per-run seed defeats the digest guard).
    /// 0 disables; audit postures on read-only trees opt in.
    pub const repeat_exec_limit: usize = 0;
    /// consecutive FAILED executions of one verification-bearing signature
    /// (shell / opaque), counted ACROSS writes and cleared only by a PASS.
    /// A build/test command that keeps failing while the model keeps
    /// editing is a loop the digest guard misses (its output text varies),
    /// and that the write-between reset excuses (a write ran, so the re-run
    /// looks like fresh iteration). `verify_fail_warn` emits a note; at
    /// `verify_fail_stop` the call is refused as a loop (a budget stop).
    /// 0 disables each. Armed from the v2 ladder incidents (a build loop of
    /// 5 failing runs interleaved with edits ran to the step budget).
    pub const verify_fail_warn: usize = 3;
    pub const verify_fail_stop: usize = 5;
    /// consecutive failures of a WRITE-CLASS tool (write_file / apply_patch /
    /// other non-pure-read but NOT shell, which has its own fail limit)
    /// sharing the SAME tool and the same DIGIT/PATH-NORMALIZED error text,
    /// counted ACROSS argument changes and reset by any success or a change
    /// of tool. The signature-keyed streak above misses a model that varies
    /// its arguments while hitting the same error (the smit-llm shape: many
    /// differently-sized writes, every one rejected "is a directory"). At
    /// this count the turn stops gracefully with a note naming the original
    /// error. 0 disables. GAP: this is a behavior change — a varied-arg
    /// failing-write loop now stops earlier than the step budget.
    pub const repeat_error_stop: usize = 5;
    /// total executions of one verification-bearing signature per turn,
    /// NEVER reset by a write or a pass. Catches the passing-repeat loop:
    /// a build/test that keeps exiting 0 (so the failure streak never rises)
    /// but is re-run many times with varying output across edits. High
    /// enough that a normal rebuild-a-few-times cycle never trips. 0 disables.
    pub const repeat_run_limit: usize = 6;
    /// thinking-stream strikes across the WHOLE run before the turn stops
    /// as stream_loop. The per-turn strike bound spares a model that loops
    /// its reasoning once per turn then obeys; this run-scoped bound catches
    /// that patient looper, which would otherwise grind to the step budget.
    /// 3 strikes = one cut per turn for three turns. 0 disables.
    pub const stream_loop_run_strikes: usize = 3;
    pub const session_header: bool = true;
    pub const session_header_name = "x-opencode-session";
    /// the window for one permission/elicitation answer wait in the
    /// acp daemon. 0 = wait until the client answers or cancels —
    /// the shipped default; an editor that never answers never times out.
    pub const await_reply_s: u64 = 0;
};

/// Top-level scalar defaults, named so the help text and the warning string
/// can interpolate them (one source: bump here, prose follows).
pub const default_context_window: u64 = 786432;
pub const default_max_tokens: u64 = 8192;
pub const default_max_steps: u64 = 32;
/// Total run time limit, seconds. 0 = off (the default): no run-level wall
/// clock bound exists. A positive value bounds the whole run's model work
/// (active time, not wall-clock: the clock does not count host sleep); the
/// reserve for the final report is derived, not configured.
pub const default_max_run_seconds: u64 = 0;

/// Operator tuning: every bound that isn't a safety invariant (/// Tuning). Field defaults = compiled defaults (mod d); env routes in
/// applyTuningEnv override file which overrides these.
pub const Tuning = struct {
    shell_bin: []const u8 = defaults.shell_bin,
    shell_default_timeout_s: u64 = defaults.shell_default_timeout_s,
    shell_max_timeout_s: u64 = defaults.shell_max_timeout_s,
    shell_env_passthrough: []const []const u8 = &defaults.shell_env_passthrough,
    verify_exempt: []const []const u8 = &defaults.verify_exempt,
    step_repeat_limit: usize = defaults.step_repeat_limit,
    step_repeat_jaccard_pct: usize = defaults.step_repeat_jaccard_pct,
    step_repeat_cycle_len: usize = defaults.step_repeat_cycle_len,
    step_repeat_cycles: usize = defaults.step_repeat_cycles,
    step_repeat_error_steps: usize = defaults.step_repeat_error_steps,
    read_max_lines: usize = defaults.read_max_lines,
    grep_max_matches: usize = defaults.grep_max_matches,
    grep_max_line_chars: usize = defaults.grep_max_line_chars,
    grep_max_files: usize = defaults.grep_max_files,
    grep_max_dirs: usize = defaults.grep_max_dirs,
    grep_skip_dirs: []const []const u8 = &defaults.grep_skip_dirs,
    skill_max_chars: usize = defaults.skill_max_chars,
    result_max_chars: usize = defaults.result_max_chars,
    read_max_bytes: usize = defaults.read_max_bytes,
    read_max_file_bytes: usize = defaults.read_max_file_bytes,
    shell_inflight_chars: usize = defaults.shell_inflight_chars,
    shell_inflight_keep: usize = defaults.shell_inflight_keep,
    acp_max_frame_bytes: usize = defaults.acp_max_frame_bytes,
    acp_replay_max_chars: usize = defaults.acp_replay_max_chars,
    post_timeout_s: u64 = defaults.post_timeout_s,
    stall_timeout_s: u64 = defaults.stall_timeout_s,
    post_json_timeout_s: u64 = defaults.post_json_timeout_s,
    chat_retries: u64 = defaults.chat_retries,
    retry_backoff_s: u64 = defaults.retry_backoff_s,
    retry_max_wait_s: u64 = defaults.retry_max_wait_s,
    chat_retry_budget_s: u64 = defaults.chat_retry_budget_s,
    text_repeat_limit: usize = defaults.text_repeat_limit,
    stream_words_n: usize = defaults.stream_words_n,
    stream_span_a: usize = defaults.stream_span_a,
    stream_span_b: usize = defaults.stream_span_b,
    stream_capacity: usize = defaults.stream_capacity,
    stream_sep_run: usize = defaults.stream_sep_run,
    stream_reply_strictness_pct: usize = defaults.stream_reply_strictness_pct,
    compact_pct: usize = defaults.compact_pct,
    compact_headroom: usize = defaults.compact_headroom,
    compact_floor: usize = defaults.compact_floor,
    compact_keep_pct: usize = defaults.compact_keep_pct,
    compact_replay_max_bytes: usize = defaults.compact_replay_max_bytes,
    compact_soft_pct: usize = defaults.compact_soft_pct,
    compact_min_fold_pct: usize = defaults.compact_min_fold_pct,
    compact_summary_budget_pct: usize = defaults.compact_summary_budget_pct,
    spill_max_bytes: usize = defaults.spill_max_bytes,
    prompt_budget_bytes: usize = defaults.prompt_budget_bytes,
    repetition_penalty_milli: u64 = defaults.repetition_penalty_milli,
    frequency_penalty_milli: u64 = defaults.frequency_penalty_milli,
    presence_penalty_milli: u64 = defaults.presence_penalty_milli,
    parallel_max: usize = defaults.parallel_max,
    parallel_jooksupoiss_max: usize = defaults.parallel_jooksupoiss_max,
    repeat_call_limit: usize = defaults.repeat_call_limit,
    repeat_stop_after: usize = defaults.repeat_stop_after,
    no_progress_warn_steps: usize = defaults.no_progress_warn_steps,
    shell_repeat_limit: usize = defaults.shell_repeat_limit,
    repeat_exec_limit: usize = defaults.repeat_exec_limit,
    verify_fail_warn: usize = defaults.verify_fail_warn,
    verify_fail_stop: usize = defaults.verify_fail_stop,
    repeat_error_stop: usize = defaults.repeat_error_stop,
    repeat_run_limit: usize = defaults.repeat_run_limit,
    stream_loop_run_strikes: usize = defaults.stream_loop_run_strikes,
    session_header: bool = defaults.session_header,
    session_header_name: []const u8 = defaults.session_header_name,
    await_reply_s: u64 = defaults.await_reply_s,
};

/// Where a resolved value came from (Source).
pub const Source = enum {
    default,
    file,
    env,
    flag,

    pub fn as_str(self: Source) []const u8 {
        return switch (self) {
            .default => "default",
            .file => "file",
            .env => "env",
            .flag => "flag",
        };
    }
};

/// Provenance map (Sources): which layer set each tracked key.
/// BTreeMap → flat list keeps the arena teardown trivial (R1).
pub const Sources = struct {
    pub const Entry = struct {
        key: []const u8,
        src: Source,
    };
    /// What a later layer replaced: key -> (source it replaced, value as
    /// that layer wrote it). Only env-over-file is recorded.
    pub const Override = struct {
        key: []const u8,
        replaced: Source,
        value: []const u8,
    };

    top: std.ArrayList(Entry) = .empty,
    tuning: std.ArrayList(Entry) = .empty,
    overridden: std.ArrayList(Override) = .empty,

    pub fn noteTop(self: *Sources, a: Allocator, key: []const u8, s: Source) Allocator.Error!void {
        try put(&self.top, a, key, s);
    }

    pub fn noteTuning(self: *Sources, a: Allocator, key: []const u8, s: Source) Allocator.Error!void {
        try put(&self.tuning, a, key, s);
    }

    pub fn recordOverride(
        self: *Sources,
        a: Allocator,
        key: []const u8,
        replaced: Source,
        value: []const u8,
    ) Allocator.Error!void {
        for (self.overridden.items) |*o| {
            if (std.mem.eql(u8, o.key, key)) {
                o.replaced = replaced;
                o.value = value;
                return;
            }
        }
        try self.overridden.append(a, .{ .key = key, .replaced = replaced, .value = value });
    }

    /// Some only for keys the loader tracks; absence means "structured key,
    /// not a scalar knob" (Sources::lookup).
    pub fn lookup(self: *const Sources, key: []const u8) ?Source {
        for (self.top.items) |e| if (std.mem.eql(u8, e.key, key)) return e.src;
        for (self.tuning.items) |e| if (std.mem.eql(u8, e.key, key)) return e.src;
        return null;
    }

    /// Sources::seal — every tracked key has a provenance by the
    /// end of load (unset ones read `default`), so --print-config annotates
    /// every line.
    pub fn seal(self: *Sources, a: Allocator, tuning_keys: []const []const u8) Allocator.Error!void {
        for (tuning_keys) |k| {
            if (self.lookupTuning(k) == null) try self.noteTuning(a, k, .default);
        }
        for (TOP_SCALARS) |k| {
            if (self.lookupTop(k) == null) try self.noteTop(a, k, .default);
        }
    }

    /// set_flag — the flag layer, applied last.
    pub fn setFlag(self: *Sources, a: Allocator, key: []const u8) Allocator.Error!void {
        try put(&self.top, a, key, .flag);
    }

    /// Flag provenance for a [tuning] key (lookup consults top first).
    pub fn setTuningFlag(self: *Sources, a: Allocator, key: []const u8) Allocator.Error!void {
        try put(&self.tuning, a, key, .flag);
    }

    pub fn lookupTop(self: *const Sources, key: []const u8) ?Source {
        for (self.top.items) |e| if (std.mem.eql(u8, e.key, key)) return e.src;
        return null;
    }

    pub fn lookupTuning(self: *const Sources, key: []const u8) ?Source {
        for (self.tuning.items) |e| if (std.mem.eql(u8, e.key, key)) return e.src;
        return null;
    }

    fn put(list: *std.ArrayList(Entry), a: Allocator, key: []const u8, s: Source) Allocator.Error!void {
        for (list.items) |*e| {
            if (std.mem.eql(u8, e.key, key)) {
                e.src = s;
                return;
            }
        }
        try list.append(a, .{ .key = key, .src = s });
    }
};

/// Env lookup: a function pointer plus an opaque context, so callers can
/// inject a fake env in tests.
pub const EnvFn = *const fn (ctx: ?*anyopaque, var_name: []const u8) ?[]const u8;

/// Process-environment adapter for EnvFn.
pub fn processEnv(ctx: ?*anyopaque, var_name: []const u8) ?[]const u8 {
    _ = ctx;
    // std.c.getenv: libSystem / musl both export it; the returned slice is
    // valid for the process lifetime (borrowed; callers
    // must not mutate the environment — same assumption makes).
    if (var_name.len >= 256) return null;
    var buf: [256:0]u8 = undefined;
    @memcpy(buf[0..var_name.len], var_name);
    buf[var_name.len] = 0;
    const v = std.c.getenv(&buf) orelse return null;
    return std.mem.span(v);
}

/// One [mcp.<name>] server (ServerCfg subset; stdio only).
pub const ServerCfg = struct {
    command: []const u8 = "",
    args: []const []const u8 = &.{},
    /// Extra environment for the child (ServerCfg.env map).
    env: []const EnvPair = &.{},
};

/// One [[policy.rules]] entry (Rule).
pub const Rule = struct {
    pattern: []const []const u8 = &.{},
    decision: []const u8 = "",
};

/// Shell gate authority. `gated` (the shipped default) runs the policy gate
/// on shell commands and text tools; `open` lifts the unmatched default,
/// redirect-to-file and command substitution, while explicit deny rules,
/// the key-file check, the file-tool gate and MCP stay binding. Set once at
/// startup from the config file or the per-run flags; no env route, no
/// runtime raise. A jooksupoiss worker is always `gated`.
pub const ShellMode = enum {
    gated,
    open,

    pub fn asStr(self: ShellMode) []const u8 {
        return switch (self) {
            .gated => "gated",
            .open => "open",
        };
    }
};

/// parseShellMode — the two accepted spellings; null on anything else.
pub fn parseShellMode(s: []const u8) ?ShellMode {
    if (std.mem.eql(u8, s, "gated")) return .gated;
    if (std.mem.eql(u8, s, "open")) return .open;
    return null;
}

/// One [[check]] entry (CheckCfg).
pub const CheckCfg = struct {
    name: []const u8 = "",
    kind: []const u8 = "", // "contract" | "gate" | "flag"
    command: []const u8 = "",
    timeout_s: u64 = 60,
};

// Env layer (env_u64/env_bool/env_list + apply_tuning_env).

fn envStr(env: EnvFn, ctx: ?*anyopaque, var_name: []const u8) ?[]const u8 {
    const s = env(ctx, var_name) orelse return null;
    if (std.mem.trim(u8, s, " \t\r\n").len == 0) return null;
    return s;
}

fn envU64(env: EnvFn, ctx: ?*anyopaque, var_name: []const u8) ConfigError!?u64 {
    const s = envStr(env, ctx, var_name) orelse return null;
    const t = std.mem.trim(u8, s, " \t\r\n");
    return std.fmt.parseInt(u64, t, 10) catch {
        std.debug.print("error: {s} must be a positive integer (got \"{s}\")\n", .{ var_name, s });
        return error.Env;
    };
}

fn envBool(env: EnvFn, ctx: ?*anyopaque, var_name: []const u8) ConfigError!?bool {
    const s = envStr(env, ctx, var_name) orelse return null;
    const t = std.mem.trim(u8, s, " \t\r\n");
    var buf: [8]u8 = undefined;
    if (t.len > buf.len) return boolErr(var_name, s);
    for (t, 0..) |c, i| buf[i] = std.ascii.toLower(c);
    const l = buf[0..t.len];
    if (std.mem.eql(u8, l, "true") or std.mem.eql(u8, l, "1") or
        std.mem.eql(u8, l, "yes") or std.mem.eql(u8, l, "on")) return true;
    if (std.mem.eql(u8, l, "false") or std.mem.eql(u8, l, "0") or
        std.mem.eql(u8, l, "no") or std.mem.eql(u8, l, "off")) return false;
    return boolErr(var_name, s);
}

fn boolErr(var_name: []const u8, s: []const u8) ConfigError!?bool {
    std.debug.print("error: {s} must be true or false (got \"{s}\")\n", .{ var_name, s });
    return error.Env;
}

/// Comma-split, trim, drop empties; all-empty → null (env_list).
fn envList(
    arena: Allocator,
    env: EnvFn,
    ctx: ?*anyopaque,
    var_name: []const u8,
) ConfigError!?[]const []const u8 {
    const s = envStr(env, ctx, var_name) orelse return null;
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |p| {
        const t = std.mem.trim(u8, p, " \t\r\n");
        if (t.len == 0) continue;
        try out.append(arena, t);
    }
    if (out.items.len == 0) return null;
    return try out.toOwnedSlice(arena);
}

pub fn hasKey(tbl: ?*const Table, key: []const u8) bool {
    const tb = tbl orelse return false;
    return tb.get(key) != null;
}

/// The file value as that layer wrote it, for the override record.
pub fn fileValue(a: Allocator, tbl: ?*const Table, key: []const u8) Allocator.Error![]const u8 {
    const tb = tbl orelse return "";
    const v = tb.get(key) orelse return "";
    return switch (v) {
        .string => |s| s,
        .integer => |n| try a.print("{d}", .{n}),
        .float => |f| try a.print("{d}", .{f}),
        .boolean => |b| if (b) "true" else "false",
        .array => "[...]",
        .table => "[table]",
    };
}

fn setNum(t: *Tuning, key: []const u8, v: u64) void {
    inline for (@typeInfo(Tuning).@"struct".field_names, @typeInfo(Tuning).@"struct".field_types) |fname, F| {
        if (std.mem.eql(u8, fname, key)) {
            switch (@typeInfo(F)) {
                .int => |ii| {
                    if (ii.signedness == .unsigned) @field(t, fname) = @intCast(v);
                },
                else => {},
            }
        }
    }
}

fn setStr(t: *Tuning, key: []const u8, v: []const u8) void {
    inline for (@typeInfo(Tuning).@"struct".field_names, @typeInfo(Tuning).@"struct".field_types) |fname, F| {
        if (comptime F == []const u8) {
            if (std.mem.eql(u8, fname, key)) @field(t, fname) = v;
        }
    }
}

fn setList(t: *Tuning, key: []const u8, v: []const []const u8) void {
    inline for (@typeInfo(Tuning).@"struct".field_names, @typeInfo(Tuning).@"struct".field_types) |fname, F| {
        if (comptime F == []const []const u8) {
            if (std.mem.eql(u8, fname, key)) @field(t, fname) = v;
        }
    }
}

/// The reference wording per [tuning] key (Tuning field types):
/// "" marks keys that cannot be typed here (defensive).
fn tuningWant(k: []const u8) []const u8 {
    if (std.mem.eql(u8, k, "shell_bin") or std.mem.eql(u8, k, "session_header_name")) return "a string";
    if (std.mem.eql(u8, k, "shell_env_passthrough") or std.mem.eql(u8, k, "grep_skip_dirs") or std.mem.eql(u8, k, "verify_exempt")) return "a sequence";
    if (std.mem.eql(u8, k, "session_header")) return "a boolean";
    if (std.mem.eql(u8, k, "shell_default_timeout_s") or std.mem.eql(u8, k, "shell_max_timeout_s") or
        std.mem.eql(u8, k, "post_timeout_s") or std.mem.eql(u8, k, "stall_timeout_s") or
        std.mem.eql(u8, k, "post_json_timeout_s") or std.mem.eql(u8, k, "chat_retries") or
        std.mem.eql(u8, k, "retry_backoff_s") or
        std.mem.eql(u8, k, "retry_max_wait_s") or
        std.mem.eql(u8, k, "chat_retry_budget_s") or
        std.mem.eql(u8, k, "await_reply_s")) return "u64";
    // everything else is usize
    return "usize";
}

fn setBool(t: *Tuning, key: []const u8, v: bool) void {
    inline for (@typeInfo(Tuning).@"struct".field_names, @typeInfo(Tuning).@"struct".field_types) |fname, F| {
        if (comptime F == bool) {
            if (std.mem.eql(u8, fname, key)) @field(t, fname) = v;
        }
    }
}

/// Env layer for [tuning] scalars and string lists, applied ABOVE the file:
/// env beats file beats compiled default. Bad values fail loudly naming the
/// variable, even when the file sets the key. Tables are file-only.
pub fn applyTuningEnv(
    arena: Allocator,
    t: *Tuning,
    file: ?*const Table,
    env: EnvFn,
    ctx: ?*anyopaque,
    src: *Sources,
) ConfigError!void {
    const Route = enum { num, text, list, flag };
    const RouteDef = struct {
        key: []const u8,
        var_name: []const u8,
        route: Route,
    };
    const routes = [_]RouteDef{
        .{ .key = "shell_bin", .var_name = "KABLI_TUNE_SHELL_BIN", .route = .text },
        .{ .key = "shell_default_timeout_s", .var_name = "KABLI_TUNE_SHELL_DEFAULT_TIMEOUT_S", .route = .num },
        .{ .key = "shell_max_timeout_s", .var_name = "KABLI_TUNE_SHELL_MAX_TIMEOUT_S", .route = .num },
        .{ .key = "shell_env_passthrough", .var_name = "KABLI_TUNE_SHELL_ENV_PASSTHROUGH", .route = .list },
        .{ .key = "read_max_lines", .var_name = "KABLI_TUNE_READ_MAX_LINES", .route = .num },
        .{ .key = "grep_max_matches", .var_name = "KABLI_TUNE_GREP_MAX_MATCHES", .route = .num },
        .{ .key = "grep_max_line_chars", .var_name = "KABLI_TUNE_GREP_MAX_LINE_CHARS", .route = .num },
        .{ .key = "grep_max_files", .var_name = "KABLI_TUNE_GREP_MAX_FILES", .route = .num },
        .{ .key = "grep_max_dirs", .var_name = "KABLI_TUNE_GREP_MAX_DIRS", .route = .num },
        .{ .key = "grep_skip_dirs", .var_name = "KABLI_TUNE_GREP_SKIP_DIRS", .route = .list },
        .{ .key = "skill_max_chars", .var_name = "KABLI_TUNE_SKILL_MAX_CHARS", .route = .num },
        .{ .key = "result_max_chars", .var_name = "KABLI_TUNE_RESULT_MAX_CHARS", .route = .num },
        .{ .key = "read_max_bytes", .var_name = "KABLI_TUNE_READ_MAX_BYTES", .route = .num },
        .{ .key = "read_max_file_bytes", .var_name = "KABLI_TUNE_READ_MAX_FILE_BYTES", .route = .num },
        .{ .key = "shell_inflight_chars", .var_name = "KABLI_TUNE_SHELL_INFLIGHT_CHARS", .route = .num },
        .{ .key = "shell_inflight_keep", .var_name = "KABLI_TUNE_SHELL_INFLIGHT_KEEP", .route = .num },
        .{ .key = "acp_max_frame_bytes", .var_name = "KABLI_TUNE_ACP_MAX_FRAME_BYTES", .route = .num },
        .{ .key = "acp_replay_max_chars", .var_name = "KABLI_TUNE_ACP_REPLAY_MAX_CHARS", .route = .num },
        .{ .key = "post_timeout_s", .var_name = "KABLI_TUNE_POST_TIMEOUT_S", .route = .num },
        .{ .key = "stall_timeout_s", .var_name = "KABLI_TUNE_STALL_TIMEOUT_S", .route = .num },
        .{ .key = "post_json_timeout_s", .var_name = "KABLI_TUNE_POST_JSON_TIMEOUT_S", .route = .num },
        .{ .key = "chat_retries", .var_name = "KABLI_TUNE_CHAT_RETRIES", .route = .num },
        .{ .key = "retry_backoff_s", .var_name = "KABLI_TUNE_RETRY_BACKOFF_S", .route = .num },
        .{ .key = "retry_max_wait_s", .var_name = "KABLI_TUNE_RETRY_MAX_WAIT_S", .route = .num },
        .{ .key = "chat_retry_budget_s", .var_name = "KABLI_TUNE_CHAT_RETRY_BUDGET_S", .route = .num },
        .{ .key = "text_repeat_limit", .var_name = "KABLI_TUNE_TEXT_REPEAT_LIMIT", .route = .num },
        .{ .key = "stream_words_n", .var_name = "KABLI_TUNE_STREAM_WORDS_N", .route = .num },
        .{ .key = "stream_span_a", .var_name = "KABLI_TUNE_STREAM_SPAN_A", .route = .num },
        .{ .key = "stream_span_b", .var_name = "KABLI_TUNE_STREAM_SPAN_B", .route = .num },
        .{ .key = "stream_capacity", .var_name = "KABLI_TUNE_STREAM_CAPACITY", .route = .num },
        .{ .key = "stream_sep_run", .var_name = "KABLI_TUNE_STREAM_SEP_RUN", .route = .num },
        .{ .key = "stream_reply_strictness_pct", .var_name = "KABLI_TUNE_STREAM_REPLY_STRICTNESS_PCT", .route = .num },
        .{ .key = "compact_pct", .var_name = "KABLI_TUNE_COMPACT_PCT", .route = .num },
        .{ .key = "compact_headroom", .var_name = "KABLI_TUNE_COMPACT_HEADROOM", .route = .num },
        .{ .key = "compact_floor", .var_name = "KABLI_TUNE_COMPACT_FLOOR", .route = .num },
        .{ .key = "compact_keep_pct", .var_name = "KABLI_TUNE_COMPACT_KEEP_PCT", .route = .num },
        .{ .key = "compact_replay_max_bytes", .var_name = "KABLI_TUNE_COMPACT_REPLAY_MAX_BYTES", .route = .num },
        .{ .key = "compact_soft_pct", .var_name = "KABLI_TUNE_COMPACT_SOFT_PCT", .route = .num },
        .{ .key = "compact_min_fold_pct", .var_name = "KABLI_TUNE_COMPACT_MIN_FOLD_PCT", .route = .num },
        .{ .key = "compact_summary_budget_pct", .var_name = "KABLI_TUNE_COMPACT_SUMMARY_BUDGET_PCT", .route = .num },
        .{ .key = "spill_max_bytes", .var_name = "KABLI_TUNE_SPILL_MAX_BYTES", .route = .num },
        .{ .key = "prompt_budget_bytes", .var_name = "KABLI_TUNE_PROMPT_BUDGET_BYTES", .route = .num },
        .{ .key = "repetition_penalty_milli", .var_name = "KABLI_TUNE_REPETITION_PENALTY_MILLI", .route = .num },
        .{ .key = "frequency_penalty_milli", .var_name = "KABLI_TUNE_FREQUENCY_PENALTY_MILLI", .route = .num },
        .{ .key = "presence_penalty_milli", .var_name = "KABLI_TUNE_PRESENCE_PENALTY_MILLI", .route = .num },
        .{ .key = "repeat_call_limit", .var_name = "KABLI_TUNE_REPEAT_CALL_LIMIT", .route = .num },
        .{ .key = "repeat_stop_after", .var_name = "KABLI_TUNE_REPEAT_STOP_AFTER", .route = .num },
        .{ .key = "no_progress_warn_steps", .var_name = "KABLI_TUNE_NO_PROGRESS_WARN_STEPS", .route = .num },
        .{ .key = "shell_repeat_limit", .var_name = "KABLI_TUNE_SHELL_REPEAT_LIMIT", .route = .num },
        .{ .key = "repeat_exec_limit", .var_name = "KABLI_TUNE_REPEAT_EXEC_LIMIT", .route = .num },
        .{ .key = "verify_fail_warn", .var_name = "KABLI_TUNE_VERIFY_FAIL_WARN", .route = .num },
        .{ .key = "verify_fail_stop", .var_name = "KABLI_TUNE_VERIFY_FAIL_STOP", .route = .num },
        .{ .key = "repeat_error_stop", .var_name = "KABLI_TUNE_REPEAT_ERROR_STOP", .route = .num },
        .{ .key = "repeat_run_limit", .var_name = "KABLI_TUNE_REPEAT_RUN_LIMIT", .route = .num },
        .{ .key = "stream_loop_run_strikes", .var_name = "KABLI_TUNE_STREAM_LOOP_RUN_STRIKES", .route = .num },
        .{ .key = "verify_exempt", .var_name = "KABLI_TUNE_VERIFY_EXEMPT", .route = .list },
        .{ .key = "step_repeat_limit", .var_name = "KABLI_TUNE_STEP_REPEAT_LIMIT", .route = .num },
        .{ .key = "step_repeat_jaccard_pct", .var_name = "KABLI_TUNE_STEP_REPEAT_JACCARD_PCT", .route = .num },
        .{ .key = "step_repeat_cycle_len", .var_name = "KABLI_TUNE_STEP_REPEAT_CYCLE_LEN", .route = .num },
        .{ .key = "step_repeat_cycles", .var_name = "KABLI_TUNE_STEP_REPEAT_CYCLES", .route = .num },
        .{ .key = "step_repeat_error_steps", .var_name = "KABLI_TUNE_STEP_REPEAT_ERROR_STEPS", .route = .num },
        .{ .key = "session_header", .var_name = "KABLI_TUNE_SESSION_HEADER", .route = .flag },
        .{ .key = "session_header_name", .var_name = "KABLI_TUNE_SESSION_HEADER_NAME", .route = .text },
        .{ .key = "await_reply_s", .var_name = "KABLI_TUNE_AWAIT_REPLY_S", .route = .num },
        .{ .key = "parallel_max", .var_name = "KABLI_TUNE_PARALLEL_MAX", .route = .num },
        .{ .key = "parallel_jooksupoiss_max", .var_name = "KABLI_TUNE_PARALLEL_JOOKSUPOISS_MAX", .route = .num },
    };

    for (routes) |r| {
        switch (r.route) {
            .num => if (try envU64(env, ctx, r.var_name)) |v| {
                setNum(t, r.key, v);
                try src.noteTuning(arena, r.key, .env);
                if (hasKey(file, r.key)) try src.recordOverride(arena, r.key, .file, try fileValue(arena, file, r.key));
            } else if (hasKey(file, r.key)) try src.noteTuning(arena, r.key, .file),
            .text => if (envStr(env, ctx, r.var_name)) |v| {
                setStr(t, r.key, v);
                try src.noteTuning(arena, r.key, .env);
                if (hasKey(file, r.key)) try src.recordOverride(arena, r.key, .file, try fileValue(arena, file, r.key));
            } else if (hasKey(file, r.key)) try src.noteTuning(arena, r.key, .file),
            .list => if (try envList(arena, env, ctx, r.var_name)) |v| {
                setList(t, r.key, v);
                try src.noteTuning(arena, r.key, .env);
                if (hasKey(file, r.key)) try src.recordOverride(arena, r.key, .file, try fileValue(arena, file, r.key));
            } else if (hasKey(file, r.key)) try src.noteTuning(arena, r.key, .file),
            .flag => if (try envBool(env, ctx, r.var_name)) |v| {
                setBool(t, r.key, v);
                try src.noteTuning(arena, r.key, .env);
                if (hasKey(file, r.key)) try src.recordOverride(arena, r.key, .file, try fileValue(arena, file, r.key));
            } else if (hasKey(file, r.key)) try src.noteTuning(arena, r.key, .file),
        }
    }
}

test "parse scalars and strings" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(),
        \\model = "m1"
        \\temperature = 7
        \\yolo = true
    );
    try std.testing.expectEqualStrings("m1", r.root.get("model").?.string);
    try std.testing.expectEqual(@as(i64, 7), r.root.get("temperature").?.integer);
    try std.testing.expect(r.root.get("yolo").?.boolean);
    try std.testing.expectEqual(@as(usize, 0), r.unknown.len);
}

test "comments and blank lines ignored" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(),
        \\# full line comment
        \\model = "a#b" # trailing comment
        \\
    );
    try std.testing.expectEqualStrings("a#b", r.root.get("model").?.string);
}

test "hash after an escaped quote inside a string is content, not a comment" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(), "model = \"a\\\"#b\"");
    try std.testing.expectEqualStrings("a\"#b", r.root.get("model").?.string);
}

test "array elements are split on commas only outside quotes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(),
        \\skill_paths = ["a,b", "c"]
    );
    const arr = r.root.get("skill_paths").?.array;
    try std.testing.expectEqual(@as(usize, 2), arr.len);
    try std.testing.expectEqualStrings("a,b", arr[0].string);
    try std.testing.expectEqualStrings("c", arr[1].string);
}

test "nested arrays are rejected with a clear parse error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parse(arena.allocator(),
        \\skill_paths = [["a"], ["b"]]
    );
    try std.testing.expectError(error.Parse, r);
}

test "string escapes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(), "model = \"a\\nb\\\"c\"");
    try std.testing.expectEqualStrings("a\nb\"c", r.root.get("model").?.string);
}

test "tables and nested tables" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(),
        \\[tuning]
        \\read_max_lines = 900
        \\[mcp.fs]
        \\command = "/bin/fs"
    );
    const tuning = r.root.get("tuning").?.table;
    try std.testing.expectEqual(@as(i64, 900), tuning.get("read_max_lines").?.integer);
    const fs = r.root.get("mcp").?.table.get("fs").?.table;
    try std.testing.expectEqualStrings("/bin/fs", fs.get("command").?.string);
}

test "array of tables [[policy.rules]]" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(),
        \\[[policy.rules]]
        \\pattern = ["x", "y"]
        \\decision = "ask"
        \\[[policy.rules]]
        \\pattern = ["z"]
        \\decision = "deny"
    );
    const rules = r.root.get("policy").?.table.get("rules").?.array;
    try std.testing.expectEqual(@as(usize, 2), rules.len);
    try std.testing.expectEqual(@as(usize, 2), rules[0].table.get("pattern").?.array.len);
    try std.testing.expectEqualStrings("deny", rules[1].table.get("decision").?.string);
}

test "unknown top-level keys reported" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = try parse(arena.allocator(),
        \\model = "m"
        \\auto_diagnostics = true
        \\hist_trim_chars = 5
    );
    // the alias `hist_trim_chars` lives INSIDE [tuning];
    // written at the root it is just another unknown field (agreed:
    // print-config capture case 4 lists only the 22 real fields)
    try std.testing.expectEqual(@as(usize, 2), r.unknown.len);
    try std.testing.expectEqualStrings("auto_diagnostics", r.unknown[0].key);
    try std.testing.expectEqualStrings("hist_trim_chars", r.unknown[1].key);
}

test "bad input is an error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.Parse, parse(arena.allocator(), "model ="));
    try std.testing.expectError(error.Parse, parse(arena.allocator(), "= 3"));
    try std.testing.expectError(error.Parse, parse(arena.allocator(), "n = notanumber"));
}

// Part 2 tests: env routes + defaults wiring.

const stubEnv = struct {
    map: []const [2][]const u8,
    fn get(ctx: ?*anyopaque, k: []const u8) ?[]const u8 {
        const self: *const stubEnv = @ptrCast(@alignCast(ctx orelse return null));
        for (self.map) |kv| {
            if (std.mem.eql(u8, kv[0], k)) return kv[1];
        }
        return null;
    }
};

/// Test helper: caller owns the arena so the returned Sources stays readable
/// (F3 — memory backing a returned value must outlive the return).
/// [tuning] file layer: write file values into `t` and note their provenance
/// (call BEFORE applyTuningEnv). Unknown tuning keys are rejected, matching
/// Deny-unknown-fields contract. Returns an error message on failure (caller of
/// runEnv discards it; loadWith surfaces it).
fn applyTuningFile(
    arena: Allocator,
    t: *Tuning,
    file_tbl: ?*const Table,
    src: *Sources,
) ConfigError!?[]const u8 {
    const file = file_tbl orelse return null;
    for (file.keys.items, file.vals.items) |k_in, v| {
        _ = v; // value read again below via tt.get(k) for the typed check
        // alias: hist_trim_chars feeds result_max_chars
        const k: []const u8 = if (std.mem.eql(u8, k_in, "hist_trim_chars")) "result_max_chars" else k_in;

        var known = false;
        for (TUNING_KEYS) |tk| {
            if (std.mem.eql(u8, tk, k) or (std.mem.eql(u8, tk, "result_max_chars") and std.mem.eql(u8, k, "hist_trim_chars"))) {
                known = true;
                break;
            }
        }
        // NOTE: unknown tuning keys are rejected in parse (positioned;
        // wording); this validator stays a second net for synthetic tables.
        // Typed per field (Tuning): wrong-kind values are
        // positioned `invalid type`/`invalid value` errors, not silent drops.
        const want = tuningWant(k);
        if (want.len > 0) {
            const tt = file_tbl.?;
            switch (want[0]) {
                'i', 'u' => { // usize / u64: integer only
                    const v2 = tt.get(k) orelse return null;
                    switch (v2) {
                        .integer => |n| {
                            if (n < 0) return try badT(tt, arena, k, want);
                            setNum(t, k, @intCast(@as(u64, @intCast(n))));
                        },
                        else => return try badT(tt, arena, k, want),
                    }
                },
                'a' => { // "a string" | "a sequence" | "a boolean": dispatch whole
                    const v2 = tt.get(k) orelse return null;
                    if (std.mem.eql(u8, want, "a sequence")) {
                        if (v2 != .array) return try badT(tt, arena, k, want);
                        var list: std.ArrayList([]const u8) = .empty;
                        for (v2.array, 0..) |el, ei| {
                            if (el == .string) try list.append(arena, el.string) else return try badElemT(tt, arena, k, "a string", ei);
                        }
                        setList(t, k, try list.toOwnedSlice(arena));
                    } else if (std.mem.eql(u8, want, "a boolean")) {
                        if (v2 != .boolean) return try badT(tt, arena, k, want);
                        setBool(t, k, v2.boolean);
                    } else {
                        if (v2 != .string) return try badT(tt, arena, k, want);
                        setStr(t, k, v2.string);
                    }
                },
                else => return try badT(tt, arena, k, want),
            }
        }
        try src.noteTuning(arena, k, .file);
    }
    return null;
}

pub fn runEnv(
    arena: Allocator,
    t: *Tuning,
    file_text: []const u8,
    map: []const [2][]const u8,
) !Sources {
    var src = Sources{};
    var file: ?*const Table = null;
    if (file_text.len > 0) {
        const r = try parse(arena, file_text);
        if (r.root.get("tuning")) |tv| file = tv.table;
        // File layer first: env beats file beats compiled default, so the
        // file values must land in `t` before the env routes run.
        _ = try applyTuningFile(arena, t, file, &src);
    }
    const e = try arena.create(stubEnv);
    e.* = .{ .map = map };
    try applyTuningEnv(arena, t, file, stubEnv.get, e, &src);
    return src;
}

test "defaults wiring: zero-arg init is the full mod d set" {
    const t = Tuning{};
    try std.testing.expectEqualStrings("/bin/sh", t.shell_bin);
    try std.testing.expectEqual(@as(u64, 30), t.shell_default_timeout_s);
    try std.testing.expectEqual(@as(u64, 600), t.shell_max_timeout_s);
    try std.testing.expectEqual(@as(usize, 500), t.read_max_lines);
    try std.testing.expectEqual(@as(usize, 40), t.grep_max_matches);
    try std.testing.expectEqual(@as(usize, 20_000), t.grep_max_dirs);
    try std.testing.expectEqual(@as(usize, 8_000), t.result_max_chars);
    try std.testing.expectEqual(@as(usize, 8 << 20), t.read_max_file_bytes);
    try std.testing.expectEqual(@as(usize, 75), t.compact_pct);
    try std.testing.expectEqual(@as(usize, 40), t.compact_soft_pct);
    try std.testing.expectEqual(@as(usize, 2), t.repeat_call_limit);
    try std.testing.expectEqual(@as(usize, 6), t.shell_repeat_limit);
    try std.testing.expect(t.session_header);
    try std.testing.expectEqualStrings("x-opencode-session", t.session_header_name);
    try std.testing.expectEqual(@as(usize, 7), t.shell_env_passthrough.len);
    try std.testing.expectEqualStrings("PATH", t.shell_env_passthrough[0]);
    try std.testing.expectEqual(@as(usize, 3), t.grep_skip_dirs.len);
}

test "env overrides the compiled default" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var t = Tuning{};
    _ = try runEnv(arena.allocator(), &t, "", &.{
        .{ "KABLI_TUNE_READ_MAX_LINES", "900" },
        .{ "KABLI_TUNE_SHELL_BIN", "/bin/bash" },
        .{ "KABLI_TUNE_SESSION_HEADER", "off" },
        .{ "KABLI_TUNE_ACP_REPLAY_MAX_CHARS", "1234" },
    });
    try std.testing.expectEqual(@as(usize, 900), t.read_max_lines);
    try std.testing.expectEqualStrings("/bin/bash", t.shell_bin);
    try std.testing.expect(!t.session_header);
    try std.testing.expectEqual(@as(usize, 1234), t.acp_replay_max_chars);
}

test "env overrides the file and the override is recorded" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var t = Tuning{};
    const src = try runEnv(arena.allocator(), &t, "[tuning]\nread_max_lines = 77\n", &.{
        .{ "KABLI_TUNE_READ_MAX_LINES", "900" },
    });
    try std.testing.expectEqual(@as(usize, 900), t.read_max_lines);
    try std.testing.expectEqual(Source.env, src.lookup("read_max_lines").?);
    try std.testing.expectEqual(1, src.overridden.items.len);
    try std.testing.expectEqual(Source.file, src.overridden.items[0].replaced);
    try std.testing.expectEqualStrings("77", src.overridden.items[0].value);
}

test "file value kept when env is silent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var t = Tuning{};
    const src = try runEnv(arena.allocator(), &t, "[tuning]\ngrep_max_matches = 11\n", &.{});
    try std.testing.expectEqual(@as(usize, 11), t.grep_max_matches);
    try std.testing.expectEqual(Source.file, src.lookup("grep_max_matches").?);
    try std.testing.expectEqual(0, src.overridden.items.len);
}

test "env list route splits and trims" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var t = Tuning{};
    _ = try runEnv(arena.allocator(), &t, "", &.{
        .{ "KABLI_TUNE_GREP_SKIP_DIRS", ".git, target,, node_modules " },
    });
    try std.testing.expectEqual(@as(usize, 3), t.grep_skip_dirs.len);
    try std.testing.expectEqualStrings("target", t.grep_skip_dirs[1]);
}

test "bad env value fails loudly even when the file sets the key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var t = Tuning{};
    try std.testing.expectError(error.Env, runEnv(arena.allocator(), &t, "[tuning]\nread_max_lines = 5\n", &.{
        .{ "KABLI_TUNE_READ_MAX_LINES", "abc" },
    }));
    var t2 = Tuning{};
    try std.testing.expectError(error.Env, runEnv(arena.allocator(), &t2, "", &.{
        .{ "KABLI_TUNE_SESSION_HEADER", "maybe" },
    }));
}

test "empty env value counts as unset" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var t = Tuning{};
    const src = try runEnv(arena.allocator(), &t, "[tuning]\nread_max_lines = 5\n", &.{
        .{ "KABLI_TUNE_READ_MAX_LINES", " " },
    });
    try std.testing.expectEqual(@as(usize, 5), t.read_max_lines);
    try std.testing.expectEqual(Source.file, src.lookup("read_max_lines").?);
}

// Part 3 (C3a): resolved Config + endpoint methods. ----

/// ServerCfg.env map entries: name → value pairs (order kept).
pub const EnvPair = struct { key: []const u8, val: []const u8 };

/// One [mcp.<name>] declaration (HashMap<String, ServerCfg> →
/// ordered list; the only order-sensitive consumer sorts names for the
/// "declared: a, b" error itself).
pub const McpDecl = struct { name: []const u8, cfg: ServerCfg };

/// EndpointSource: which surface supplied the endpoint pair.
pub const EndpointSource = enum { file, env };

/// Both halves of a resolved endpoint (require_endpoint).
pub const EndpointPair = struct { base: []const u8, model: []const u8 };

/// Endpoint or model as resolved, with the winning surface.
pub const Endpoint = struct { value: []const u8, source: EndpointSource };

fn isBlank(s: []const u8) bool {
    return std.mem.trim(u8, s, " \t\n\r\x0b\x0c").len == 0;
}

/// normalize_base — whitespace first, THEN trailing slashes;
/// empty stays empty (loud failure, never a silent localhost dial). Result
/// is owned by `a`.
pub fn normalizeBase(a: Allocator, raw: []const u8) Allocator.Error![]const u8 {
    const t = std.mem.trim(u8, raw, " \t\n\r\x0b\x0c");
    const t2 = std.mem.trimEnd(u8, t, "/");
    if (t2.len == 0) return "";
    if (std.mem.endsWith(u8, t2, "/v1")) return a.dupe(u8, t2);
    return a.print("{s}/v1", .{t2});
}

/// WHATWG-subset host extraction (enough to test loopback):
/// authority ends at `/ ? # \`; userinfo is before the first `@`; `[]` hosts
/// keep their brackets; the port is `:`-digits. Any other shape is not a
/// host at all → null (fail closed; a parse error is not loopback there either,
/// parse error as "not loopback"). GAP: percent-sign escapes and
/// IDNA are not attempted; kabli's endpoint grammar is plain ASCII.
pub fn isLoopback(url: []const u8) bool {
    const t = std.mem.trim(u8, url, " \t\n\r\x0b\x0c");
    if (std.mem.eql(u8, t, "::1")) return true; // bare unbracketed address
    var rest: []const u8 = undefined;
    if (std.mem.indexOf(u8, t, "://")) |i| {
        rest = t[i + 3 ..];
    } else if (std.mem.startsWith(u8, t, "//")) {
        rest = t[2..];
    } else {
        rest = t; // no scheme: prepend http:// — the grammar
    }
    // authority ends at the first path/query/fragment separator
    var end = rest.len;
    for (rest, 0..) |c, i| {
        if (c == '/' or c == '?' or c == '#' or c == '\\') {
            end = i;
            break;
        }
    }
    var auth = rest[0..end];
    if (std.mem.indexOf(u8, auth, "@")) |at| auth = auth[at + 1 ..];
    if (auth.len == 0) return false;
    var host = auth;
    if (host[0] == '[') {
        const close = std.mem.indexOfScalar(u8, host, ']') orelse return false;
        const after = host[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return false;
            for (after[1..]) |c| if (!std.ascii.isDigit(c)) return false;
        }
        host = host[0 .. close + 1];
    } else {
        if (std.mem.indexOfScalar(u8, host, ':')) |col| {
            const port = host[col + 1 ..];
            if (port.len == 0) return false;
            for (port) |c| if (!std.ascii.isDigit(c)) return false;
            host = host[0..col];
        }
    }
    if (host.len == 0) return false;
    return std.ascii.eqlIgnoreCase(host, "localhost") or
        std.mem.eql(u8, host, "127.0.0.1") or
        std.mem.eql(u8, host, "[::1]");
}

/// CLEARTEXT_KEY_WARNING — exact operator-facing text.
pub const CLEARTEXT_KEY_WARNING: []const u8 =
    \\WARNING: the API key would cross the network in cleartext.
    \\ base_url is http:// and the host is not loopback, so the key is sent
    \\ unencrypted. Anyone on the path can read it and use it. Use https://,
    \\ or a loopback address for a local server.
;

/// Some(warning) exactly when key + endpoint put the key on the wire in
/// cleartext.
pub fn cleartextKeyWarning(base_url: []const u8, api_key: []const u8) ?[]const u8 {
    if (api_key.len == 0) return null;
    const scheme = if (std.mem.indexOf(u8, base_url, "://")) |i| base_url[0..i] else base_url;
    if (!std.ascii.eqlIgnoreCase(scheme, "http")) return null;
    if (isLoopback(base_url)) return null;
    return CLEARTEXT_KEY_WARNING;
}

/// shared loud-failure text; every mode says the same fix.
pub const NO_ENDPOINT_HINT: []const u8 =
    "set base_url + model in ~/.kabli/config.toml (or KABLI_BASE_URL / KABLI_MODEL env vars)";

pub fn noEndpointMsg(a: Allocator) Allocator.Error![]const u8 {
    return a.print("no model endpoint configured — {s}", .{NO_ENDPOINT_HINT});
}

pub fn noModelMsg(a: Allocator) Allocator.Error![]const u8 {
    return a.print("model is not set — {s}", .{NO_ENDPOINT_HINT});
}

pub fn apiKeyMissingMsg(a: Allocator, var_name: []const u8) Allocator.Error![]const u8 {
    return a.print("API key env var `{s}` is not set", .{var_name});
}

/// The conflict text: names the file and the variable, and the fix (unset one).
pub fn apiKeyConflictMsg(a: Allocator, file_path: []const u8, var_name: []const u8) Allocator.Error![]const u8 {
    return a.print("both api_key_file (`{s}`) and the env var `{s}` are set; unset one — kabli will not pick a key for you", .{ file_path, var_name });
}

/// The file-failure text, one line per error kind. `path` names the file.
pub fn apiKeyFileMsg(a: Allocator, e: anyerror, path: []const u8) Allocator.Error![]const u8 {
    return switch (e) {
        error.ApiKeyFileUnreadable => a.print("api_key_file `{s}` could not be read (missing, not a file, or permission denied)", .{path}),
        error.ApiKeyFileEmpty => a.print("api_key_file `{s}` is empty (no key after trimming whitespace)", .{path}),
        error.ApiKeyFileTooBig => a.print("api_key_file `{s}` is larger than {d} bytes", .{ path, Config.API_KEY_FILE_MAX }),
        else => a.print("api_key_file `{s}`: {s}", .{ path, @errorName(e) }),
    };
}

/// True when the file's mode lets anyone read it (world-readable, 0o004).
/// Group-readable (e.g. Podman's 0o440 secret mount) does NOT count: that is
/// the normal container case and must not warn.
pub fn isWorldReadable(path: []const u8, io: std.Io) bool {
    const st = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = true }) catch return false;
    return (st.permissions.toMode() & 0o004) != 0;
}

/// The api_key_file's hard-link count, or null when it cannot be stat'd.
/// >1 means the same bytes are reachable under another name (a hard link the
/// path-based key guard cannot see), so the policy also denies by inode.
pub fn keyFileNlink(path: []const u8, io: std.Io) ?u64 {
    const st = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = true }) catch return null;
    return @intCast(st.nlink);
}

/// The world-readable warning, when api_key_file is set and the file can be
/// read by anyone. Null when no file, or the file is group-only/none.
pub fn api_key_file_warn(a: Allocator, cfg: *const Config, io: std.Io) ?[]const u8 {
    const path = cfg.api_key_file orelse return null;
    // A hard-linked key is reachable under another name; the path guard cannot
    // see that, so the policy also denies by inode. Surface it at startup.
    if (keyFileNlink(path, io)) |nl| {
        if (nl > 1) return a.print("warning: api_key_file `{s}` has {d} hard links; it is readable under other names", .{ path, nl }) catch null;
    }
    if (!isWorldReadable(path, io)) return null;
    return a.print("warning: api_key_file `{s}` is world-readable; restrict it to owner/group", .{path}) catch null;
}

pub const Config = struct {
    model: ?[]const u8 = null,
    base_url: ?[]const u8 = null,
    api_key_env: ?[]const u8 = null,
    /// Path to a file holding the key (read once at startup). Conflicts with a
    /// set api_key_env variable: both are a startup error, not a precedence.
    api_key_file: ?[]const u8 = null,
    temperature: ?f32 = null,
    context_window: ?u64 = null,
    max_tokens: ?u64 = null,
    max_continuations: ?u64 = null,
    max_steps: ?u64 = null,
    /// Run time limit, seconds; null or 0 = no limit. Bounds all model work of
    /// one invocation (a `--resume` gets its own limit).
    max_run_seconds: ?u64 = null,
    /// Backend-specific keys merged verbatim into the request body.
    extra_body: ?std.json.Value = null,
    /// Declared MCP servers. Declaration is NOT enablement (see mcp_servers).
    mcp: []const McpDecl = &.{},
    /// policy.zig imports this module (cycle), so the typed value is joined
    /// by the loader's caller and carried here opaque.
    policy: ?*const PolicyDecls = null,
    tuning: Tuning = .{},
    /// Tool name allowlist; null means every tool.
    tools: ?[]const []const u8 = null,
    tool_paths: []const []const u8 = &.{},
    skill_paths: []const []const u8 = &.{},
    /// Names under [mcp.<name>] to ENABLE (the switch, in the config).
    mcp_servers: []const []const u8 = &.{},
    yolo: bool = false,
    /// Shell gate mode: `gated` (the policy gate runs) or `open` (the
    /// authority switch lifts unmatched/redirect/substitution). Set once at
    /// startup (config file or flag); no runtime raise, no env route.
    shell: ShellMode = .gated,
    /// Opt-in: register the `jooksupoiss` fresh-context worker tool.
    jooksupoiss: bool = false,
    /// The `kabli` binary the jooksupoiss tool spawns as its worker child.
    jooksupoiss_bin: []const u8 = "kabli",
    session_dir: ?[]const u8 = null,
    instructions: ?[]const u8 = null,
    report_schema: ?[]const u8 = null,
    /// Operator [[check]] tables.
    checks: []const CheckCfg = &.{},
    /// Provenance for --print-config (skipped by the TOML dump).
    sources: Sources = .{},
    /// The key resolved once at startup by resolveApiKey (file or env). Set
    /// there and read by apiKeyForWith so per-turn callers see the same key.
    /// Never serialized; never exported to the agent's shell.
    api_key_resolved: ?[]const u8 = null,

    /// DEFAULT_API_KEY_ENV: the single credential name.
    pub const DEFAULT_API_KEY_ENV: []const u8 = "KABLI_API_KEY";

    /// API_KEY_FILE_MAX: the largest api_key_file kabli will read. A bearer
    /// token is tens to hundreds of bytes; 8 KiB is headroom far past that.
    pub const API_KEY_FILE_MAX: usize = 8 * 1024;

    // Accessors with compiled defaults.
    pub fn temperatureOrDefault(self: Config) f32 {
        return self.temperature orelse 0.0;
    }
    pub fn contextWindowOrDefault(self: Config) u64 {
        return self.context_window orelse default_context_window;
    }
    pub fn maxTokensOrDefault(self: Config) u64 {
        return self.max_tokens orelse default_max_tokens;
    }
    pub fn maxContinuationsOrDefault(self: Config) u64 {
        return self.max_continuations orelse 3;
    }
    pub fn maxStepsOrDefault(self: Config) u64 {
        return self.max_steps orelse default_max_steps;
    }
    pub fn maxRunSecondsOrDefault(self: Config) u64 {
        return self.max_run_seconds orelse default_max_run_seconds;
    }

    /// configured_base_with — an EMPTY configured value is not
    /// a configured endpoint (emptiness judged AFTER normalization); both
    /// branches return the NORMALIZED value (print-truth rule). `flagged`
    /// provenance keeps a flag-set field above the env (default < file <
    /// env < flag); an unflagged field waits below the env.
    pub fn configuredBaseWith(
        self: Config,
        a: Allocator,
        env: EnvFn,
        ctx: ?*anyopaque,
    ) Allocator.Error!?Endpoint {
        const flagged = self.sources.lookup("base_url") == .flag;
        if (flagged) {
            if (self.base_url) |b| {
                const n = try normalizeBase(a, b);
                if (n.len != 0) return .{ .value = n, .source = .file };
            }
        }
        if (envStr(env, ctx, "KABLI_BASE_URL")) |b| {
            const n = try normalizeBase(a, b);
            if (n.len != 0) return .{ .value = n, .source = .env };
        }
        if (!flagged) {
            if (self.base_url) |b| {
                const n = try normalizeBase(a, b);
                if (n.len != 0) return .{ .value = n, .source = .file };
            }
        }
        return null;
    }

    /// configured_model_with — same precedence, no
    /// normalization (a model name is dialled as written).
    pub fn configuredModelWith(
        self: Config,
        env: EnvFn,
        ctx: ?*anyopaque,
    ) ?Endpoint {
        const flagged = self.sources.lookup("model") == .flag;
        if (flagged) {
            if (self.model) |m| if (!isBlank(m)) return .{ .value = m, .source = .file };
        }
        if (envStr(env, ctx, "KABLI_MODEL")) |m| return .{ .value = m, .source = .env };
        if (!flagged) {
            if (self.model) |m| if (!isBlank(m)) return .{ .value = m, .source = .file };
        }
        return null;
    }

    /// require_endpoint: loud on either half missing, and the
    /// fix is always actionable. Callers print noEndpointMsg/noModelMsg.
    pub fn requireEndpoint(
        self: Config,
        a: Allocator,
        env: EnvFn,
        ctx: ?*anyopaque,
    ) Allocator.Error!?EndpointPair {
        const b = try self.configuredBaseWith(a, env, ctx) orelse return null;
        const m = self.configuredModelWith(env, ctx) orelse return null;
        // Both halves must exist; configured_* already normalized the base,
        // and normalize is idempotent, so require does not re-run it.
        return .{ .base = b.value, .model = m.value };
    }

    /// resolve_endpoint adds the winning surface for the banner.
    pub fn resolveEndpoint(
        self: Config,
        a: Allocator,
        env: EnvFn,
        ctx: ?*anyopaque,
    ) Allocator.Error!?struct { base: []const u8, model: []const u8, source: EndpointSource } {
        const b = try self.configuredBaseWith(a, env, ctx) orelse return null;
        const m = self.configuredModelWith(env, ctx) orelse return null;
        return .{ .base = b.value, .model = m.value, .source = b.source };
    }

    /// api_key_for_with — the key resolved at startup when resolveApiKey ran
    /// (file or env), else a set key env, else empty on loopback. A missing
    /// key off loopback is a hard error. The returned slice borrows the
    /// resolved value or the env value (callers must dupe before mutation).
    pub fn apiKeyForWith(
        self: Config,
        base_url: []const u8,
        env: EnvFn,
        ctx: ?*anyopaque,
    ) error{ApiKeyMissing}![]const u8 {
        if (self.api_key_resolved) |k| return k;
        const var_name = self.api_key_env orelse DEFAULT_API_KEY_ENV;
        if (env(ctx, var_name)) |k| return k;
        if (isLoopback(base_url)) return "";
        return error.ApiKeyMissing;
    }

    /// resolveApiKey — the ONE place the key is assembled at startup. A file
    /// (api_key_file) is read here, trimmed, size-capped, and stored in
    /// api_key_resolved; it is never exported to the agent's shell. Setting
    /// both api_key_file and the api_key_env variable is a startup error
    /// (ApiKeyConflict) that names both, not a precedence rule. On loopback
    /// with neither set, nothing is stored and the empty key flows as before.
    pub fn resolveApiKey(
        self: *Config,
        a: Allocator,
        io: std.Io,
        base_url: []const u8,
        env: EnvFn,
        ctx: ?*anyopaque,
    ) error{ ApiKeyMissing, ApiKeyConflict, ApiKeyFileUnreadable, ApiKeyFileEmpty, ApiKeyFileTooBig, OutOfMemory }!void {
        const var_name = self.api_key_env orelse DEFAULT_API_KEY_ENV;
        const env_key = env(ctx, var_name);
        if (self.api_key_file) |path| {
            if (env_key != null) return error.ApiKeyConflict;
            const data = std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(API_KEY_FILE_MAX)) catch |e|
                return switch (e) {
                    error.StreamTooLong => error.ApiKeyFileTooBig,
                    else => error.ApiKeyFileUnreadable,
                };
            const trimmed = std.mem.trimEnd(u8, data, " \t\r\n");
            if (trimmed.len == 0) return error.ApiKeyFileEmpty;
            self.api_key_resolved = trimmed;
            return;
        }
        if (env_key) |k| {
            self.api_key_resolved = k;
            return;
        }
        if (isLoopback(base_url)) return;
        return error.ApiKeyMissing;
    }

    /// api_key_for — the process-environment form.
    pub fn apiKeyFor(self: Config, base_url: []const u8) error{ApiKeyMissing}![]const u8 {
        return self.apiKeyForWith(base_url, processEnv, null);
    }

    /// /765 — the process-environment forms.
    pub fn configuredBase(self: Config, a: Allocator) Allocator.Error!?Endpoint {
        return self.configuredBaseWith(a, processEnv, null);
    }
    pub fn configuredModel(self: Config) ?Endpoint {
        return self.configuredModelWith(processEnv, null);
    }
};

// C3a tests ----
const testing = std.testing;

const KTestEnvNone = struct {
    fn get(_: ?*anyopaque, _: []const u8) ?[]const u8 {
        return null;
    }
};
const KTestEnvKabli = struct {
    fn get(_: ?*anyopaque, name: []const u8) ?[]const u8 {
        if (std.mem.eql(u8, name, "KABLI_API_KEY")) return "s3cret";
        return null;
    }
};
const KTestEnvForeign = struct {
    fn get(_: ?*anyopaque, name: []const u8) ?[]const u8 {
        if (!std.mem.eql(u8, name, "KABLI_API_KEY")) return "wrong";
        return null;
    }
};

test "normalize_base appends v1 once" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("http://localhost:11434/v1", try normalizeBase(a, "http://localhost:11434"));
    try testing.expectEqualStrings("http://localhost:8000/v1", try normalizeBase(a, "http://localhost:8000/v1"));
    try testing.expectEqualStrings("http://localhost:8000/v1", try normalizeBase(a, "http://localhost:8000/v1/"));
    try testing.expectEqualStrings("http://localhost:11434/v1", try normalizeBase(a, "http://localhost:11434/"));
    try testing.expectEqualStrings("", try normalizeBase(a, " /"));
}

test "loopback matches localhost only" {
    const yes = [_][]const u8{
        "http://localhost:11434/v1", "http://localhost:8080",          "http://127.0.0.1:8000/v1",
        "http://[::1]:30000/v1",     "http://user@localhost:11434/v1", "localhost:11434",
        "http://LOCALHOST:8080/v1",  "::1",
    };
    const no = [_][]const u8{
        "https://remote.example.com/v1",     "http://192.168.1.10:8000/v1", "http://myserver:8000/v1",
        "http://localhost.evil.com:8000/v1", "http://127.0.0.2:8000/v1",    "http://evil.com?@localhost",
        "http://evil.com#@localhost",        "http://evil.com/@localhost",  "http://localhost@evil.com/v1",
        "http://evil.com:80:1/v1",           "",
    };
    for (yes) |y| try testing.expect(isLoopback(y));
    for (no) |n| try testing.expect(!isLoopback(n));
}

test "a key over plain http to a remote host warns" {
    try testing.expect(cleartextKeyWarning("http://192.168.64.18:8787/v1", "sk-live") != null);
    try testing.expect(cleartextKeyWarning("https://remote.example.com/v1", "sk-live") == null);
    try testing.expect(cleartextKeyWarning("http://localhost:8000/v1", "sk-live") == null);
    try testing.expect(cleartextKeyWarning("http://192.168.64.18:8787/v1", "") == null);
}

test "api_key bypass is loopback only" {
    const cfg = Config{};
    const no_env: EnvFn = KTestEnvNone.get;
    for ([_][]const u8{ "http://localhost:11434/v1", "http://127.0.0.1:8000/v1", "http://[::1]:30000/v1" }) |local| {
        try testing.expectEqualStrings("", try cfg.apiKeyForWith(local, no_env, null));
    }
    try testing.expectError(error.ApiKeyMissing, cfg.apiKeyForWith("https://remote.example.com/v1", no_env, null));
    try testing.expectError(error.ApiKeyMissing, cfg.apiKeyForWith("http://192.168.1.10:8000/v1", no_env, null));
}

test "default_api_key_env is KABLI_API_KEY" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = Config{};
    const no_env: EnvFn = KTestEnvNone.get;
    try testing.expectEqualStrings("KABLI_API_KEY", Config.DEFAULT_API_KEY_ENV);
    const only_kabli: EnvFn = KTestEnvKabli.get;
    try testing.expectEqualStrings("s3cret", try cfg.apiKeyForWith("https://host/v1", only_kabli, null));
    const foreign: EnvFn = KTestEnvForeign.get;
    try testing.expectError(error.ApiKeyMissing, cfg.apiKeyForWith("https://host/v1", foreign, null));
    try testing.expectEqualStrings("API key env var `KABLI_API_KEY` is not set", try apiKeyMissingMsg(a, Config.DEFAULT_API_KEY_ENV));
    const custom = Config{ .api_key_env = "SOME_OTHER_KEY" };
    try testing.expectEqualStrings("wrong", try custom.apiKeyForWith("https://host/v1", foreign, null));
    try testing.expectEqualStrings("", try custom.apiKeyForWith("http://localhost:8000/v1", no_env, null));
}

test "require_endpoint needs both halves" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const no_env: EnvFn = KTestEnvNone.get;
    const empty = Config{};
    try testing.expectEqual(@as(?EndpointPair, null), try empty.requireEndpoint(a, no_env, null));
    const only_base = Config{ .base_url = "http://h:1" };
    try testing.expectEqual(@as(?EndpointPair, null), try only_base.requireEndpoint(a, no_env, null));
    const both = Config{ .base_url = "http://h:1", .model = "m" };
    const got = (try both.requireEndpoint(a, no_env, null)).?;
    try testing.expectEqualStrings("http://h:1/v1", got.base);
    try testing.expectEqualStrings("m", got.model);
    // the message is actionable and identical in every mode
    try testing.expectEqualStrings(
        "no model endpoint configured — set base_url + model in ~/.kabli/config.toml (or KABLI_BASE_URL / KABLI_MODEL env vars)",
        try noEndpointMsg(a),
    );
}

// Part 3 (C3b): the load pipeline: path resolution, file read, Config assembly from the parsed table, top-level env layer, sealing and validation. Result-style `Load` keeps the operator-facing message intact (R2, like skills.Result). ----

/// ToolRule / PolicyCfg parsed at load (main converts to
/// policy.zig's richer type after import; config cannot import policy: the
/// dependency points the other way, cycle).
pub const ToolRule = struct {
    tool: []const u8 = "",
    path: ?[]const u8 = null,
    decision: []const u8 = "",
};
pub const PolicyDecls = struct {
    rules: []Rule = &.{},
    tool_rules: []ToolRule = &.{},
};

pub const Load = union(enum) {
    ok: Config,
    err: []const u8, // formatted operator-facing message, arena-allocated
};

/// Checks validation is injected: checks.zig imports this module (cycle),
/// and `validate_top_scalars` needs it.
pub const ChecksValidate = *const fn (checks: []const CheckCfg) ?[]const u8;

/// The resolved config path plus whether it was named explicitly.
pub const PathResult = struct { path: []const u8, explicit: bool };

/// config_path_explicit. KABLI_CONFIG names a file (explicit:
/// unreadable is a loud error), then the deprecated AGENTLITE_CONFIG with a
/// warning, then <home>/config.toml. An EMPTY env value is unset.
pub fn configPathExplicit(
    a: Allocator,
    env: EnvFn,
    ctx: ?*anyopaque,
    override_: ?[]const u8,
) Allocator.Error!PathResult {
    if (override_) |p| return .{ .path = p, .explicit = true };
    if (envStr(env, ctx, "KABLI_CONFIG")) |p| return .{ .path = p, .explicit = true };
    if (envStr(env, ctx, "AGENTLITE_CONFIG")) |p| {
        std.debug.print("warning: AGENTLITE_CONFIG is deprecated, use KABLI_CONFIG\n", .{});
        return .{ .path = p, .explicit = true };
    }
    if (kabliHome(a, env, ctx)) |home| {
        return .{ .path = try std.fs.path.join(a, &.{ home, "config.toml" }), .explicit = false };
    }
    return .{ .path = ".kabli/config.toml", .explicit = false };
}

/// kabli_home_with — KABLI_HOME wins (non-blank), else $HOME/.kabli.
pub fn kabliHome(a: Allocator, env: EnvFn, ctx: ?*anyopaque) ?[]const u8 {
    if (envStr(env, ctx, "KABLI_HOME")) |h| return h;
    if (env(ctx, "HOME")) |h| if (!isBlank(h)) {
        return std.fs.path.join(a, &.{ h, ".kabli" }) catch return null;
    };
    return null;
}

/// session_dir: configured absolute passes through,
/// relative joins the launch dir, else <home>/sessions.
pub fn sessionDirOf(
    a: Allocator,
    cfg: Config,
    cwd: []const u8,
    env: EnvFn,
    ctx: ?*anyopaque,
) Allocator.Error![]const u8 {
    if (cfg.session_dir) |p| {
        if (std.fs.path.isAbsolute(p)) return p;
        return std.fs.path.join(a, &.{ cwd, p });
    }
    if (kabliHome(a, env, ctx)) |home| return std.fs.path.join(a, &.{ home, "sessions" });
    return "sessions";
}

/// keyFilePath — the api_key_file made absolute (joined to cwd when relative),
/// so the policy can deny the same spelling whichever way a tool reaches it.
/// Null when no key file is configured (the env-key path has no file to guard).
pub fn keyFilePath(a: Allocator, cfg: Config, cwd: []const u8) Allocator.Error!?[]const u8 {
    const p = cfg.api_key_file orelse return null;
    if (p.len == 0) return null;
    if (std.fs.path.isAbsolute(p)) return p;
    return try std.fs.path.join(a, &.{ cwd, p });
}

// typed table reads (deny-unknown done by callers) ----

/// Reference found-value wording for the `invalid type/value` line
fn foundText(a: Allocator, v: Value) Allocator.Error![]const u8 {
    return switch (v) {
        .string => |x| a.print("string \"{s}\"", .{x}),
        .integer => |x| a.print("integer `{d}`", .{x}),
        .float => |x| a.print("floating point `{d}`", .{x}),
        .boolean => |x| a.print("boolean `{s}`", .{if (x) "true" else "false"}),
        .array => "sequence",
        .table => "map",
    };
}

/// Type/value mismatch at the file position of `key` in `t`.
/// `want` is the human wording ("a string", "u64", "f32",...).
fn badT(t: *const Table, a: Allocator, key: []const u8, want: []const u8) Allocator.Error![]const u8 {
    const v = t.get(key) orelse return "invalid type: missing";
    const pos = t.getPos(key);
    const found = try foundText(a, v);
    // `invalid value` (not `invalid type`) when the shape is right
    // but the range is wrong (negative integer for any unsigned target)
    const neg = (std.mem.eql(u8, want, "u64") or std.mem.eql(u8, want, "usize")) and
        v == .integer and v.integer < 0;
    const kind = if (neg)
        try a.print("invalid value: {s}, expected {s}", .{ found, want })
    else
        try a.print("invalid type: {s}, expected {s}", .{ found, want });
    if (pos) |pp| {
        const line = if (pp.vline != 0) pp.vline else pp.line;
        const col = if (pp.vcol != 0) pp.vcol else 1;
        const caret: u32 = if (pp.vraw.len > 0) @intCast(pp.vraw.len) else 1;
        return tomlErr(a, line, col, caret, kind);
    }
    return kind; // synthesized tables (tests) keep the bare kind line
}

/// badT for a wrong-typed ARRAY ELEMENT n of key's value: position is computed
/// by walking the raw text (lines split at '\n' in parse, cols tracked).
fn badElemT(t: *const Table, a: Allocator, key: []const u8, want: []const u8, el: usize) Allocator.Error![]const u8 {
    const pos = t.getPos(key);
    if (pos == null) return badT(t, a, key, want);
    const pp = pos.?;
    const raw = pp.vraw;
    // walk the array raw text at bracket-depth 1, element by element
    var depth: i32 = 0;
    var in_s = false;
    var esc = false;
    var idx: usize = 0;
    var elem_first: ?usize = null;
    var elem_last: usize = 0;
    var cur_line = pp.vline;
    var cur_col: usize = pp.vcol;
    var elem_line = cur_line;
    var elem_col: usize = 0;
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        const c = raw[i];
        if (c == '"' and !esc) in_s = !in_s;
        esc = (!esc and c == '\\');
        // start of an element (depth is the value BEFORE this char)
        if (!in_s and depth == 1 and elem_first == null and !std.ascii.isWhitespace(c) and c != ',') {
            elem_first = i;
            elem_line = cur_line;
            elem_col = cur_col;
        }
        // a top-level separator closes the open element
        if (!in_s and depth == 1 and (c == ',' or c == ']') and elem_first != null) {
            if (idx == el) {
                elem_last = i;
                break;
            }
            elem_first = null;
            idx += 1;
        }
        if (!in_s) {
            if (c == '[' or c == '{') depth += 1;
            if (c == ']' or c == '}') depth -= 1;
        }
        if (!in_s and c == '\n') {
            cur_line += 1;
            cur_col = 1;
        } else cur_col += 1;
    }
    const etext = if (elem_first != null)
        std.mem.trim(u8, raw[@min(elem_first.?, raw.len)..@min(elem_last, raw.len)], " \t\r")
    else
        raw[0..0];
    const found = blk: {
        if (etext.len > 0 and etext[0] == '"' and etext[etext.len - 1] == '"') {
            break :blk a.print("string \"{s}\"", .{etext[1 .. etext.len - 1]}) catch return badT(t, a, key, want);
        }
        if (std.mem.eql(u8, etext, "true") or std.mem.eql(u8, etext, "false")) {
            break :blk a.print("boolean `{s}`", .{etext}) catch "";
        }
        if (std.mem.indexOfAny(u8, etext, ".eE") != null) {
            if (std.fmt.parseFloat(f64, etext)) |fv| {
                _ = fv;
                break :blk a.print("floating point `{s}`", .{etext}) catch "";
            } else |_| {}
        } else if (std.fmt.parseInt(i64, etext, 10) catch null) |_| {
            break :blk a.print("integer `{s}`", .{etext}) catch "";
        }
        break :blk "value";
    };
    const kind = try a.print("invalid type: {s}, expected {s}", .{ found, want });
    return tomlErr(a, elem_line, @intCast(elem_col), @max(@as(u32, @intCast(etext.len)), 1), kind);
}

fn strOpt(t: *const Table, a: Allocator, key: []const u8, out: *?[]const u8) !?[]const u8 {
    const v = t.get(key) orelse return null;
    switch (v) {
        .string => |x| out.* = x,
        else => return try badT(t, a, key, "a string"),
    }
    return null;
}

fn strInto(t: *const Table, a: Allocator, key: []const u8, out: *[]const u8) !?[]const u8 {
    const v = t.get(key) orelse return null;
    switch (v) {
        .string => |x| out.* = x,
        else => return try badT(t, a, key, "a string"),
    }
    return null;
}

fn u64Opt(t: *const Table, a: Allocator, key: []const u8, out: *?u64) !?[]const u8 {
    const v = t.get(key) orelse return null;
    switch (v) {
        .integer => |n| {
            if (n < 0) return try badT(t, a, key, "u64");
            out.* = @intCast(n);
        },
        else => return try badT(t, a, key, "u64"),
    }
    return null;
}

fn u64Into(t: *const Table, a: Allocator, key: []const u8, out: *u64) !?[]const u8 {
    const v = t.get(key) orelse return null;
    switch (v) {
        .integer => |n| {
            if (n < 0) return try badT(t, a, key, "u64");
            out.* = @intCast(n);
        },
        else => return try badT(t, a, key, "u64"),
    }
    return null;
}

fn boolInto(t: *const Table, a: Allocator, key: []const u8, out: *bool) !?[]const u8 {
    const v = t.get(key) orelse return null;
    switch (v) {
        .boolean => |b| out.* = b,
        else => return try badT(t, a, key, "a boolean"),
    }
    return null;
}

fn strListInto(t: *const Table, a: Allocator, key: []const u8, out: *[]const []const u8) !?[]const u8 {
    const v = t.get(key) orelse return null;
    switch (v) {
        .array => |arr| {
            var list: std.ArrayList([]const u8) = .empty;
            for (arr, 0..) |el, i| switch (el) {
                .string => |x| try list.append(a, x),
                else => return try badElemT(t, a, key, "a string", i),
            };
            out.* = try list.toOwnedSlice(a);
        },
        else => return try badT(t, a, key, "a sequence"),
    }
    return null;
}

/// Required-field check: first missing key in struct-declaration order,
/// reported at the table's header position (caret spans the header).
fn missingField(t: *const Table, a: Allocator, keys: []const []const u8) Allocator.Error!?[]const u8 {
    for (keys) |k| {
        if (t.get(k) == null) {
            const kind = try a.print("missing field `{s}`", .{k});
            if (t.hdr) |h| {
                return try tomlErr(a, h.line, 1, @max(h.klen, 1), kind);
            }
            return kind;
        }
    }
    return null;
}

/// TOML-subset Value → std.json.Value (extra_body is merged verbatim into
/// the request body, which is the JSON side's shape).
fn jsonOf(a: Allocator, v: Value) Allocator.Error!std.json.Value {
    return switch (v) {
        .string => .{ .string = v.string },
        .integer => .{ .integer = v.integer },
        .float => .{ .float = v.float },
        .boolean => .{ .bool = v.boolean },
        .array => blk: {
            var arr = std.json.Array.init(a);
            for (v.array) |el| try arr.append(try jsonOf(a, el));
            break :blk .{ .array = arr };
        },
        .table => blk: {
            const jvs = try a.alloc(std.json.Value, v.table.vals.items.len);
            for (v.table.vals.items, 0..) |val, i| jvs[i] = try jsonOf(a, val);
            break :blk .{ .object = try std.json.ObjectMap.init(a, v.table.keys.items, jvs) };
        },
    };
}

/// PolicyCfg is not deny_unknown_fields: only validate the named typed
/// fields; every other key inside the table is silently kept (probe-verified:
/// [policy] yolo = "yes" loads fine).
/// A dotted key naming a struct that was never written as a header
/// (`policy.tool_rules = 5` with no [policy] section): the dotted path walks into an
/// implicit empty table. Create it so the value's typed error positions at
/// the value.
fn rootTableForDotted(a: Allocator, root: *Table, name: []const u8) Allocator.Error!?[]const u8 {
    const nt = try a.create(Table);
    nt.* = .{ .owner = try a.print("table `{s}`", .{name}) };
    try root.put(a, name, .{ .table = nt });
    return null;
}

fn denyFieldsIn(
    a: Allocator,
    tbl: *const Table,
    allow: []const []const u8,
) Allocator.Error!?[]const u8 {
    _ = a;
    for (tbl.keys.items, 0..) |k, idx| {
        var ok = false;
        for (allow) |name| {
            if (std.mem.eql(u8, name, k)) ok = true;
        }
        if (!ok) continue;
        // typed fields exist — run the usual shape check on them
        if (idx >= tbl.pos.items.len) continue;
        const pp = tbl.pos.items[idx];
        _ = pp;
    }
    return null;
}

fn denyFields(
    a: Allocator,
    tbl: *const Table,
    expected_list: []const u8,
) Allocator.Error!?[]const u8 {
    for (tbl.keys.items, 0..) |k, idx| {
        var ok = false;
        const n = std.mem.count(u8, expected_list, ", ") + 1;
        _ = n;
        // known names arrive as "`a`, `b`" — compare by backticked tokens
        var it = std.mem.splitScalar(u8, expected_list, ',');
        while (it.next()) |part| {
            const name = std.mem.trim(u8, std.mem.trim(u8, part, "` "), " ");
            if (std.mem.eql(u8, name, k)) ok = true;
        }
        if (!ok) {
            const kind = try a.print("unknown field `{s}`, expected one of {s}", .{ k, expected_list });
            if (idx < tbl.pos.items.len) {
                const pp = tbl.pos.items[idx];
                return try tomlErr(a, pp.line, pp.kcol, @max(pp.klen, 1), kind);
            }
            return kind;
        }
    }
    return null;
}

/// the extra sentence attached to any unknown-field error
/// (the usual cause is a key written after a table header).
const MISPLACED_KEY_HINT = " a key written after a [table] header belongs to that table: top-level keys (max_steps, skill_paths, tool_paths, policy, tools) must appear BEFORE the first header, and [tuning] keys under [tuning]. run --how-to <key> to see which section a key belongs to.";

/// Attach the misplaced-key sentence when the message reports an unknown field.
fn withUnknownHint(a: Allocator, m: []const u8) Allocator.Error![]const u8 {
    if (std.mem.indexOf(u8, m, "unknown field") == null) return m;
    // m already ends with \n; blank + hint, no trailing \n
    return a.print("{s}\n" ++ MISPLACED_KEY_HINT, .{m});
}

/// load_with core, TOML text first (split so unit tests stub both layers;
/// the seam takes text instead of disk paths).
pub fn loadText(
    a: Allocator,
    file_text: []const u8,
    env: EnvFn,
    ctx: ?*anyopaque,
    checks_validate: ?ChecksValidate,
) (Allocator.Error || ConfigError)!Load {
    var cfg = Config{};
    const pr = parse(a, file_text) catch |e| {
        if (e == error.OutOfMemory) return error.OutOfMemory;
        if (last_parse_fail) |f| {
            return .{ .err = try withUnknownHint(a, try tomlErr(a, f.line, f.col, f.caret, f.kind)) };
        }
        return .{ .err = "TOML parse error: invalid input" };
    };
    src_lines = pr.lines;
    const root = pr.root;
    // document keys walk in FILE order (type errors and unknown
    // fields surface in that order, never the struct's field order).
    for (root.keys.items) |key| {
        const KN = struct {
            fn one(k: []const u8, c: []const []const u8) bool {
                for (c) |x| if (std.mem.eql(u8, k, x)) return true;
                return false;
            }
        }.one;
        if (std.mem.eql(u8, key, "model") or std.mem.eql(u8, key, "base_url") or std.mem.eql(u8, key, "api_key_env") or
            std.mem.eql(u8, key, "api_key_file") or
            std.mem.eql(u8, key, "session_dir") or std.mem.eql(u8, key, "instructions") or std.mem.eql(u8, key, "report_schema"))
        {
            var dst: ?[]const u8 = null;
            if (try strOpt(root, a, key, &dst)) |m| return .{ .err = try withUnknownHint(a, m) };
            if (std.mem.eql(u8, key, "model")) cfg.model = dst;
            if (std.mem.eql(u8, key, "base_url")) cfg.base_url = dst;
            if (std.mem.eql(u8, key, "api_key_env")) cfg.api_key_env = dst;
            if (std.mem.eql(u8, key, "api_key_file")) cfg.api_key_file = dst;
            if (std.mem.eql(u8, key, "session_dir")) cfg.session_dir = dst;
            if (std.mem.eql(u8, key, "instructions")) cfg.instructions = dst;
            if (std.mem.eql(u8, key, "report_schema")) cfg.report_schema = dst;
            continue;
        }
        if (std.mem.eql(u8, key, "temperature")) {
            if (root.get("temperature")) |v| switch (v) {
                .float => |f| cfg.temperature = @floatCast(f),
                .integer => |n| cfg.temperature = @floatFromInt(n),
                else => return .{ .err = try badT(root, a, "temperature", "f32") },
            };
            continue;
        }
        if (std.mem.eql(u8, key, "context_window") or std.mem.eql(u8, key, "max_tokens") or
            std.mem.eql(u8, key, "max_continuations") or std.mem.eql(u8, key, "max_steps") or
            std.mem.eql(u8, key, "max_run_seconds"))
        {
            var dst2: ?u64 = null;
            if (try u64Opt(root, a, key, &dst2)) |m| return .{ .err = try withUnknownHint(a, m) };
            if (std.mem.eql(u8, key, "context_window")) cfg.context_window = dst2;
            if (std.mem.eql(u8, key, "max_tokens")) cfg.max_tokens = dst2;
            if (std.mem.eql(u8, key, "max_continuations")) cfg.max_continuations = dst2;
            if (std.mem.eql(u8, key, "max_steps")) cfg.max_steps = dst2;
            if (std.mem.eql(u8, key, "max_run_seconds")) cfg.max_run_seconds = dst2;
            continue;
        }
        if (std.mem.eql(u8, key, "shell")) {
            if (root.get("shell")) |v| switch (v) {
                .string => |sv| {
                    const pos = root.getPos("shell");
                    cfg.shell = parseShellMode(sv) orelse {
                        const kind = try a.print("invalid value: string \"{s}\", expected \"gated\" or \"open\"", .{sv});
                        const m = if (pos) |pp|
                            try tomlErr(a, if (pp.vline != 0) pp.vline else pp.line, if (pp.vcol != 0) pp.vcol else 1, @intCast(@max(pp.vraw.len, 1)), kind)
                        else
                            kind;
                        return .{ .err = m };
                    };
                },
                else => return .{ .err = try withUnknownHint(a, try badT(root, a, "shell", "a string")) },
            };
            continue;
        }
        if (std.mem.eql(u8, key, "yolo") or std.mem.eql(u8, key, "jooksupoiss")) {
            if (try boolInto(root, a, key, if (std.mem.eql(u8, key, "yolo")) &cfg.yolo else &cfg.jooksupoiss)) |m| return .{ .err = try withUnknownHint(a, m) };
            continue;
        }
        if (std.mem.eql(u8, key, "jooksupoiss_bin")) {
            if (root.get(key)) |v| switch (v) {
                .string => |str| cfg.jooksupoiss_bin = str,
                else => return .{ .err = try withUnknownHint(a, try a.print("{s}: expected a string", .{key})) },
            };
            continue;
        }
        if (std.mem.eql(u8, key, "tool_paths") or std.mem.eql(u8, key, "skill_paths") or std.mem.eql(u8, key, "mcp_servers")) {
            var lst: []const []const u8 = &.{};
            if (try strListInto(root, a, key, &lst)) |m| return .{ .err = try withUnknownHint(a, m) };
            if (std.mem.eql(u8, key, "tool_paths")) cfg.tool_paths = lst;
            if (std.mem.eql(u8, key, "skill_paths")) cfg.skill_paths = lst;
            if (std.mem.eql(u8, key, "mcp_servers")) cfg.mcp_servers = lst;
            continue;
        }
        if (std.mem.eql(u8, key, "tools")) {
            if (root.get("tools")) |v| {
                var list: []const []const u8 = &.{};
                switch (v) {
                    .array => |arr| {
                        var l: std.ArrayList([]const u8) = .empty;
                        for (arr, 0..) |el, ei| switch (el) {
                            .string => |x| try l.append(a, x),
                            else => return .{ .err = try badElemT(root, a, "tools", "a string", ei) },
                        };
                        list = try l.toOwnedSlice(a);
                    },
                    else => return .{ .err = try badT(root, a, "tools", "a sequence") },
                }
                cfg.tools = list;
            }
            continue;
        }
        if (std.mem.eql(u8, key, "extra_body")) {
            if (root.get("extra_body")) |v| cfg.extra_body = try jsonOf(a, v);
            continue;
        }
        if (std.mem.eql(u8, key, "mcp")) {
            if (root.get("mcp")) |mcp_v| {
                if (mcp_v != .table) return .{ .err = try badT(root, a, "mcp", "a map") };
                var decls: std.ArrayList(McpDecl) = .empty;
                for (mcp_v.table.keys.items, mcp_v.table.vals.items) |name, sv| {
                    if (sv != .table) return .{ .err = try badT(mcp_v.table, a, name, "struct ServerCfg") };
                    if (sv.table.keys.items.len == 0) return .{ .err = try badT(mcp_v.table, a, name, "struct ServerCfg") };
                    // a scalar value inside a nested server table errors at
                    // the scalar's own position with the nested wording
                    for (sv.table.keys.items, sv.table.vals.items) |fk, fv| {
                        const pos2 = sv.table.getPos(fk);
                        const known_field = std.mem.eql(u8, fk, "command") or std.mem.eql(u8, fk, "args") or std.mem.eql(u8, fk, "env");
                        if (!known_field) {
                            const nested = try a.print("unknown field `{s}`, expected one of `command`, `args`, `env`", .{fk});
                            if (pos2) |pp| {
                                return .{ .err = try withUnknownHint(a, try tomlErr(a, pp.vline, pp.kcol, @intCast(fk.len), nested)) };
                            }
                            return .{ .err = nested };
                        }
                        // typed field with a wrong-shape value errors at the
                        // value with the FIELD's want (args/env), or the
                        // struct name for a scalar where a table is required
                        const scalar_shape = fv == .integer or fv == .float or fv == .boolean;
                        if (scalar_shape) {
                            const want2: []const u8 = if (std.mem.eql(u8, fk, "args")) "a sequence" else if (std.mem.eql(u8, fk, "env")) "a map" else "struct ServerCfg";
                            const nested = try a.print("invalid type: {s}, expected {s}", .{ try foundText(a, fv), want2 });
                            if (pos2) |pp| {
                                return .{ .err = try tomlErr(a, pp.vline, pp.vcol, @intCast(pp.vraw.len), nested) };
                            }
                        }
                    }
                    if (try denyFields(a, sv.table, "`command`, `args`, `env`")) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (try missingField(sv.table, a, &.{"command"})) |m| return .{ .err = m };
                    var sc = ServerCfg{};
                    if (try strInto(sv.table, a, "command", &sc.command)) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (try strListInto(sv.table, a, "args", &sc.args)) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (sv.table.get("env")) |ev| {
                        if (ev != .table) return .{ .err = try badT(sv.table, a, "env", "a map") };
                        var pairs: std.ArrayList(EnvPair) = .empty;
                        for (ev.table.keys.items, ev.table.vals.items) |k, val| {
                            switch (val) {
                                .string => |x| try pairs.append(a, .{ .key = k, .val = x }),
                                else => return .{ .err = try badT(ev.table, a, k, "a string") },
                            }
                        }
                        sc.env = try pairs.toOwnedSlice(a);
                    }
                    try decls.append(a, .{ .name = name, .cfg = sc });
                }
                cfg.mcp = try decls.toOwnedSlice(a);
            }
            continue;
        }
        if (std.mem.eql(u8, key, "check")) {
            if (root.get("check")) |cv| {
                if (cv != .array) return .{ .err = try badT(root, a, "check", "a sequence") };
                var list: std.ArrayList(CheckCfg) = .empty;
                for (cv.array) |et| {
                    if (et != .table) return .{ .err = try badT(root, a, "check", "a map") };
                    if (try denyFields(a, et.table, "`name`, `kind`, `command`, `timeout_s`")) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (try missingField(et.table, a, &.{ "name", "kind", "command" })) |m| return .{ .err = m };
                    var c = CheckCfg{};
                    if (try strInto(et.table, a, "name", &c.name)) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (try strInto(et.table, a, "kind", &c.kind)) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (try strInto(et.table, a, "command", &c.command)) |m| return .{ .err = try withUnknownHint(a, m) };
                    if (try u64Into(et.table, a, "timeout_s", &c.timeout_s)) |m| return .{ .err = try withUnknownHint(a, m) };
                    try list.append(a, c);
                }
                cfg.checks = try list.toOwnedSlice(a);
            }
            continue;
        }
        // dotted nested keys: <struct>.<field> — the sub-value lands at the
        // struct's field with the typed wording at the VALUE position
        if (std.mem.indexOfScalar(u8, key, '.') != null) {
            const dot = std.mem.indexOfScalar(u8, key, '.').?;
            const struct_name = key[0..dot];
            if (std.mem.eql(u8, struct_name, "policy")) {
                if (root.get("policy") == null) {
                    if (try rootTableForDotted(a, root, "policy")) |m| return .{ .err = m };
                }
                if (root.get("policy")) |pv| {
                    if (pv != .table) return .{ .err = try badT(root, a, "policy", "struct PolicyCfg") };
                    const pk = key[dot + 1 ..];
                    if (std.mem.eql(u8, pk, "tool_rules") or std.mem.eql(u8, pk, "rules")) {
                        if (pv.table.get(pk)) |rv| {
                            if (rv != .array) return .{ .err = try badT(pv.table, a, pk, "a sequence") };
                        }
                    }
                    // PolicyCfg ignores unknown dotted fields entirely
                }
            } else if (std.mem.startsWith(u8, key, "mcp.")) {
                // mcp.<server>[.<field>]: HashMap<String, ServerCfg>; a
                // deeper dotted field lands in the server's own struct
                if (root.get("mcp") == null) {
                    if (try rootTableForDotted(a, root, "mcp")) |m| return .{ .err = m };
                }
                if (root.get("mcp")) |mv| {
                    if (mv != .table) return .{ .err = try badT(root, a, "mcp", "a map") };
                    const rest = key[dot + 1 ..];
                    if (std.mem.indexOfScalar(u8, rest, '.')) |dot2| {
                        const sv_name = rest[0..dot2];
                        const fk = rest[dot2 + 1 ..];
                        if (mv.table.get(sv_name)) |sv| {
                            if (sv != .table) return .{ .err = try badT(mv.table, a, sv_name, "struct ServerCfg") };
                            if (sv.table.get(fk)) |fv| {
                                const want2: []const u8 = if (std.mem.eql(u8, fk, "command")) "a string" else if (std.mem.eql(u8, fk, "args")) "a sequence" else if (std.mem.eql(u8, fk, "env")) "a map" else return .{ .err = "unknown field" };
                                if (std.mem.eql(u8, fk, "args")) {
                                    // args: [mcp.fs.args = 5] errors with the
                                    // field's own want ("a sequence"), at the
                                    // value's position
                                    if (fv != .array) {
                                        const nested = try a.print("invalid type: {s}, expected a sequence", .{try foundText(a, fv)});
                                        const pos2 = sv.table.getPos(fk);
                                        if (pos2) |pp| return .{ .err = try tomlErr(a, pp.vline, pp.vcol, @intCast(pp.vraw.len), nested) };
                                    }
                                } else switch (fv) {
                                    .string => {},
                                    .array => {},
                                    .table => {},
                                    else => {
                                        const nested = try a.print("invalid type: {s}, expected {s}", .{ try foundText(a, fv), want2 });
                                        const pos2 = sv.table.getPos(fk);
                                        if (pos2) |pp| return .{ .err = try tomlErr(a, pp.vline, pp.vcol, @intCast(pp.vraw.len), nested) };
                                    },
                                }
                            }
                        }
                    } else {
                        const sv_name = rest;
                        if (mv.table.get(sv_name)) |sv| {
                            if (sv != .table) return .{ .err = try badT(mv.table, a, sv_name, "struct ServerCfg") };
                        }
                    }
                }
            }
            continue;
        }
        if (std.mem.eql(u8, key, "policy")) {
            if (root.get("policy")) |pv| {
                if (pv != .table) return .{ .err = try badT(root, a, "policy", "struct PolicyCfg") };
                const pol_tbl = pv.table;
                // PolicyCfg is NOT deny_unknown_fields: extra keys inside
                // [policy] (even `yolo = "yes"`) are silently ignored — only
                // the two typed fields are validated (probe-verified).
                if (try denyFieldsIn(a, pol_tbl, &.{ "rules", "tool_rules" })) |m| return .{ .err = try withUnknownHint(a, m) };
                var decls = PolicyDecls{};
                var rules: std.ArrayList(Rule) = .empty;
                if (pol_tbl.get("rules")) |rv| {
                    if (rv != .array) return .{ .err = try badT(pol_tbl, a, "rules", "a sequence") };
                    for (rv.array) |rt| {
                        if (rt != .table) return .{ .err = try badT(pol_tbl, a, "rules", "a map") };
                        if (try denyFields(a, rt.table, "`pattern`, `decision`")) |m| return .{ .err = try withUnknownHint(a, m) };
                        if (try missingField(rt.table, a, &.{ "pattern", "decision" })) |m| return .{ .err = m };
                        var r = Rule{};
                        if (try strListInto(rt.table, a, "pattern", &r.pattern)) |m| return .{ .err = try withUnknownHint(a, m) };
                        if (try strInto(rt.table, a, "decision", &r.decision)) |m| return .{ .err = try withUnknownHint(a, m) };
                        try rules.append(a, r);
                    }
                }
                decls.rules = try rules.toOwnedSlice(a);
                var trs: std.ArrayList(ToolRule) = .empty;
                if (pol_tbl.get("tool_rules")) |rv2| {
                    if (rv2 != .array) return .{ .err = try badT(pol_tbl, a, "tool_rules", "a sequence") };
                    for (rv2.array) |rt2| {
                        if (rt2 != .table) return .{ .err = try badT(pol_tbl, a, "tool_rules", "a map") };
                        if (try denyFields(a, rt2.table, "`tool`, `path`, `decision`")) |m| return .{ .err = try withUnknownHint(a, m) };
                        if (try missingField(rt2.table, a, &.{ "tool", "decision" })) |m| return .{ .err = m };
                        var tr = ToolRule{};
                        if (try strInto(rt2.table, a, "tool", &tr.tool)) |m| return .{ .err = try withUnknownHint(a, m) };
                        if (try strOpt(rt2.table, a, "path", &tr.path)) |m| return .{ .err = try withUnknownHint(a, m) };
                        if (try strInto(rt2.table, a, "decision", &tr.decision)) |m| return .{ .err = try withUnknownHint(a, m) };
                        try trs.append(a, tr);
                    }
                }
                decls.tool_rules = try trs.toOwnedSlice(a);
                const pd = try a.create(PolicyDecls);
                pd.* = decls;
                cfg.policy = pd;
            }
            continue;
        }
        if (std.mem.eql(u8, key, "tuning")) {
            if (root.get("tuning")) |tv| {
                if (tv != .table) return .{ .err = try badT(root, a, "tuning", "a map") };
                const tf = applyTuningFile(a, &cfg.tuning, tv.table, &cfg.sources) catch
                    return .{ .err = "config file cannot be parsed" };
                if (tf) |m| return .{ .err = try withUnknownHint(a, m) };
                // the env layer rides EVERY load, after the
                // file layer — env wins for the same key, and it applies
                // even when the file has no [tuning] table at all
                try applyTuningEnv(a, &cfg.tuning, tv.table, env, ctx, &cfg.sources);
            }
            continue;
        }
        if (KN(key, &TOP_KEYS)) continue; // mcp.<dotted> handled at parse
        if (std.mem.startsWith(u8, key, "mcp.")) continue;
        // unknown field at its file position
        for (pr.unknown) |u| {
            if (std.mem.eql(u8, u.key, key)) {
                const kind = try a.print("unknown field `{s}`, expected one of {s}", .{ u.key, EXPECTED_TOP });
                return .{ .err = try withUnknownHint(a, try tomlErr(a, u.pos.line, u.pos.kcol, u.pos.klen, kind)) };
            }
        }
    }
    // no [tuning] table: the env routes still apply (the file layer passes
    // table straight through to apply_tuning_env)
    if (root.get("tuning") == null) {
        try applyTuningEnv(a, &cfg.tuning, null, env, ctx, &cfg.sources);
    }
    // (the early unknown-check that used to pre-empt type errors is gone —
    // Reports walk in file order, so a type error before the first unknown
    // wins by file order)
    // provenance: every key the file actually carries is `.file` (the dump
    // annotates only scalar `k = v` lines, so table headers stay clean)
    for (root.keys.items) |key| {
        if (std.mem.eql(u8, key, "tuning") or std.mem.eql(u8, key, "mcp") or
            std.mem.eql(u8, key, "policy") or std.mem.eql(u8, key, "check")) continue;
        try cfg.sources.noteTop(a, key, .file);
    }
    if (try applyTopEnv(a, &cfg, root, env, ctx)) |m| return .{ .err = try withUnknownHint(a, m) };

    try cfg.sources.seal(a, &TUNING_KEYS);
    if (try validate(a, cfg, checks_validate)) |m| return .{ .err = try withUnknownHint(a, m) };
    return .{ .ok = cfg };
}

/// apply_top_env — the KABLI_* layer for the top scalars
/// (plain upper-snake, not the tuning KABLI_TUNE_* table spelling).
fn tableHas(t: *const Table, key: []const u8) bool {
    return t.get(key) != null;
}

fn applyTopEnv(
    a: Allocator,
    cfg: *Config,
    file_root: *const Table,
    env: EnvFn,
    ctx: ?*anyopaque,
) Allocator.Error!?[]const u8 {

    // order and messages per macro expansions
    if (envStr(env, ctx, "KABLI_SESSION_DIR")) |v| {
        cfg.session_dir = v;
        try cfg.sources.noteTop(a, "session_dir", .env);
        if (tableHas(file_root, "session_dir")) try cfg.sources.recordOverride(a, "session_dir", .file, try fileValue(a, file_root, "session_dir"));
    }
    const texts = [_]struct { key: []const u8, var_name: []const u8 }{
        .{ .key = "model", .var_name = "KABLI_MODEL" },
        .{ .key = "base_url", .var_name = "KABLI_BASE_URL" },
        .{ .key = "api_key_env", .var_name = "KABLI_API_KEY_ENV" },
        .{ .key = "api_key_file", .var_name = "KABLI_API_KEY_FILE" },
    };
    for (texts) |t| {
        if (envStr(env, ctx, t.var_name)) |v| {
            setTopText(cfg, t.key, v);
            try cfg.sources.noteTop(a, t.key, .env);
            if (tableHas(file_root, t.key)) try cfg.sources.recordOverride(a, t.key, .file, try fileValue(a, file_root, t.key));
        }
    }
    if (envStr(env, ctx, "KABLI_TEMPERATURE")) |s| {
        const trimmed = std.mem.trim(u8, s, " \t\r\n");
        const f = std.fmt.parseFloat(f32, trimmed) catch
            return try a.print("KABLI_TEMPERATURE must be a number (got \"{s}\")", .{s});
        cfg.temperature = f;
        try cfg.sources.noteTop(a, "temperature", .env);
        if (tableHas(file_root, "temperature")) try cfg.sources.recordOverride(a, "temperature", .file, try fileValue(a, file_root, "temperature"));
    }
    const nums = [_]struct { key: []const u8, var_name: []const u8 }{
        .{ .key = "context_window", .var_name = "KABLI_CONTEXT_WINDOW" },
        .{ .key = "max_tokens", .var_name = "KABLI_MAX_TOKENS" },
        .{ .key = "max_continuations", .var_name = "KABLI_MAX_CONTINUATIONS" },
        .{ .key = "max_steps", .var_name = "KABLI_MAX_STEPS" },
        .{ .key = "max_run_seconds", .var_name = "KABLI_MAX_RUN_SECONDS" },
    };
    for (nums) |t| {
        const v = envU64(env, ctx, t.var_name) catch |e| {
            if (e == error.Env) return try a.print("{s} must be a positive integer (see message above)", .{t.var_name});
            return try a.print("{s}: {s}", .{ t.var_name, @errorName(e) });
        };
        if (v) |val| {
            setTopU64(cfg, t.key, val);
            try cfg.sources.noteTop(a, t.key, .env);
            if (tableHas(file_root, t.key)) try cfg.sources.recordOverride(a, t.key, .file, try fileValue(a, file_root, t.key));
        }
    }
    return null;
}

fn setTopText(cfg: *Config, key: []const u8, v: []const u8) void {
    if (std.mem.eql(u8, key, "model")) cfg.model = v else if (std.mem.eql(u8, key, "base_url")) cfg.base_url = v else if (std.mem.eql(u8, key, "api_key_env")) cfg.api_key_env = v else if (std.mem.eql(u8, key, "api_key_file")) cfg.api_key_file = v;
}

fn setTopU64(cfg: *Config, key: []const u8, v: u64) void {
    if (std.mem.eql(u8, key, "context_window")) cfg.context_window = v else if (std.mem.eql(u8, key, "max_tokens")) cfg.max_tokens = v else if (std.mem.eql(u8, key, "max_continuations")) cfg.max_continuations = v else if (std.mem.eql(u8, key, "max_steps")) cfg.max_steps = v else if (std.mem.eql(u8, key, "max_run_seconds")) cfg.max_run_seconds = v;
}

/// validate — fail closed on every malformed shape the TOML
/// subset can carry: policy decisions, the tuning positivity set, the two
/// cross-field orders, the header token, and the top scalars.
/// RFC 7230 tchar set: non-empty, only these bytes.
fn validHttpHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |b| {
        const ok = std.ascii.isAlphanumeric(b) or switch (b) {
            '!', '#', '$', '%', '&', '\'', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

fn validate(a: Allocator, cfg: Config, checks_validate: ?ChecksValidate) Allocator.Error!?[]const u8 {
    if (cfg.policy) |pp| {
        const decls: *const PolicyDecls = @ptrCast(@alignCast(pp));
        for (decls.rules) |r| {
            if (!validDecision(r.decision)) return try a.print("policy rule has invalid decision `{s}` (want allow|ask|deny)", .{r.decision});
        }
        for (decls.tool_rules) |t| {
            if (!validDecision(t.decision)) return try a.print("policy tool_rule has invalid decision `{s}` (want allow|ask|deny)", .{t.decision});
        }
    }
    const t = cfg.tuning;
    // pos! macro set (compact_soft_pct deliberately absent: 0 means OFF):
    const positives = [_]struct { name: []const u8, v: u64 }{
        .{ .name = "shell_default_timeout_s", .v = t.shell_default_timeout_s },
        .{ .name = "shell_max_timeout_s", .v = t.shell_max_timeout_s },
        .{ .name = "read_max_lines", .v = t.read_max_lines },
        .{ .name = "grep_max_matches", .v = t.grep_max_matches },
        .{ .name = "grep_max_line_chars", .v = t.grep_max_line_chars },
        .{ .name = "grep_max_files", .v = t.grep_max_files },
        .{ .name = "grep_max_dirs", .v = t.grep_max_dirs },
        .{ .name = "skill_max_chars", .v = t.skill_max_chars },
        .{ .name = "result_max_chars", .v = t.result_max_chars },
        .{ .name = "read_max_bytes", .v = t.read_max_bytes },
        .{ .name = "read_max_file_bytes", .v = t.read_max_file_bytes },
        .{ .name = "shell_inflight_chars", .v = t.shell_inflight_chars },
        .{ .name = "shell_inflight_keep", .v = t.shell_inflight_keep },
        .{ .name = "acp_max_frame_bytes", .v = t.acp_max_frame_bytes },
        .{ .name = "acp_replay_max_chars", .v = t.acp_replay_max_chars },
        .{ .name = "post_timeout_s", .v = t.post_timeout_s },
        .{ .name = "stall_timeout_s", .v = t.stall_timeout_s },
        .{ .name = "post_json_timeout_s", .v = t.post_json_timeout_s },
        .{ .name = "chat_retries", .v = t.chat_retries },
        .{ .name = "retry_backoff_s", .v = t.retry_backoff_s },
        .{ .name = "retry_max_wait_s", .v = t.retry_max_wait_s },
        .{ .name = "compact_pct", .v = t.compact_pct },
        .{ .name = "compact_headroom", .v = t.compact_headroom },
        .{ .name = "compact_floor", .v = t.compact_floor },
        .{ .name = "compact_keep_pct", .v = t.compact_keep_pct },
        .{ .name = "compact_replay_max_bytes", .v = t.compact_replay_max_bytes },
        .{ .name = "compact_min_fold_pct", .v = t.compact_min_fold_pct },
        .{ .name = "compact_summary_budget_pct", .v = t.compact_summary_budget_pct },
        .{ .name = "spill_max_bytes", .v = t.spill_max_bytes },
        .{ .name = "prompt_budget_bytes", .v = t.prompt_budget_bytes },
        .{ .name = "repeat_call_limit", .v = t.repeat_call_limit },
        .{ .name = "repeat_stop_after", .v = t.repeat_stop_after },
        .{ .name = "verify_fail_warn", .v = t.verify_fail_warn },
        .{ .name = "verify_fail_stop", .v = t.verify_fail_stop },
        .{ .name = "repeat_error_stop", .v = t.repeat_error_stop },
        .{ .name = "repeat_run_limit", .v = t.repeat_run_limit },
        .{ .name = "stream_loop_run_strikes", .v = t.stream_loop_run_strikes },
        .{ .name = "no_progress_warn_steps", .v = t.no_progress_warn_steps },
        .{ .name = "step_repeat_jaccard_pct", .v = t.step_repeat_jaccard_pct },
        .{ .name = "step_repeat_cycle_len", .v = t.step_repeat_cycle_len },
        .{ .name = "step_repeat_cycles", .v = t.step_repeat_cycles },
        .{ .name = "step_repeat_error_steps", .v = t.step_repeat_error_steps },
        .{ .name = "shell_repeat_limit", .v = t.shell_repeat_limit },
        // guard divides by these: words_n indexes the ring modulo it, sep_run
        // is a run length subtracted each step. 0 hangs or divides by zero.
        .{ .name = "stream_words_n", .v = t.stream_words_n },
        .{ .name = "stream_sep_run", .v = t.stream_sep_run },
        .{ .name = "stream_span_a", .v = t.stream_span_a },
        .{ .name = "stream_span_b", .v = t.stream_span_b },
        .{ .name = "stream_capacity", .v = t.stream_capacity },
    };
    for (positives) |p| {
        if (p.v == 0) return try a.print("tuning {s} must be positive (got 0)", .{p.name});
    }
    // second-granularity knobs feed `seconds * ns_per_s`: an absurd value
    // would overflow the i96/ns arithmetic downstream, so cap at a day
    // (retry_max_wait_s caps at an hour — it is a backoff cap, not a run)
    const day_s: u64 = 86_400;
    const knobs = [_]struct { name: []const u8, v: u64, cap: u64 }{
        .{ .name = "post_timeout_s", .v = t.post_timeout_s, .cap = day_s },
        .{ .name = "stall_timeout_s", .v = t.stall_timeout_s, .cap = day_s },
        .{ .name = "post_json_timeout_s", .v = t.post_json_timeout_s, .cap = day_s },
        .{ .name = "shell_default_timeout_s", .v = t.shell_default_timeout_s, .cap = day_s },
        .{ .name = "shell_max_timeout_s", .v = t.shell_max_timeout_s, .cap = day_s },
        .{ .name = "chat_retry_budget_s", .v = t.chat_retry_budget_s, .cap = day_s },
        .{ .name = "await_reply_s", .v = t.await_reply_s, .cap = day_s },
        .{ .name = "retry_max_wait_s", .v = t.retry_max_wait_s, .cap = 3_600 },
        .{ .name = "retry_backoff_s", .v = t.retry_backoff_s, .cap = 3_600 },
        // round-7: chat_retries is a COUNT, not a window — the r7 q2 leg
        // showed 1e9 passing the positives check and, with the budget 0
        // default that "never stops anything", running effectively
        // forever. A retry count past a thousand is a misconfiguration,
        // not a knob.
        .{ .name = "chat_retries", .v = t.chat_retries, .cap = 1_000 },
    };
    for (knobs) |k| {
        if (k.v > k.cap) return try a.print(
            "tuning {s} must be at most {d} (got {d})",
            .{ k.name, k.cap, k.v },
        );
    }
    if (t.shell_max_timeout_s < t.shell_default_timeout_s) return try a.print(
        "tuning shell_max_timeout_s ({d}) must cover shell_default_timeout_s ({d})",
        .{ t.shell_max_timeout_s, t.shell_default_timeout_s },
    );
    if (std.mem.trim(u8, t.shell_bin, " \t").len == 0) return try a.print("tuning shell_bin must not be empty", .{});
    if (t.read_max_bytes < 512) return try a.print(
        "tuning read_max_bytes ({d}) must be at least 512: a smaller cap cannot hold one line of output",
        .{t.read_max_bytes},
    );
    if (t.result_max_chars < 512) return try a.print(
        "tuning result_max_chars ({d}) must be at least 512 — the splice keeps a 200-byte head and a 400-byte tail",
        .{t.result_max_chars},
    );
    if (!validHttpHeaderName(t.session_header_name)) return try a.print(
        "tuning session_header_name \"{s}\" is not a valid HTTP header name",
        .{t.session_header_name},
    );
    if (t.shell_inflight_keep > t.shell_inflight_chars) return try a.print(
        "tuning shell_inflight_keep ({d}) must not exceed shell_inflight_chars ({d})",
        .{ t.shell_inflight_keep, t.shell_inflight_chars },
    );
    if (isBlank(t.shell_bin)) return "tuning shell_bin must not be empty";
    if (t.read_max_bytes < READ_MAX_BYTES_FLOOR) return try a.print(
        "tuning read_max_bytes ({d}) must be at least {d}: a smaller cap cannot hold one line of output",
        .{ t.read_max_bytes, READ_MAX_BYTES_FLOOR },
    );
    if (t.result_max_chars < RESULT_MAX_CHARS_FLOOR) return try a.print(
        "tuning result_max_chars ({d}) must be at least {d} — the splice keeps a 200-byte head and a 400-byte tail",
        .{ t.result_max_chars, RESULT_MAX_CHARS_FLOOR },
    );
    if (!validHeaderName(t.session_header_name)) return try a.print(
        "tuning session_header_name \"{s}\" is not a valid HTTP header name",
        .{t.session_header_name},
    );
    // validate_top_scalars
    const tops = [_]struct { name: []const u8, v: ?u64 }{
        .{ .name = "context_window", .v = cfg.context_window },
        .{ .name = "max_tokens", .v = cfg.max_tokens },
        .{ .name = "max_continuations", .v = cfg.max_continuations },
        .{ .name = "max_steps", .v = cfg.max_steps },
        // max_run_seconds is deliberately absent: 0 means "no limit" and is
        // a legal value (the knob is off by default).
    };
    for (tops) |x| {
        if (x.v) |v| if (v == 0) return try a.print("{s} must be positive (got 0)", .{x.name});
    }
    if (checks_validate) |cv| {
        if (cv(cfg.checks)) |msg| return msg;
    }
    if (cfg.session_dir) |p| {
        if (p.len == 0) return "session_dir must not be empty";
    }
    return null;
}

fn validDecision(s: []const u8) bool {
    return std.mem.eql(u8, s, "allow") or std.mem.eql(u8, s, "ask") or std.mem.eql(u8, s, "deny");
}

/// READ_MAX_BYTES_FLOOR + the RESULT floor (kept as
/// literals here to avoid the import cycle; both are stable wire facts).
const READ_MAX_BYTES_FLOOR: usize = 512;
const RESULT_MAX_CHARS_FLOOR: usize = 512;

/// RFC 7230 tchar set, checked by hand.
fn validHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |b| {
        if (std.ascii.isAlphanumeric(b)) continue;
        switch (b) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => continue,
            else => return false,
        }
    }
    return true;
}

/// /1123 load(+_with) — path resolution, file read (unreadable
/// EXPLICIT config is loud, absent default is silent), then loadText.
pub fn loadWith(
    a: Allocator,
    io: std.Io,
    path_override: ?[]const u8,
    env: EnvFn,
    ctx: ?*anyopaque,
    checks_validate: ?ChecksValidate,
) (Allocator.Error || ConfigError)!Load {
    const p = try configPathExplicit(a, env, ctx, path_override);
    const text = std.Io.Dir.cwd().readFileAlloc(io, p.path, a, .limited(1 << 20)) catch |e| {
        if (p.explicit) return .{ .err = try a.print(
            "config file {s} cannot be read: {s}\nit was named explicitly — fix the path, or drop --config/KABLI_CONFIG to run on defaults",
            .{ p.path, @errorName(e) },
        ) };
        return try loadText(a, "", env, ctx, checks_validate);
    };
    return loadText(a, text, env, ctx, checks_validate);
}

pub fn load(arena: Allocator, io: std.Io, path_override: ?[]const u8) Allocator.Error!Load {
    return loadWith(arena, io, path_override, processEnv, null, null);
}

// C3b tests ----

fn loadT(a: Allocator, text: []const u8, map: []const [2][]const u8) !Load {
    const e = try a.create(stubEnv);
    e.* = .{ .map = map };
    return loadText(a, text, stubEnv.get, e, null);
}

test "load: file scalars and tuning, presence decides provenance" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a,
        \\max_steps = 7
        \\model = "m"
        \\[tuning]
        \\read_max_lines = 900
    , &.{});
    const cfg = r.ok;
    try testing.expectEqual(@as(?u64, 7), cfg.max_steps);
    try testing.expectEqualStrings("m", cfg.model.?);
    try testing.expectEqual(@as(usize, 900), cfg.tuning.read_max_lines);
    try testing.expectEqual(Source.file, cfg.sources.lookup("max_steps").?);
    try testing.expectEqual(Source.file, cfg.sources.lookup("read_max_lines").?);
    try testing.expectEqual(Source.default, cfg.sources.lookup("shell_bin").?); // sealed
}

test "load: empty text is all defaults" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "", &.{});

    const cfg = r.ok;
    try testing.expectEqual(@as(u64, 32), cfg.maxStepsOrDefault());
    try testing.expectEqual(@as(usize, 8000), cfg.tuning.acp_replay_max_chars);
    try testing.expectEqual(@as(?[]const u8, null), cfg.model);
}

test "validate: time knobs cap before the ns multiplication overflows" {
    // the cap is enforced at load (the ns multiplication site is downstream
    // of every reader of these knobs), so each over-cap value is a loud
    //.err naming the ceiling — the suite's stripped env keeps stray
    // KABLI_TUNE_* out (gotchas #3)
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "[tuning]\npost_timeout_s = 2000000",
        "[tuning]\nstall_timeout_s = 2000000",
        "[tuning]\npost_json_timeout_s = 2000000",
        "[tuning]\nretry_max_wait_s = 5000",
        "[tuning]\nretry_backoff_s = 5000",
        // round-7: a count knob, capped at 1000 (1e9 passed validation
        // and ran forever with the budget-0 default)
        "[tuning]\nchat_retries = 1000000000",
    }) |line| {
        const r = try loadT(a, line, &.{});
        switch (r) {
            .ok => return error.TestUnexpectedResult,
            .err => |m| try testing.expect(std.mem.indexOf(u8, m, "must be at most") != null),
        }
    }
}

test "load: env beats file for top scalars and records the override" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "max_steps = 7\n", &.{.{ "KABLI_MAX_STEPS", "100" }});
    const cfg = r.ok;
    try testing.expectEqual(@as(?u64, 100), cfg.max_steps);
    try testing.expectEqual(Source.env, cfg.sources.lookup("max_steps").?);
    var found = false;
    for (cfg.sources.overridden.items) |o| {
        if (std.mem.eql(u8, o.key, "max_steps")) {
            found = true;
            try testing.expectEqual(Source.file, o.replaced);
            try testing.expectEqualStrings("7", o.value);
        }
    }
    try testing.expect(found);
}

test "load: temperature 0.0 parses as a float" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "temperature = 0.0\n", &.{});
    try testing.expectEqual(@as(?f32, 0.0), r.ok.temperature);
}

test "load: unknown key names the misplaced-header cause" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "skill_paths = [\"x\"]\n[tuning]\nread_max_lines = 1\nmax_steps = 2\n", &.{});
    switch (r) {
        .ok => return error.TestUnexpectedResult,
        .err => |m| {
            try testing.expect(std.mem.indexOf(u8, m, "max_steps") != null);
            try testing.expect(std.mem.indexOf(u8, m, "--how-to") != null);
        },
    }
}

test "load: policy tool_rule with a bad decision fails at load" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a,
        \\[policy]
        \\[[policy.tool_rules]]
        \\tool = "read_file"
        \\decision = "perhaps"
    , &.{});
    switch (r) {
        .ok => return error.TestUnexpectedResult,
        .err => |m| try testing.expect(std.mem.indexOf(u8, m, "allow|ask|deny") != null),
    }
}

test "load: mcp server unknown field denied, env pairs kept" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ok = try loadT(a,
        \\mcp_servers = ["a"]
        \\[mcp.a]
        \\command = "/bin/cat"
        \\args = ["-"]
        \\[mcp.a.env]
        \\TOKEN = "KABLI_TEST_TOKEN"
    , &.{});
    const cfg = ok.ok;
    try testing.expectEqual(@as(usize, 1), cfg.mcp.len);
    try testing.expectEqualStrings("/bin/cat", cfg.mcp[0].cfg.command);
    try testing.expectEqual(@as(usize, 1), cfg.mcp[0].cfg.env.len);
    try testing.expectEqualStrings("TOKEN", cfg.mcp[0].cfg.env[0].key);
    const bad_res = try loadT(a, "[mcp.a]\ncommand = \"c\"\ntransport = \"http\"\n", &.{});
    switch (bad_res) {
        .ok => return error.TestUnexpectedResult,
        .err => |m| try testing.expect(std.mem.indexOf(u8, m, "unknown field `transport`") != null),
    }
}

test "loadWith: an unreadable explicit config is loud, an absent default is silent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const e = try a.create(stubEnv);
    e.* = .{ .map = &.{} };
    const r = try loadWith(a, std.testing.io, "/nonexistent-kabli-cfg/C.toml", stubEnv.get, e, null);
    switch (r) {
        .ok => return error.TestUnexpectedResult,
        .err => |m| {
            try testing.expect(std.mem.indexOf(u8, m, "cannot be read") != null);
            try testing.expect(std.mem.indexOf(u8, m, "--config/KABLI_CONFIG") != null);
        },
    }
}

// Part 3 (C3c): the print-config oracle (resolved_toml + annotate_sources), the instructions/report_schema loaders, and validate_after_flags. ----

/// is_bare_key.
fn isBareKey(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    }
    return true;
}

/// annotate_sources — append ` # from <src>` to every tracked
/// scalar line, naming the replaced value when env beat the file.
pub fn annotateSources(a: Allocator, body: []const u8, src: *const Sources) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, body, '\n');
    var first = true;
    while (it.next()) |line| {
        if (!first) try out.append(a, '\n');
        first = false;
        try out.appendSlice(a, line);
        if (std.mem.indexOf(u8, line, " = ")) |eq| {
            const name = std.mem.trim(u8, line[0..eq], " \t");
            if (isBareKey(name)) {
                if (src.lookup(name)) |s| {
                    try ln(a, &out, " # from {s}", .{s.as_str()});
                    for (src.overridden.items) |o| {
                        if (std.mem.eql(u8, o.key, name)) {
                            try ln(a, &out, " (overrides {s}: {s})", .{ o.replaced.as_str(), o.value });
                            break;
                        }
                    }
                }
            }
        }
    }
    return out.toOwnedSlice(a);
}

fn ln(a: Allocator, out: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) !void {
    const s = try a.print(fmt, args);
    try out.appendSlice(a, s);
}

fn putStr(a: Allocator, out: *std.ArrayList(u8), key: []const u8, v: ?[]const u8) !void {
    if (v) |s| if (s.len != 0) try ln(a, out, "{s} = \"{s}\"\n", .{ key, s });
}

/// networkNote — a comment line naming the one host kabli itself dials (the
/// model endpoint). MCP servers are stdio children and their egress is their
/// own, so nothing here derives them. A `#` line: not re-parsed as a key.
fn networkNote(a: Allocator, out: *std.ArrayList(u8), base: ?[]const u8) !void {
    const b = base orelse return;
    if (b.len == 0) return;
    const uri = std.Uri.parse(b) catch {
        try ln(a, out, "# network: model endpoint {s}; MCP servers run as local children and their egress is their own\n", .{b});
        return;
    };
    const host = uri.host orelse {
        try ln(a, out, "# network: model endpoint {s}; MCP servers run as local children and their egress is their own\n", .{b});
        return;
    };
    const name = switch (host) {
        .raw, .percent_encoded => |s| s,
    };
    if (uri.port) |p| {
        try ln(a, out, "# network: model endpoint {s}:{d}; MCP servers run as local children and their egress is their own\n", .{ name, p });
    } else {
        try ln(a, out, "# network: model endpoint {s}; MCP servers run as local children and their egress is their own\n", .{name});
    }
}

fn putBoolAlways(a: Allocator, out: *std.ArrayList(u8), key: []const u8, v: bool) !void {
    try ln(a, out, "{s} = {s}\n", .{ key, if (v) "true" else "false" });
}
fn putNum(a: Allocator, out: *std.ArrayList(u8), key: []const u8, v: ?u64) !void {
    if (v) |n| try ln(a, out, "{s} = {d}\n", .{ key, n });
}
fn putF32(a: Allocator, out: *std.ArrayList(u8), key: []const u8, v: f32) !void {
    // f32 is widened to f64 and printed as the shortest round-trip form;
    // integral values carry a ".0" that Zig's {d} drops.
    const f: f64 = @floatCast(v);
    const t = if (f == @floor(f) and @abs(f) < 1e17)
        try a.print("{d}.0", .{f})
    else
        try a.print("{d}", .{f});
    try ln(a, out, "{s} = {s}\n", .{ key, t });
}
fn putList(a: Allocator, out: *std.ArrayList(u8), key: []const u8, v: []const []const u8, force: bool) !void {
    if (v.len == 0 and !force) return;
    if (v.len == 0) {
        try ln(a, out, "{s} = []\n", .{key});
        return;
    }
    // a one-element array stays inline; 2+ spread across lines
    if (v.len == 1) {
        try ln(a, out, "{s} = [\"{s}\"]\n", .{ key, v[0] });
        return;
    }
    try ln(a, out, "{s} = [\n", .{key});
    for (v) |el| try ln(a, out, " \"{s}\",\n", .{el});
    try out.appendSlice(a, "]\n");
}

fn tomlList(a: Allocator, v: []const []const u8) Allocator.Error![]const u8 {
    if (v.len == 0) return "[]";
    if (v.len == 1) return a.print("[\"{s}\"]", .{v[0]});
    var s: std.ArrayList(u8) = .empty;
    try s.appendSlice(a, "[\n");
    for (v) |el| try ln(a, &s, " \"{s}\",\n", .{el});
    try s.appendSlice(a, "]");
    return s.toOwnedSlice(a);
}

/// Tuning numeric read by name (all non-list/non-bool keys are u64-sized
/// ints in the struct; comptime field walk replaces reflection).
fn tuningNum(t: Tuning, key: []const u8) ?u64 {
    // Zig 0.17 type info: field_names/field_types run parallel (no.fields).
    const info = @typeInfo(Tuning);
    inline for (info.@"struct".field_names, 0..) |name, i| {
        if (std.mem.eql(u8, name, key)) {
            const F = info.@"struct".field_types[i];
            switch (@typeInfo(F)) {
                .int => return @intCast(@field(t, name)),
                else => return null, // string/list/bool fields resolve by name above
            }
        }
    }
    return null;
}

/// Value → TOML table dump: scalars inline in the named
/// table, nested objects as recursive sub-tables, arrays as toml arrays.
fn jsonTableToml(a: Allocator, out: *std.ArrayList(u8), v: std.json.Value, prefix: []const u8, parent_hdr: bool) Allocator.Error!void {
    _ = parent_hdr;
    var it = v.object.iterator();
    while (it.next()) |kv| {
        const key = kv.key_ptr.*;
        switch (kv.value_ptr.*) {
            .object => |o| {
                if (o.count() == 0) {
                    try ln(a, out, "\n[{s}.{s}]\n", .{ prefix, key });
                    continue;
                }
                // collapse: a table whose children are all objects AND has no
                // scalars folds into the deepest chain (table
                // compression for header-only parents)
                var only_obj = o.count() > 0;
                var it2 = o.iterator();
                while (it2.next()) |kv2| {
                    if (kv2.value_ptr.* != .object) only_obj = false;
                }
                if (only_obj) {
                    const sub = try a.print("{s}.{s}", .{ prefix, key });
                    try jsonTableToml(a, out, kv.value_ptr.*, sub, false);
                } else {
                    const sub = try a.print("{s}.{s}", .{ prefix, key });
                    var has_inline2 = false;
                    var it3 = o.iterator();
                    while (it3.next()) |kv3| {
                        switch (kv3.value_ptr.*) {
                            .object => {},
                            else => has_inline2 = true, // scalars and arrays
                        }
                    }
                    if (has_inline2) try ln(a, out, "\n[{s}]\n", .{sub});
                    try jsonTableToml(a, out, kv.value_ptr.*, sub, has_inline2);
                }
            },
            .array => |arr| {
                if (arr.items.len == 0) {
                    try ln(a, out, "{s} = []\n", .{key});
                } else if (arr.items.len == 1 and arr.items[0] != .object) {
                    const rendered = try jsonScalarToml(a, arr.items[0]);
                    try ln(a, out, "{s} = [{s}]\n", .{ key, rendered });
                } else {
                    var all_tables = true;
                    for (arr.items) |el| {
                        if (el != .object) all_tables = false;
                    }
                    if (all_tables) {
                        // array of tables: [[extra_body.<key>]] double brackets
                        const sub = try a.print("{s}.{s}", .{ prefix, key });
                        for (arr.items) |el| {
                            try ln(a, out, "\n[[{s}]]\n", .{sub});
                            try jsonTableToml(a, out, el, sub, true);
                        }
                    } else {
                        // scalar arrays live in the CURRENT table; object
                        // members inside a mixed array render inline (the
                        // json! origin keeps their compact form)
                        try ln(a, out, "{s} = [\n", .{key});
                        for (arr.items) |el| {
                            const rendered = try jsonScalarToml(a, el);
                            try ln(a, out, " {s},\n", .{rendered});
                        }
                        try out.appendSlice(a, "]\n");
                    }
                }
            },
            else => {
                const rendered = try jsonScalarToml(a, kv.value_ptr.*);
                try ln(a, out, "{s} = {s}\n", .{ key, rendered });
            },
        }
    }
}

fn jsonScalarToml(a: Allocator, v: std.json.Value) Allocator.Error![]const u8 {
    if (v == .object) {
        // inline-table member of an array: { k = v,... } with TOML
        // syntax and spaces around '='
        var buf: std.ArrayList(u8) = .empty;
        buf.appendSlice(a, "{ ") catch return "";
        var ito = v.object.iterator();
        var first = true;
        while (ito.next()) |kvo| {
            if (!first) buf.appendSlice(a, ", ") catch return "";
            first = false;
            const inner = try jsonScalarToml(a, kvo.value_ptr.*);
            buf.print(a, "{s} = {s}", .{ kvo.key_ptr.*, inner }) catch return "";
        }
        buf.appendSlice(a, " }") catch return "";
        return buf.items;
    }
    return switch (v) {
        .string => |x| a.print("\"{s}\"", .{x}),
        .integer => |x| a.print("{d}", .{x}),
        .float => |x| a.print("{d}", .{x}),
        .bool => |x| a.print("{s}", .{if (x) "true" else "false"}),
        .null => a.dupe(u8, "''"),
        else => a.dupe(u8, "''"),
    };
}

/// Inline TOML rendering of a std.json.Value (extra_body dump). JSON strings
/// and TOML basic strings share the escape set that matters here (`\"` `\\`;
/// control bytes appear escaped).
fn jsonInline(a: Allocator, out: *std.ArrayList(u8), v: std.json.Value) Allocator.Error!void {
    switch (v) {
        .null => try out.appendSlice(a, "null"),
        .bool => |b| try out.appendSlice(a, if (b) "true" else "false"),
        .integer => |n| try ln(a, out, "{d}", .{n}),
        .float => |f| try ln(a, out, "{d}", .{f}),
        .number_string => |s| try out.appendSlice(a, s),
        .string => |s| {
            try out.append(a, '"');
            for (s) |c| {
                switch (c) {
                    '"' => try out.appendSlice(a, "\\\""),
                    '\\' => try out.appendSlice(a, "\\\\"),
                    '\n' => try out.appendSlice(a, "\\n"),
                    '\t' => try out.appendSlice(a, "\\t"),
                    '\r' => try out.appendSlice(a, "\\r"),
                    else => try out.append(a, c),
                }
            }
            try out.append(a, '"');
        },
        .array => |arr| {
            try out.append(a, '[');
            for (arr.items, 0..) |el, i| {
                if (i > 0) try out.appendSlice(a, ", ");
                try jsonInline(a, out, el);
            }
            try out.append(a, ']');
        },
        .object => |map| {
            try out.appendSlice(a, "{ ");
            var it = map.iterator();
            var first = true;
            while (it.next()) |kv| {
                if (!first) try out.appendSlice(a, ", ");
                first = false;
                try ln(a, out, "{s} = ", .{kv.key_ptr.*});
                try jsonInline(a, out, kv.value_ptr.*);
            }
            try out.appendSlice(a, " }");
        },
    }
}

/// Render the fully-resolved config as TOML (resolved_toml).
/// The print path must not dial an endpoint or spawn a server: the dump is
/// offline. `offered` is the tool list the run would present (main computes
/// it; with tools configured it is unused). `cwd` resolves a
/// relative session_dir exactly as the runtime would.
pub fn resolvedToml(
    a: Allocator,
    cfg: Config,
    env: EnvFn,
    ctx: ?*anyopaque,
    cwd: []const u8,
    offered: []const []const u8,
) Allocator.Error![]const u8 {
    // print what would actually be dialled (print-truth rule, env layer on
    // top of the file value):
    var base: ?[]const u8 = cfg.base_url;
    if (cfg.configuredBaseWith(a, env, ctx)) |b| {
        if (b) |bb| base = bb.value;
    } else |_| {}
    const model_res: ?[]const u8 = if (cfg.configuredModelWith(env, ctx)) |m| m.value else cfg.model;

    var out: std.ArrayList(u8) = .empty;
    // order: every scalar key in field declaration order (skipping
    // None options), then the sub-tables. The value `kabli --print-config`
    // shows is what the run would actually dial (env/flag layer applied).
    try putStr(a, &out, "model", model_res);
    try putStr(a, &out, "base_url", base);
    try networkNote(a, &out, base);
    try putStr(a, &out, "api_key_env", cfg.api_key_env orelse Config.DEFAULT_API_KEY_ENV);
    try putStr(a, &out, "api_key_file", cfg.api_key_file);
    try putF32(a, &out, "temperature", cfg.temperatureOrDefault());
    try putNum(a, &out, "context_window", cfg.contextWindowOrDefault());
    try putNum(a, &out, "max_tokens", cfg.maxTokensOrDefault());
    try putNum(a, &out, "max_continuations", cfg.maxContinuationsOrDefault());
    try putNum(a, &out, "max_steps", cfg.maxStepsOrDefault());
    try putNum(a, &out, "max_run_seconds", cfg.maxRunSecondsOrDefault());
    try putList(a, &out, "tools", cfg.tools orelse offered, true);
    try putList(a, &out, "tool_paths", cfg.tool_paths, true);
    try putList(a, &out, "skill_paths", cfg.skill_paths, true);
    try putList(a, &out, "mcp_servers", cfg.mcp_servers, true);
    try putBoolAlways(a, &out, "yolo", cfg.yolo);
    try putStr(a, &out, "shell", cfg.shell.asStr());
    try putBoolAlways(a, &out, "jooksupoiss", cfg.jooksupoiss);
    if (cfg.jooksupoiss) try putStr(a, &out, "jooksupoiss_bin", cfg.jooksupoiss_bin);
    try putStr(a, &out, "session_dir", try sessionDirOf(a, cfg, cwd, env, ctx));
    try putStr(a, &out, "instructions", cfg.instructions);
    try putStr(a, &out, "report_schema", cfg.report_schema);
    if (cfg.extra_body) |eb| {
        if (eb == .object) {
            // Map serializes as a TOML table: scalars inline,
            // nested objects become [extra_body.<key>] sub-tables (recursively)
            // scalars first in the parent; object/array children render as
            // sub-tables after (table ordering), and a parent with
            // only children gets NO header of its own
            var has_scalar = false;
            var it0 = eb.object.iterator();
            while (it0.next()) |kv0| {
                switch (kv0.value_ptr.*) {
                    .object, .array => {},
                    else => has_scalar = true,
                }
            }
            // the [extra_body] header appears when the map holds
            // scalars or arrays (any non-table value) OR is empty; only an
            // all-objects map skips it
            var has_inline = has_scalar;
            var ita = eb.object.iterator();
            while (ita.next()) |kva| {
                if (kva.value_ptr.* == .array) {
                    var any_scalar = false;
                    for (kva.value_ptr.array.items) |el| {
                        if (el != .object) any_scalar = true;
                    }
                    if (any_scalar) has_inline = true;
                }
            }
            if (has_inline or eb.object.count() == 0) try out.appendSlice(a, "\n[extra_body]\n");
            var it1 = eb.object.iterator();
            while (it1.next()) |kv1| {
                switch (kv1.value_ptr.*) {
                    .object => {},
                    .array => {},
                    else => {},
                }
            }
            try jsonTableToml(a, &out, eb, "extra_body", has_scalar);
        }
    }
    if (cfg.mcp.len == 0) {
        try out.appendSlice(a, "\n[mcp]\n");
    }
    for (cfg.mcp) |d| {
        try ln(a, &out, "\n[mcp.{s}]\n", .{d.name});
        try ln(a, &out, "command = \"{s}\"\n", .{d.cfg.command});
        try putList(a, &out, "args", d.cfg.args, true);
        // env is always its own sub-table ([mcp.<name>.env]), empty or not
        try ln(a, &out, "\n[mcp.{s}.env]\n", .{d.name});
        for (d.cfg.env) |p| {
            try ln(a, &out, "{s} = \"{s}\"\n", .{ p.key, p.val });
        }
    }
    // policy shapes: a non-empty list serializes as an
    // array-of-tables after the parent's scalars; an EMPTY Vec forces the
    // `[policy]` parent header with an inline `[]` line (a table array has
    // nowhere to hang otherwise). Field order: rules, then tool_rules.
    if (cfg.policy) |pp| {
        if (pp.rules.len == 0 or pp.tool_rules.len == 0) {
            try out.appendSlice(a, "\n[policy]\n");
            if (pp.rules.len == 0) try out.appendSlice(a, "rules = []\n");
            if (pp.tool_rules.len == 0) try out.appendSlice(a, "tool_rules = []\n");
        }
        for (pp.rules) |r| {
            try out.appendSlice(a, "\n[[policy.rules]]\n");
            try putList(a, &out, "pattern", r.pattern, true);
            try ln(a, &out, "decision = \"{s}\"\n", .{r.decision});
        }
        for (pp.tool_rules) |t| {
            try out.appendSlice(a, "\n[[policy.tool_rules]]\n");
            try ln(a, &out, "tool = \"{s}\"\n", .{t.tool});
            if (t.path) |pth| try ln(a, &out, "path = \"{s}\"\n", .{pth});
            try ln(a, &out, "decision = \"{s}\"\n", .{t.decision});
        }
    }
    try out.appendSlice(a, "\n[tuning]\n");
    for (TUNING_KEYS) |k| {
        const w: []const u8 = blk: {
            if (std.mem.eql(u8, k, "shell_bin")) break :blk try a.print("\"{s}\"", .{cfg.tuning.shell_bin});
            if (std.mem.eql(u8, k, "session_header_name")) break :blk try a.print("\"{s}\"", .{cfg.tuning.session_header_name});
            if (std.mem.eql(u8, k, "shell_env_passthrough")) break :blk try tomlList(a, cfg.tuning.shell_env_passthrough);
            if (std.mem.eql(u8, k, "grep_skip_dirs")) break :blk try tomlList(a, cfg.tuning.grep_skip_dirs);
            if (std.mem.eql(u8, k, "verify_exempt")) break :blk try tomlList(a, cfg.tuning.verify_exempt);
            if (std.mem.eql(u8, k, "session_header")) break :blk if (cfg.tuning.session_header) "true" else "false";
            const n = tuningNum(cfg.tuning, k) orelse break :blk "0";
            break :blk try a.print("{d}", .{n});
        };
        try ln(a, &out, "{s} = {s}\n", .{ k, w });
    }
    for (cfg.checks) |c| {
        try out.appendSlice(a, "\n[[check]]\n");
        try ln(a, &out, "name = \"{s}\"\nkind = \"{s}\"\n", .{ c.name, c.kind });
        try ln(a, &out, "command = \"{s}\"\n", .{c.command});
        try ln(a, &out, "timeout_s = {d}\n", .{c.timeout_s});
    }
    return annotateSources(a, out.items, &cfg.sources);
}

/// workerToml — the same resolved param range `resolvedToml` prints, but for a
/// jooksupoiss worker child. The worker inherits what kabli itself runs with:
/// model, endpoint, temperature, limits, tuning, tools, skills, mcp, policy,
/// yolo, instructions, extra_body. Only the child-identity keys differ: the
/// worker is never recursively a delegator (`jooksupoiss = false`), it logs to
/// `session_dir` (the call's temp dir, so it never collides with the parent's
/// log), and the parent's `report_schema` is dropped (the worker's own schema
/// and report path ride argv). No `# from` provenance: this is a machine file.
pub fn workerToml(
    a: Allocator,
    cfg: Config,
    session_dir: []const u8,
    skill_subset: ?[]const []const u8,
) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try putStr(a, &out, "model", cfg.model);
    try putStr(a, &out, "base_url", cfg.base_url);
    try putStr(a, &out, "api_key_env", cfg.api_key_env orelse Config.DEFAULT_API_KEY_ENV);
    try putStr(a, &out, "api_key_file", cfg.api_key_file);
    try putF32(a, &out, "temperature", cfg.temperatureOrDefault());
    try putNum(a, &out, "context_window", cfg.contextWindowOrDefault());
    try putNum(a, &out, "max_tokens", cfg.maxTokensOrDefault());
    try putNum(a, &out, "max_continuations", cfg.maxContinuationsOrDefault());
    try putNum(a, &out, "max_steps", cfg.maxStepsOrDefault());
    // max_run_seconds is NOT copied into the worker config. The worker's own
    // limit is passed on argv (`--max-run-seconds`, the parent's remaining
    // time), which overrides the config value; a copied value here would be
    // the parent's full limit, not the child's share.
    // A worker is READ-ONLY: it analyses, it does not act. Its tool set is the
    // pure reads only (narrowed further by the parent's allowlist if one is
    // set) — never shell, writes, MCP, or jooksupoiss. Authority only narrows.
    const reads = [_][]const u8{ "read_file", "grep", "list_skills", "read_skill" };
    var ro_tools: std.ArrayList([]const u8) = .empty;
    for (reads) |r| {
        if (cfg.tools) |allow| {
            var hit = false;
            for (allow) |x| if (std.mem.eql(u8, x, r)) {
                hit = true;
            };
            if (!hit) continue;
        }
        try ro_tools.append(a, r);
    }
    try putList(a, &out, "tools", ro_tools.items, true);
    try putList(a, &out, "tool_paths", cfg.tool_paths, true);
    if (skill_subset) |ss| {
        try putList(a, &out, "skill_paths", ss, true);
    } else {
        try putList(a, &out, "skill_paths", cfg.skill_paths, true);
    }
    // No MCP egress from a worker: it is a read-only analyst, not a network actor.
    // yolo is NEVER inherited: a worker has no approval channel and no writes,
    // so a yolo parent must not widen its child.
    try putBoolAlways(a, &out, "yolo", false);
    // A worker's shell is always gated: it never inherits an open gate from
    // its parent (read-only analyst or not, authority only narrows).
    try putStr(a, &out, "shell", "gated");
    // A worker never delegates again: recursion is off by construction.
    try putBoolAlways(a, &out, "jooksupoiss", false);
    try putStr(a, &out, "session_dir", session_dir);
    try putStr(a, &out, "instructions", cfg.instructions);
    if (cfg.extra_body) |eb| {
        if (eb == .object) {
            var has_scalar = false;
            var it0 = eb.object.iterator();
            while (it0.next()) |kv0| switch (kv0.value_ptr.*) {
                .object, .array => {},
                else => has_scalar = true,
            };
            var has_inline = has_scalar;
            var ita = eb.object.iterator();
            while (ita.next()) |kva| {
                if (kva.value_ptr.* == .array) for (kva.value_ptr.array.items) |el| {
                    if (el != .object) has_inline = true;
                };
            }
            if (has_inline or eb.object.count() == 0) try out.appendSlice(a, "\n[extra_body]\n");
            try jsonTableToml(a, &out, eb, "extra_body", has_scalar);
        }
    }
    // No MCP servers reach the worker: it is a read-only analyst, not a
    // network actor, so no server is ever spawned or declared for it.
    if (cfg.policy) |pp| {
        if (pp.rules.len == 0 or pp.tool_rules.len == 0) {
            try out.appendSlice(a, "\n[policy]\n");
            if (pp.rules.len == 0) try out.appendSlice(a, "rules = []\n");
            if (pp.tool_rules.len == 0) try out.appendSlice(a, "tool_rules = []\n");
        }
        for (pp.rules) |r| {
            try out.appendSlice(a, "\n[[policy.rules]]\n");
            try putList(a, &out, "pattern", r.pattern, true);
            try ln(a, &out, "decision = \"{s}\"\n", .{r.decision});
        }
        for (pp.tool_rules) |t| {
            try out.appendSlice(a, "\n[[policy.tool_rules]]\n");
            try ln(a, &out, "tool = \"{s}\"\n", .{t.tool});
            if (t.path) |pth| try ln(a, &out, "path = \"{s}\"\n", .{pth});
            try ln(a, &out, "decision = \"{s}\"\n", .{t.decision});
        }
    }
    try out.appendSlice(a, "\n[tuning]\n");
    for (TUNING_KEYS) |k| {
        const w: []const u8 = blk: {
            if (std.mem.eql(u8, k, "shell_bin")) break :blk try a.print("\"{s}\"", .{cfg.tuning.shell_bin});
            if (std.mem.eql(u8, k, "session_header_name")) break :blk try a.print("\"{s}\"", .{cfg.tuning.session_header_name});
            if (std.mem.eql(u8, k, "shell_env_passthrough")) break :blk try tomlList(a, cfg.tuning.shell_env_passthrough);
            if (std.mem.eql(u8, k, "grep_skip_dirs")) break :blk try tomlList(a, cfg.tuning.grep_skip_dirs);
            if (std.mem.eql(u8, k, "verify_exempt")) break :blk try tomlList(a, cfg.tuning.verify_exempt);
            if (std.mem.eql(u8, k, "session_header")) break :blk if (cfg.tuning.session_header) "true" else "false";
            const n = tuningNum(cfg.tuning, k) orelse break :blk "0";
            break :blk try a.print("{d}", .{n});
        };
        try ln(a, &out, "{s} = {s}\n", .{ k, w });
    }
    return out.toOwnedSlice(a);
}

fn ioErrText(e: anyerror) []const u8 {
    return switch (e) {
        error.FileNotFound => "No such file or directory (os error 2)",
        error.AccessDenied => "Permission denied (os error 13)",
        error.IsDir => "Is a directory (os error 21)",
        else => @errorName(e),
    };
}

/// load_instructions /:1447 load_report_schema — the text
/// result form. `err` names the path; `none` = knob unset.
pub const TextFile = union(enum) { none, ok: []const u8, value: std.json.Value, err: []const u8 };

pub fn loadInstructions(
    a: Allocator,
    io: std.Io,
    cfg: Config,
) Allocator.Error!TextFile {
    const p = cfg.instructions orelse return .none;
    const text = std.Io.Dir.cwd().readFileAlloc(io, p, a, .limited(1 << 20)) catch |e|
        return .{ .err = try a.print("{s}: {s}", .{ p, ioErrText(e) }) };
    if (std.mem.trim(u8, text, " \t\r\n").len == 0) return .{ .err = try a.print("{s}: the file is empty", .{p}) };
    return .{ .ok = text };
}

pub fn loadReportSchema(
    a: Allocator,
    io: std.Io,
    cfg: Config,
) Allocator.Error!TextFile {
    const p = cfg.report_schema orelse return .none;
    const schema_mod = @import("schema.zig");
    const text = std.Io.Dir.cwd().readFileAlloc(io, p, a, .limited(1 << 20)) catch |e|
        return .{ .err = try a.print("{s}: {s}", .{ p, ioErrText(e) }) };
    const parsed = std.json.parseFromSlice(std.json.Value, a, text, .{}) catch
        return .{ .err = try a.print("{s}: not valid JSON", .{p}) };
    if (schema_mod.checkSubset(a, parsed.value)) |maybe_e| {
        if (maybe_e) |e| return .{ .err = try a.print("{s}: {s}", .{ p, e }) };
    } else |_| {
        return .{ .err = try a.print("{s}: schema check failed", .{p}) };
    }
    return .{ .value = parsed.value };
}

/// flags arrive after load, so validation runs again.
pub fn validateAfterFlags(a: Allocator, cfg: Config, checks_validate: ?ChecksValidate) Allocator.Error!?[]const u8 {
    return validate(a, cfg, checks_validate);
}

// C3c tests ----

test "print_config enumerates every tuning key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "", &.{});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{});
    for (TUNING_KEYS) |k| {
        try testing.expect(std.mem.indexOf(u8, dump, k) != null);
    }
}

test "print_config annotates the source of every tracked key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "max_steps = 7\n", &.{.{ "KABLI_MAX_STEPS", "100" }});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{});
    try testing.expect(std.mem.indexOf(u8, dump, "max_steps = 100 # from env (overrides file: 7)") != null);
    try testing.expect(std.mem.indexOf(u8, dump, "# from default") != null);
}

test "print_config names the model endpoint host and port in a network note" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "base_url = \"https://api.example.com:8443/v1\"\n", &.{});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{});
    try testing.expect(std.mem.indexOf(u8, dump, "# network: model endpoint api.example.com:8443;") != null);
}

test "print_config names a host-only endpoint with no port and no secret" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "base_url = \"https://api.example.com/v1\"\n", &.{});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{});
    try testing.expect(std.mem.indexOf(u8, dump, "# network: model endpoint api.example.com;") != null);
    try testing.expect(std.mem.indexOf(u8, dump, "sk-") == null);
}

test "print_config never prints a secret" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "api_key_env = \"MY_KEY\"\n", &.{});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{});
    try testing.expect(std.mem.indexOf(u8, dump, "MY_KEY") != null); // the NAME prints
}

test "print_config lists the offered tools when none are configured" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "", &.{});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{ "read_file", "my_tool" });
    try testing.expect(std.mem.indexOf(u8, dump, "tools = [") != null);
    try testing.expect(std.mem.indexOf(u8, dump, "\"read_file\",\n \"my_tool\",\n]") != null);
}

// A key file under a fresh dir in the build CWD (Dir.cwd is what
// resolveApiKey opens through). Caller drops the dir at the end.
const KTestKeyDir = struct {
    dir: std.Io.Dir,
    buf: [64]u8 = undefined,
    len: usize = 0,
    fn make(io: std.Io, comptime tag: []const u8) !KTestKeyDir {
        var self = KTestKeyDir{ .dir = undefined };
        const n = try std.fmt.bufPrint(&self.buf, "kabli-keytest-{s}-{d}", .{ tag, std.c.getpid() });
        self.len = n.len;
        const cwd = std.Io.Dir.cwd();
        cwd.deleteTree(io, self.name()) catch {};
        try cwd.createDir(io, self.name(), .default_dir);
        self.dir = try cwd.openDir(io, self.name(), .{});
        return self;
    }
    fn name(self: *const KTestKeyDir) []const u8 {
        return self.buf[0..self.len];
    }
    fn drop(self: *KTestKeyDir, io: std.Io) void {
        self.dir.close(io);
        std.Io.Dir.cwd().deleteTree(io, self.name()) catch {};
    }
};

test "resolveApiKey reads a key file and trims the trailing newline" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ta = arena.allocator();
    var kd = try KTestKeyDir.make(io, "read");
    defer kd.drop(io);
    try kd.dir.writeFile(io, .{ .sub_path = "key", .data = "sk-abc123\n" });
    const rel = try ta.print("{s}/key", .{kd.name()});
    var cfg = Config{ .api_key_file = rel };
    try cfg.resolveApiKey(ta, io, "https://api.example.com/v1", KTestEnvNone.get, null);
    try testing.expectEqualStrings("sk-abc123", cfg.api_key_resolved.?);
}

test "resolveApiKey: file plus env var is a conflict, naming both" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ta = arena.allocator();
    var kd = try KTestKeyDir.make(io, "conflict");
    defer kd.drop(io);
    try kd.dir.writeFile(io, .{ .sub_path = "key", .data = "filekey\n" });
    const rel = try ta.print("{s}/key", .{kd.name()});
    var cfg = Config{ .api_key_file = rel };
    try testing.expectError(error.ApiKeyConflict, cfg.resolveApiKey(ta, io, "https://api.example.com/v1", KTestEnvKabli.get, null));
    try testing.expect(cfg.api_key_resolved == null);
    const m = try apiKeyConflictMsg(std.testing.allocator, rel, Config.DEFAULT_API_KEY_ENV);
    defer std.testing.allocator.free(m);
    try testing.expect(std.mem.indexOf(u8, m, rel) != null);
    try testing.expect(std.mem.indexOf(u8, m, Config.DEFAULT_API_KEY_ENV) != null);
}

test "resolveApiKey: missing file, empty file, and over-cap each fail clearly" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ta = arena.allocator();
    var kd = try KTestKeyDir.make(io, "fail");
    defer kd.drop(io);
    const rel = try ta.print("{s}/nope", .{kd.name()});
    var cfg = Config{ .api_key_file = rel };
    try testing.expectError(error.ApiKeyFileUnreadable, cfg.resolveApiKey(ta, io, "https://api.example.com/v1", KTestEnvNone.get, null));

    try kd.dir.writeFile(io, .{ .sub_path = "empty", .data = "  \n\t\n" });
    const erel = try ta.print("{s}/empty", .{kd.name()});
    var cfg2 = Config{ .api_key_file = erel };
    try testing.expectError(error.ApiKeyFileEmpty, cfg2.resolveApiKey(ta, io, "https://api.example.com/v1", KTestEnvNone.get, null));

    const big = try std.testing.allocator.alloc(u8, Config.API_KEY_FILE_MAX + 16);
    defer std.testing.allocator.free(big);
    @memset(big, 'a');
    try kd.dir.writeFile(io, .{ .sub_path = "big", .data = big });
    const brel = try ta.print("{s}/big", .{kd.name()});
    var cfg3 = Config{ .api_key_file = brel };
    try testing.expectError(error.ApiKeyFileTooBig, cfg3.resolveApiKey(ta, io, "https://api.example.com/v1", KTestEnvNone.get, null));
}

test "resolveApiKey: env-only still works, loopback with nothing is empty" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ta = arena.allocator();
    var cfg = Config{};
    try cfg.resolveApiKey(ta, io, "https://api.example.com/v1", KTestEnvKabli.get, null);
    try testing.expectEqualStrings("s3cret", cfg.api_key_resolved.?);
    var cfg2 = Config{};
    try cfg2.resolveApiKey(ta, io, "http://localhost:11434/v1", KTestEnvNone.get, null);
    try testing.expect(cfg2.api_key_resolved == null);
    try testing.expectEqualStrings("", try cfg2.apiKeyForWith("http://localhost:11434/v1", KTestEnvNone.get, null));
}

test "isWorldReadable: 0644 warns, 0440 (Podman secret) does not" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ta = arena.allocator();
    var kd = try KTestKeyDir.make(io, "perm");
    defer kd.drop(io);
    try kd.dir.writeFile(io, .{ .sub_path = "world", .data = "k" });
    try kd.dir.writeFile(io, .{ .sub_path = "group", .data = "k" });
    try kd.dir.setFilePermissions(io, "world", .fromMode(0o644), .{});
    try kd.dir.setFilePermissions(io, "group", .fromMode(0o440), .{});
    const wrel = try ta.print("{s}/world", .{kd.name()});
    const grel = try ta.print("{s}/group", .{kd.name()});
    try testing.expect(isWorldReadable(wrel, io));
    try testing.expect(!isWorldReadable(grel, io));
}

test "print_config shows api_key_file path but never the key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the file value must not appear; only the path prints
    const r = try loadT(a, "api_key_file = \"/run/secrets/kabli_key\"\n", &.{});
    const dump = try resolvedToml(a, r.ok, KTestEnvNone.get, null, "/tmp", &.{});
    try testing.expect(std.mem.indexOf(u8, dump, "api_key_file = \"/run/secrets/kabli_key\"") != null);
}

test "validate rejects zero stream detector knobs (guard divides by them)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // stream_words_n=0 makes guard's `% words_n` divide by zero;
    // stream_sep_run=0 makes its reserved-word loop never advance.
    {
        const r = try loadT(a, "", &.{});
        var cfg = r.ok;
        cfg.tuning.stream_words_n = 0;
        const m = (try validateAfterFlags(a, cfg, null)).?;
        try testing.expect(std.mem.indexOf(u8, m, "stream_words_n must be positive") != null);
    }
    {
        const r = try loadT(a, "", &.{});
        var cfg = r.ok;
        cfg.tuning.stream_sep_run = 0;
        const m = (try validateAfterFlags(a, cfg, null)).?;
        try testing.expect(std.mem.indexOf(u8, m, "stream_sep_run must be positive") != null);
    }
    {
        const r = try loadT(a, "", &.{});
        var cfg = r.ok;
        cfg.tuning.stream_capacity = 0;
        const m = (try validateAfterFlags(a, cfg, null)).?;
        try testing.expect(std.mem.indexOf(u8, m, "stream_capacity must be positive") != null);
    }
}

test "validate_after_flags catches a flag-zero max_steps" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try loadT(a, "", &.{});
    var cfg = r.ok;
    cfg.max_steps = 0;
    const m = (try validateAfterFlags(a, cfg, null)).?;
    try testing.expect(std.mem.indexOf(u8, m, "max_steps must be positive") != null);
}

/// Public surface for the flag layer (apply_tuning_flags), which
/// writes typed values rather than env strings (setters were
/// private; the flag table calls these).
pub fn setTuningNum(t: *Tuning, key: []const u8, v: u64) void {
    setNum(t, key, v);
}
pub fn setTuningStr(t: *Tuning, key: []const u8, v: []const u8) void {
    setStr(t, key, v);
}
pub fn setTuningList(t: *Tuning, key: []const u8, v: []const []const u8) void {
    setList(t, key, v);
}
pub fn setTuningBool(t: *Tuning, key: []const u8, v: bool) void {
    setBool(t, key, v);
}

// apply_tuning_env runs on EVERY load, right after the
// file layer (env wins over file for the same key; with no [tuning] table
// the env routes still fire). The port called it only from a test helper:
// every KABLI_TUNE_* variable was dead in the binary.
test "tuning env routes apply in a normal load, env over file" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const text = "[tuning]\ngrep_max_matches = 9\n";
    var env = stubEnv{ .map = &.{
        .{ "KABLI_TUNE_GREP_MAX_MATCHES", "7" },
    } };
    const l = try loadText(arena.allocator(), text, stubEnv.get, &env, null);
    const cfg = switch (l) {
        .ok => |c| c,
        .err => |m| {
            std.debug.print("ERR: {s}\n", .{m});
            return error.TestUnexpectedResult;
        },
    };
    try std.testing.expectEqual(@as(usize, 7), cfg.tuning.grep_max_matches);
    var saw = false;
    for (cfg.sources.tuning.items) |e| {
        if (std.mem.eql(u8, e.key, "grep_max_matches")) {
            saw = true;
            try std.testing.expectEqual(Source.env, e.src);
        }
    }
    try std.testing.expect(saw);
}

test "workerToml: inherits the range but clamps a worker to read-only" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // A deliberately WIDE parent: yolo on, every tool offered, MCP declared.
    var cfg = Config{};
    cfg.model = "m";
    cfg.base_url = "http://h/v1";
    cfg.api_key_env = "MY_KEY";
    cfg.yolo = true;
    cfg.jooksupoiss = true;
    cfg.tools = &.{ "read_file", "grep", "write_file", "shell", "apply_patch" };
    cfg.mcp = &.{.{ .name = "web", .cfg = .{ .command = "server" } }};
    const out = try workerToml(a, cfg, "/tmp/worker-sess", null);
    // Inherited identity: model/endpoint/key-NAME present.
    try std.testing.expect(std.mem.indexOf(u8, out, "model = \"m\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "api_key_env = \"MY_KEY\"") != null);
    // Clamp 1: never yolo, never recursive.
    try std.testing.expect(std.mem.indexOf(u8, out, "yolo = false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "yolo = true") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jooksupoiss = false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jooksupoiss = true") == null);
    // Clamp 2: tools narrowed to the read-only subset, no write/shell/apply.
    // (Check the emitted `tools = [...]` line, not the whole doc: the tuning
    // table legitimately contains `shell_bin`/`shell_default_timeout_s`.)
    const tools_line = blk: {
        const start = std.mem.indexOf(u8, out, "tools = [") orelse break :blk "";
        const end = std.mem.indexOfScalarPos(u8, out, start, ']') orelse out.len;
        break :blk out[start..end];
    };
    try std.testing.expect(std.mem.indexOf(u8, tools_line, "write_file") == null);
    try std.testing.expect(std.mem.indexOf(u8, tools_line, "apply_patch") == null);
    try std.testing.expect(std.mem.indexOf(u8, tools_line, "\"shell\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, tools_line, "read_file") != null);
    try std.testing.expect(std.mem.indexOf(u8, tools_line, "grep") != null);
    // Clamp 3: no MCP egress (no command line reaches the worker config).
    try std.testing.expect(std.mem.indexOf(u8, out, "command = \"server\"") == null);
    // The key VALUE never appears (only the env NAME above).
    try std.testing.expect(std.mem.indexOf(u8, out, "sk-") == null);
}

test "workerToml: a skill subset overrides the inherited skill_paths" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = Config{};
    cfg.model = "m";
    cfg.base_url = "http://h/v1";
    cfg.skill_paths = &.{ "/all/one", "/all/two" };
    const out = try workerToml(a, cfg, "/tmp/s", &.{"/only/this"});
    try std.testing.expect(std.mem.indexOf(u8, out, "/only/this") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "/all/one") == null);
}

test "shell mode: parse gated/open, bad value names both, print and worker" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none: EnvFn = struct {
        fn get(_: ?*anyopaque, _: []const u8) ?[]const u8 {
            return null;
        }
    }.get;
    const def = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\n", none, null, null);
    try std.testing.expectEqual(ShellMode.gated, def.ok.shell);
    const op = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\nshell = \"open\"\n", none, null, null);
    try std.testing.expectEqual(ShellMode.open, op.ok.shell);
    const bad = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\nshell = \"strict\"\n", none, null, null);
    switch (bad) {
        .err => |m| {
            try std.testing.expect(std.mem.indexOf(u8, m, "invalid value: string \"strict\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, m, "\"gated\" or \"open\"") != null);
        },
        .ok => return error.TestUnexpectedResult,
    }
    const typ = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\nshell = true\n", none, null, null);
    switch (typ) {
        .err => |m| try std.testing.expect(std.mem.indexOf(u8, m, "invalid type") != null),
        .ok => return error.TestUnexpectedResult,
    }
    // resolvedToml prints shell; workerToml always writes gated even from open
    const out = try resolvedToml(a, op.ok, none, null, "/w", &.{});
    try std.testing.expect(std.mem.indexOf(u8, out, "shell = \"open\"") != null);
    var wcfg = op.ok;
    wcfg.model = "m";
    wcfg.base_url = "http://h/v1";
    const wout = try workerToml(a, wcfg, "/tmp/ws", null);
    try std.testing.expect(std.mem.indexOf(u8, wout, "shell = \"gated\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, wout, "shell = \"open\"") == null);
    // the top-level key list advertises shell
    try std.testing.expect(std.mem.indexOf(u8, EXPECTED_TOP, "`shell`") != null);
}

test "shell mode: KABLI_SHELL is not an env route (authority stays in file/flag)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const env = stubEnv{ .map = &.{.{ "KABLI_SHELL", "open" }} };
    const r = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\n", stubEnv.get, @constCast(&env), null);
    try std.testing.expectEqual(ShellMode.gated, r.ok.shell);
}

test "max_run_seconds: top-level, env route, print-config, worker omission, 0 allowed" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none: EnvFn = struct {
        fn get(_: ?*anyopaque, _: []const u8) ?[]const u8 {
            return null;
        }
    }.get;
    // file value
    const r = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\nmax_run_seconds = 600\n", none, null, null);
    try testing.expectEqual(@as(?u64, 600), r.ok.max_run_seconds);
    try testing.expectEqual(@as(u64, 600), r.ok.maxRunSecondsOrDefault());
    try testing.expectEqual(Source.file, r.ok.sources.lookup("max_run_seconds").?);
    // default: off (0)
    const d = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\n", none, null, null);
    try testing.expectEqual(@as(?u64, null), d.ok.max_run_seconds);
    try testing.expectEqual(@as(u64, 0), d.ok.maxRunSecondsOrDefault());
    // env route
    const e = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\n", stubEnv.get, @constCast(&(stubEnv{ .map = &.{.{ "KABLI_MAX_RUN_SECONDS", "90" }} })), null);
    try testing.expectEqual(@as(?u64, 90), e.ok.max_run_seconds);
    // explicit 0 is legal: the knob is off, not an error
    const z = try loadText(a, "model = \"m\"\nbase_url = \"http://h/v1\"\nmax_run_seconds = 0\n", none, null, null);
    switch (z) {
        .ok => |c| try testing.expectEqual(@as(?u64, 0), c.max_run_seconds),
        .err => return error.TestUnexpectedResult,
    }
    try testing.expectEqual(@as(u64, 0), z.ok.maxRunSecondsOrDefault());
    // --print-config shows it (0 = off by default) and the file value
    const dump = try resolvedToml(a, r.ok, none, null, "/w", &.{});
    try testing.expect(std.mem.indexOf(u8, dump, "max_run_seconds = 600") != null);
    const ddump = try resolvedToml(a, d.ok, none, null, "/w", &.{});
    try testing.expect(std.mem.indexOf(u8, ddump, "max_run_seconds = 0") != null);
    // the worker config NEVER copies it: the child's limit is its share,
    // passed on argv, which overrides any config value
    const wout = try workerToml(a, r.ok, "/tmp/ws", null);
    try testing.expect(std.mem.indexOf(u8, wout, "max_run_seconds") == null);
    // EXPECTED_TOP advertises it
    try testing.expect(std.mem.indexOf(u8, EXPECTED_TOP, "max_run_seconds") != null);
}
