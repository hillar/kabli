//! blurb: Operator-defined text tools.
//! Operator-defined text tools: one `+++` TOML-frontmatter file + raw shell
//! body each, loaded from explicit `--tool <path>` flags (no autodiscovery).
//! Execution desugars to the shell path: render → gate → approval →
//! persistent shell → shared trim. Secrets arrive via `{env.NAME}` from
//! kabli's own environment; the rendered command never reaches approval UI.
//! src/tools/; also carries the regex subset engine
//! that grep.zig builds on. Zig std has no regex: the subset (anchors,
//! classes, quantifiers, groups, alternation, `\d\w\s\b`) is hand-built at the
//! tail of this file. A pattern beyond the subset is a hard error
//! (error.BadPattern), never silently reduced, and never a dependency.

const std = @import("std");
const help_text = @import("help_text.zig");
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const schema_mod = @import("schema.zig");
const Engine = @import("engine.zig");
const mcp_client = @import("mcp_client.zig");

/// Operator-facing format spec, printed by `kabli help tool`. The literal
/// lives in `help_text.zig` (the module `kabli help tool` prints); this alias
/// keeps the parser and the printed help one source, so they cannot drift.
pub const TOOL_FILE_HELP: []const u8 = help_text.HELP_TOOL;

/// Default value gate (when a param declares no `pattern`): shell-
/// metachar-free and URL-safe — the injection boundary.
pub const DEFAULT_PATTERN = "^[A-Za-z0-9_.:+,/@=%-]+$";

pub const ParamType = enum {
    str,
    int,
    num,
    boolean,

    pub fn parse(s: []const u8) ?ParamType {
        if (std.mem.eql(u8, s, "string")) return .str;
        if (std.mem.eql(u8, s, "integer")) return .int;
        if (std.mem.eql(u8, s, "number")) return .num;
        if (std.mem.eql(u8, s, "boolean")) return .boolean;
        return null;
    }

    pub fn schemaStr(self: ParamType) []const u8 {
        return switch (self) {
            .str => "string",
            .int => "integer",
            .num => "number",
            .boolean => "boolean",
        };
    }

    /// Value accessors: string / i64|u64 / f64 / bool.
    pub fn matches(self: ParamType, v: std.json.Value) bool {
        return switch (self) {
            .str => v == .string,
            // JSON has one number type: `3.0` is an integer no matter that
            // std.json tagged it.float. Accept it when the value is integral
            // (a real fraction still fails); the model writing `3.0` for an
            // int param is common and must not read as a type error.
            .int => v == .integer or v == .number_string or (v == .float and isIntegralFloat(v.float)),
            .num => v == .integer or v == .float or v == .number_string,
            .boolean => v == .bool,
        };
    }

    fn isIntegralFloat(f: f64) bool {
        return std.math.isFinite(f) and @trunc(f) == f;
    }

    pub fn defaultOk(self: ParamType, d: []const u8) bool {
        return switch (self) {
            .str => true,
            .int => blk: {
                _ = std.fmt.parseInt(i64, d, 10) catch break :blk false;
                _ = std.fmt.parseInt(u64, d, 10) catch break :blk false;
                break :blk true;
            },
            .num => blk: {
                _ = std.fmt.parseFloat(f64, d) catch break :blk false;
                break :blk true;
            },
            .boolean => std.mem.eql(u8, d, "true") or std.mem.eql(u8, d, "false"),
        };
    }
};

pub const Param = struct {
    name: []const u8,
    ty: ParamType,
    desc: []const u8,
    required: bool,
    pattern: []const u8, // regex source; matched with regex.zig at render
    default: ?[]const u8,
};

/// One loaded text tool. All strings are owned by the loader's arena
/// (bounded, lives for the run).
pub const TextTool = struct {
    name: []const u8,
    desc: []const u8,
    schema_json: []const u8, // serialized JSON schema for the model
    template: []const u8,
    params: []Param,
    timeout_secs: u64,

    /// The raw body, unrendered. The policy gate decides on the RENDERED
    /// text, but the template is what the operator wrote.
    pub fn body(self: *const TextTool) []const u8 {
        return self.template;
    }
};

// TOML frontmatter subset ----------------------------------------------
// The frontmatter grammar is fixed (see TOOL_FILE_HELP): top-level
// `name`/`description`/`timeout_secs` strings + one `[params.X]` table per
// param with string/bool fields. A tiny line parser (no TOML dependency);
// unknown keys are ignored.

pub const ParamSpec = struct {
    ty: []const u8 = "",
    description: []const u8 = "",
    required: bool = false,
    pattern: ?[]const u8 = null,
    default: ?[]const u8 = null,
};

pub const ToolFile = struct {
    name: []const u8 = "",
    description: []const u8 = "",
    timeout_secs: ?u64 = null,
    params: std.array_hash_map.String(ParamSpec) = .empty,
};

const TomlError = error{BadToml} || Allocator.Error;

fn tomlUnquote(a: Allocator, raw: []const u8) TomlError![]const u8 {
    if (raw.len < 2 or raw[0] != '"' or raw[raw.len - 1] != '"') return error.BadToml;
    const inner = raw[1 .. raw.len - 1];
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < inner.len) {
        if (inner[i] == '\\') {
            if (i + 1 >= inner.len) return error.BadToml;
            const e = inner[i + 1];
            const rep: u8 = switch (e) {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                '"' => '"',
                '\\' => '\\',
                else => return error.BadToml,
            };
            try out.append(a, rep);
            i += 2;
        } else {
            try out.append(a, inner[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(a);
}

fn parseTomlU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 10) catch null;
}

fn parseBool(s: []const u8) ?bool {
    if (std.mem.eql(u8, s, "true")) return true;
    if (std.mem.eql(u8, s, "false")) return false;
    return null;
}

/// Parses the fixed frontmatter shape. `a` must be an arena; all strings
/// alias or dupe into it.
pub fn parseToolToml(a: Allocator, front: []const u8) TomlError!ToolFile {
    var file = ToolFile{};
    var cur_param: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, front, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (line.len >= 2 and line[0] == '[' and line[line.len - 1] == ']') {
            const inner = std.mem.trim(u8, line[1 .. line.len - 1], " \t");
            if (std.mem.startsWith(u8, inner, "params.")) {
                cur_param = try a.dupe(u8, inner["params.".len..]);
                const gop = try file.params.getOrPut(a, cur_param.?);
                if (!gop.found_existing) gop.value_ptr.* = .{};
            } else {
                cur_param = null;
            }
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.BadToml;
        const key = std.mem.trim(u8, line[0..eq], " \t");
        var val = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (std.mem.indexOfScalar(u8, val, '#')) |h| {
            // strip a trailing comment only when the '#' sits outside quotes:
            // an even number of `"` before it means we are not inside a string.
            var quotes: usize = 0;
            for (val[0..h]) |c| {
                if (c == '"') quotes += 1;
            }
            if (quotes % 2 == 0) val = std.mem.trim(u8, val[0..h], " \t");
        }
        if (cur_param) |pname| {
            const spec = file.params.getPtr(pname) orelse return error.BadToml;
            if (std.mem.eql(u8, key, "type")) {
                spec.ty = try tomlUnquote(a, val);
            } else if (std.mem.eql(u8, key, "description")) {
                spec.description = try tomlUnquote(a, val);
            } else if (std.mem.eql(u8, key, "required")) {
                spec.required = parseBool(val) orelse return error.BadToml;
            } else if (std.mem.eql(u8, key, "pattern")) {
                spec.pattern = try tomlUnquote(a, val);
            } else if (std.mem.eql(u8, key, "default")) {
                spec.default = try tomlUnquote(a, val);
            }
        } else {
            if (std.mem.eql(u8, key, "name")) {
                file.name = try tomlUnquote(a, val);
            } else if (std.mem.eql(u8, key, "description")) {
                file.description = try tomlUnquote(a, val);
            } else if (std.mem.eql(u8, key, "timeout_secs")) {
                file.timeout_secs = parseTomlU64(val) orelse return error.BadToml;
            }
        }
    }
    return file;
}

/// `+++` frontmatter split. Returns the TOML text and the raw shell body.
pub fn splitFrontmatter(text: []const u8) ?struct { front: []const u8, template: []const u8 } {
    // a UTF-8 BOM (editors on Windows add one) must not hide the opening
    // fence, or the file loads with no metadata and no error.
    const body = if (std.mem.startsWith(u8, text, "\xEF\xBB\xBF")) text[3..] else text;
    var pos: usize = 0;
    var lines = std.mem.splitScalar(u8, body, '\n');
    const first = lines.next() orelse return null;
    if (!std.mem.eql(u8, std.mem.trim(u8, first, " \t\r"), "+++")) return null;
    pos += first.len + 1;
    const front_start = pos;
    while (lines.next()) |l| {
        if (std.mem.eql(u8, std.mem.trim(u8, l, " \t\r"), "+++")) {
            // the closing fence may be the last bytes with no trailing
            // newline (a file saved without one); +1 only when a newline
            // is actually there, else the slice would run past the end.
            const tpl = pos + l.len + @as(usize, if (pos + l.len < body.len) 1 else 0);
            return .{ .front = body[front_start..pos], .template = body[tpl..] };
        }
        pos += l.len + 1;
    }
    return null;
}

// placeholder scan -------------------------------------------------------
// Ref pattern: \{([A-Za-z_][A-Za-z0-9_]*|env\.[A-Za-z_][A-Za-z0-9_]*)\}.
// Anything else in braces passes through verbatim (single pass, no escapes).

pub const Ref = struct { start: usize, end: usize, inner: []const u8 };

fn isWordStart(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z') or c == '_';
}

fn isWordChar(c: u8) bool {
    return isWordStart(c) or (c >= '0' and c <= '9');
}

/// Finds the next `{name}` / `{env.NAME}` reference at or after `from`.
pub fn nextRef(template: []const u8, from: usize) ?Ref {
    var i = from;
    while (i < template.len) : (i += 1) {
        if (template[i] != '{') continue;
        var j = i + 1;
        var env_prefix = false;
        if (std.mem.startsWith(u8, template[j..], "env.")) {
            env_prefix = true;
            j += 4;
        }
        if (j >= template.len or !isWordStart(template[j])) continue;
        var k = j;
        while (k < template.len and isWordChar(template[k])) k += 1;
        if (k < template.len and template[k] == '}') {
            return .{ .start = i, .end = k + 1, .inner = template[j..k] };
        }
    }
    return null;
}

pub fn validToolName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '_';
        if (!ok) return false;
    }
    return true;
}

pub const LoadError = error{
    BadToml,
    BadPattern,
    OutOfMemory,
} || std.Io.Dir.ReadFileError || error{StreamTooLong};

/// Load + validate one tool file. Loud on everything: bad names, unknown
/// types/patterns, placeholders without declared params, defaults that fail
/// their own pattern. Fail at startup, never at 2am mid-turn.
/// On error, `err_out` (if given) receives a message like the
/// error, allocated in `a`.
pub fn loadTextTool(
    a: Allocator,
    io: std.Io,
    path: []const u8,
    tuning: *const config.Tuning,
    err_out: ?*std.ArrayList(u8),
) LoadError!TextTool {
    var fail: []const u8 = "";
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(1 << 20)) catch |e| {
        if (err_out) |out| {
            out.clearRetainingCapacity();
            // open errors render as the errno text
            const why: []const u8 = switch (e) {
                error.FileNotFound => "No such file or directory (os error 2)",
                error.AccessDenied => "Permission denied (os error 13)",
                error.IsDir => "Is a directory (os error 21)",
                else => @errorName(e),
            };
            out.print(a, "{s}: {s}", .{ path, why }) catch {};
        }
        return e;
    };
    const fm = splitFrontmatter(text) orelse {
        fail = "must start with `+++` TOML frontmatter closed by `+++`";
        return loadFail(a, path, fail, err_out);
    };
    const file = parseToolToml(a, fm.front) catch |e| {
        if (e == error.OutOfMemory) return e;
        fail = "bad TOML frontmatter";
        return loadFail(a, path, fail, err_out);
    };
    if (!validToolName(file.name)) {
        fail = try a.print("bad tool name `{s}` ([a-z0-9_]+)", .{file.name});
        return loadFail(a, path, fail, err_out);
    }
    if (std.mem.trim(u8, file.description, " \t").len == 0) {
        fail = "empty description";
        return loadFail(a, path, fail, err_out);
    }
    var params: std.ArrayList(Param) = .empty;
    var keys: std.ArrayList([]const u8) = .empty;
    var it = file.params.iterator();
    while (it.next()) |e| try keys.append(a, e.key_ptr.*);
    std.mem.sort([]const u8, keys.items, {}, lessStr);
    for (keys.items) |k| {
        const spec = file.params.get(k).?;
        const ty = ParamType.parse(spec.ty) orelse {
            fail = try a.print("param `{s}` has unknown type `{s}` (string|integer|number|boolean)", .{ k, spec.ty });
            return loadFail(a, path, fail, err_out);
        };
        const pat_src = spec.pattern orelse DEFAULT_PATTERN;
        // the pattern compiles AT LOAD with the param named;
        // an unsupported shape is an operator error at startup, never a
        // mid-turn surprise (and never a silent mis-match).
        _ = Regex.compile(a, pat_src) catch {
            fail = try a.print("param `{s}` bad pattern", .{k});
            return loadFail(a, path, fail, err_out);
        };
        if (spec.default) |d| {
            if (!ty.defaultOk(d)) {
                fail = try a.print("param `{s}` default is not a {s}", .{ k, ty.schemaStr() });
                return loadFail(a, path, fail, err_out);
            }
            // the default must pass its own pattern
            var rx = try Regex.compile(a, pat_src);
            defer rx.deinit();
            if (!rx.isMatch(d)) {
                fail = try a.print("param `{s}` default fails its pattern", .{k});
                return loadFail(a, path, fail, err_out);
            }
        }
        try params.append(a, .{
            .name = k,
            .ty = ty,
            .desc = spec.description,
            .required = spec.required,
            .pattern = pat_src,
            .default = spec.default,
        });
    }
    // every placeholder must be a declared param (env.V aside)
    var scan: usize = 0;
    while (nextRef(fm.template, scan)) |r| {
        scan = r.end;
        if (std.mem.startsWith(u8, r.inner, "env.")) continue;
        var declared = false;
        for (params.items) |p| {
            if (std.mem.eql(u8, p.name, r.inner)) declared = true;
        }
        if (!declared) {
            fail = try a.print("unknown placeholder `{{{s}}}` (not a declared param). Literal braces need a space inside: `{{ {s} }}`; a shell variable is written `${s}`", .{ r.inner, r.inner, r.inner });
            return loadFail(a, path, fail, err_out);
        }
    }
    // schema JSON: {"type":"object","properties":{...},"required":[...]}
    var schema: std.ArrayList(u8) = .empty;
    var aw: std.Io.Writer.Allocating = .fromArrayList(a, &schema);
    const w = &aw.writer;
    w.writeAll("{\"type\":\"object\",\"properties\":{") catch return error.OutOfMemory;
    var first = true;
    var req: std.ArrayList(u8) = .empty;
    for (params.items) |p| {
        if (!first) w.writeAll(",") catch return error.OutOfMemory;
        first = false;
        w.print("\"{s}\":{{\"type\":\"{s}\",\"description\":\"{s}\"}}", .{ p.name, p.ty.schemaStr(), p.desc }) catch return error.OutOfMemory;
        if (p.required) {
            if (req.items.len > 0) try req.append(a, ',');
            var rq: std.Io.Writer.Allocating = .fromArrayList(a, &req);
            defer rq.deinit();
            rq.writer.print("\"{s}\"", .{p.name}) catch return error.OutOfMemory;
        }
    }
    w.writeAll("},\"required\":[") catch return error.OutOfMemory;
    w.writeAll(req.items) catch return error.OutOfMemory;
    w.writeAll("]}") catch return error.OutOfMemory;
    const timeout = @min(@max(file.timeout_secs orelse tuning.shell_default_timeout_s, 1), @max(tuning.shell_max_timeout_s, 1));
    return .{
        .name = file.name,
        .desc = file.description,
        .schema_json = try aw.toOwnedSlice(),
        .template = fm.template,
        .params = try params.toOwnedSlice(a),
        .timeout_secs = timeout,
    };
}

fn lessStr(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.order(u8, x, y) == .lt;
}

fn loadFail(a: Allocator, path: []const u8, msg: []const u8, err_out: ?*std.ArrayList(u8)) LoadError {
    if (err_out) |out| {
        out.clearRetainingCapacity();
        var aw: std.Io.Writer.Allocating = .fromArrayList(a, out);
        defer aw.deinit();
        aw.writer.print("{s}: {s}", .{ path, msg }) catch {};
        out.* = aw.toArrayList();
    }
    return error.BadToml;
}

// render -----------------------------------------------------------------

/// Env lookup function: production passes kabli's own environment reader,
/// tests pass a stub map (no process-env mutation).
pub const EnvFn = *const fn (ctx: ?*anyopaque, name: []const u8) ?[]const u8;

pub const RenderError = error{ OutOfMemory, MissingEnv, UnknownParam, BadType, FailsPattern, MissingRequired, BadPattern };

/// Render the template: single pass (a value containing braces is never
/// re-substituted). `out` is appended to; caller owns the buffer.
pub fn render(
    tool: *const TextTool,
    a: Allocator,
    args: ?std.json.Value,
    env_ctx: ?*anyopaque,
    env_fn: EnvFn,
    out: *std.ArrayList(u8),
) (Allocator.Error || RenderError)!void {
    // An argument the tool does not declare is a model typo (`dommain`).
    if (args) |av| {
        if (av == .object) {
            var it = av.object.iterator();
            while (it.next()) |e| {
                var declared = false;
                for (tool.params) |p| {
                    if (std.mem.eql(u8, p.name, e.key_ptr.*)) declared = true;
                }
                if (!declared) {
                    var names: std.ArrayList(u8) = .empty;
                    for (tool.params, 0..) |p, i| {
                        if (i > 0) try names.append(a, ',');
                        try names.appendSlice(a, p.name);
                    }
                    if (tool.params.len == 0) try names.appendSlice(a, "none");
                    out.clearRetainingCapacity();
                    try out.appendSlice(a, try a.print("{s}: unknown param `{s}` (declared: {s})", .{ tool.name, e.key_ptr.*, names.items }));
                    return error.UnknownParam;
                }
            }
        }
    }
    var values = try a.alloc([]const u8, tool.params.len);
    for (tool.params, 0..) |p, pi| {
        var v: []const u8 = "";
        var supplied = false;
        if (args) |av| {
            if (av == .object) {
                if (av.object.get(p.name)) |jv| {
                    supplied = true;
                    if (!p.ty.matches(jv)) {
                        out.clearRetainingCapacity();
                        // `got {v}` renders the VALUE (5,
                        // "abc"), not a type label
                        const shown = switch (jv) {
                            .string => |x| try a.print("\"{s}\"", .{x}),
                            else => mcp_client.stringifyValue(a, jv) catch "value",
                        };
                        try out.appendSlice(a, try a.print("{s}: param `{s}` wants {s}, got {s}", .{ tool.name, p.name, p.ty.schemaStr(), shown }));
                        return error.BadType;
                    }
                    v = switch (jv) {
                        .string => |s| s,
                        .integer => |n| try a.print("{d}", .{n}),
                        .float => |f| try a.print("{d}", .{f}),
                        .bool => |b| if (b) "true" else "false",
                        else => "",
                    };
                }
            }
        }
        if (!supplied) {
            if (p.default) |d| {
                v = d;
            } else if (p.required) {
                out.clearRetainingCapacity();
                try out.appendSlice(a, try a.print("{s}: missing required param `{s}`", .{ tool.name, p.name }));
                return error.MissingRequired;
            }
        }
        // An omitted optional param with no default renders empty and skips
        // the pattern (the default pattern needs >= 1 char).
        const omitted = !supplied and p.default == null and !p.required;
        if (!omitted) {
            var rx = try Regex.compile(a, p.pattern);
            defer rx.deinit();
            if (!rx.isMatch(v)) {
                out.clearRetainingCapacity();
                try out.appendSlice(a, try a.print("{s}: param `{s}` fails its pattern", .{ tool.name, p.name }));
                return error.FailsPattern;
            }
        }
        values[pi] = v;
    }
    var last: usize = 0;
    var scan: usize = 0;
    while (nextRef(tool.template, scan)) |r| {
        try out.appendSlice(a, tool.template[last..r.start]);
        if (std.mem.startsWith(u8, r.inner, "env.")) {
            const var_name = r.inner["env.".len..];
            const val = env_fn(env_ctx, var_name) orelse {
                out.clearRetainingCapacity();
                try out.appendSlice(a, try a.print("{s}: env `{s}` is not set", .{ tool.name, var_name }));
                return error.MissingEnv;
            };
            try out.appendSlice(a, val);
        } else {
            // load-validated: always declared; defensive anyway
            var found = false;
            for (tool.params, 0..) |p, pi| {
                if (std.mem.eql(u8, p.name, r.inner)) {
                    try out.appendSlice(a, values[pi]);
                    found = true;
                }
            }
            if (!found) {
                out.clearRetainingCapacity();
                try out.appendSlice(a, try a.print("{s}: unknown placeholder `{{{s}}}`", .{ tool.name, r.inner }));
                return error.UnknownParam;
            }
        }
        last = r.end;
        scan = r.end;
    }
    try out.appendSlice(a, tool.template[last..]);
}

fn jsonKind(v: std.json.Value) []const u8 {
    return switch (v) {
        .null => "null",
        .bool => "boolean",
        .integer, .float, .number_string => "number",
        .string => "string",
        .array => "array",
        .object => "object",
    };
}

/// Approval label: params only, never the rendered command — the template
/// is operator-authored and trusted, the secret-bearing render must never
/// reach approval UI. Long values are cut at 120 chars.
pub fn approvalLabel(a: Allocator, name: []const u8, args: ?std.json.Value, out: *std.ArrayList(u8)) Allocator.Error!void {
    const av = args orelse {
        try out.appendSlice(a, name);
        return;
    };
    if (av != .object) {
        try out.appendSlice(a, name);
        return;
    }
    var keys: std.ArrayList([]const u8) = .empty;
    var it = av.object.iterator();
    while (it.next()) |e| try keys.append(a, e.key_ptr.*);
    std.mem.sort([]const u8, keys.items, {}, lessStr);
    try out.appendSlice(a, name);
    try out.appendSlice(a, "(");
    for (keys.items, 0..) |k, i| {
        if (i > 0) try out.appendSlice(a, " ");
        try out.appendSlice(a, k);
        try out.appendSlice(a, "=");
        const jv = av.object.get(k).?;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        switch (jv) {
            .string => |s| {
                try buf.append(a, '"');
                try buf.appendSlice(a, s);
                try buf.append(a, '"');
            },
            .integer => |n| try buf.appendSlice(a, try a.print("{d}", .{n})),
            .float => |f| try buf.appendSlice(a, try a.print("{d}", .{f})),
            .bool => |b| try buf.appendSlice(a, if (b) "true" else "false"),
            else => try buf.appendSlice(a, "null"),
        }
        // truncate to 120 chars + ellipsis
        if (buf.items.len > 120) {
            try out.appendSlice(a, buf.items[0..120]);
            try out.appendSlice(a, "…");
        } else {
            try out.appendSlice(a, buf.items);
        }
    }
    try out.appendSlice(a, ")");
}

/// Every `{env.V}` the template injects. All of them are treated as
/// secrets: a tool file that interpolates a name is by definition pulling
/// a credential in. Appends to `out`.
pub fn secretEnvVars(a: Allocator, template: []const u8, out: *std.ArrayList([]const u8)) Allocator.Error!void {
    var scan: usize = 0;
    while (std.mem.indexOfPos(u8, template, scan, "{env.")) |i| {
        const rest = template[i + 5 ..];
        const end = std.mem.indexOfScalar(u8, rest, '}') orelse break;
        try out.append(a, rest[0..end]);
        scan = i + 5;
    }
}

// tests ------------------------------------------------------------------

const testing = std.testing;

fn fixture(a: Allocator, tag: []const u8, content: []const u8) ![]u8 {
    var buf: [64]u8 = undefined;
    const dir_name = try std.fmt.bufPrint(&buf, "kabli-texttool-{s}-{d}", .{ tag, std.c.getpid() });
    const io = testing.io;
    const tmp = std.Io.Dir.cwd();
    tmp.deleteTree(io, dir_name) catch {};
    try tmp.createDirPath(io, dir_name);
    const path = try a.print("{s}/tool.md", .{dir_name});
    defer a.free(path);
    try tmp.writeFile(io, .{ .sub_path = path, .data = content });
    return try a.print("{s}/tool.md", .{dir_name});
}

/// Remove a `fixture` dir from the build CWD. Every `fixture` call site
/// must add `defer dropFixture(tag)`; `zig build test` runs in the repo
/// root and the scaffolding no-junk-leak gate fails if a dir survives.
fn dropFixture(tag: []const u8) void {
    var buf: [64]u8 = undefined;
    const dir_name = std.fmt.bufPrint(&buf, "kabli-texttool-{s}-{d}", .{ tag, std.c.getpid() }) catch return;
    std.Io.Dir.cwd().deleteTree(testing.io, dir_name) catch {};
}

const OTX =
    "+++\nname = \"otx_domain_dns\"\ndescription = \"Passive DNS.\"\ntimeout_secs = 30\n\n" ++
    "[params.domain]\ntype = \"string\"\ndescription = \"Domain\"\nrequired = true\npattern = \"^[A-Za-z0-9.-]+$\"\n\n" ++
    "[params.limit]\ntype = \"integer\"\ndescription = \"Max records\"\nrequired = true\n+++\n" ++
    "curl \"https://x/{domain}?limit={limit}\" -H \"K: {env.OTX_API_KEY}\"\n";

fn stubEnv(ctx: ?*anyopaque, name: []const u8) ?[]const u8 {
    const map: *std.StaticStringMap([]const u8) = @ptrCast(@alignCast(ctx.?));
    return map.get(name);
}

fn renderOk(a: Allocator, t: *const TextTool, args_json: []const u8, env_map: *std.StaticStringMap([]const u8)) ![]u8 {
    const args = try std.json.parseFromSlice(std.json.Value, a, args_json, .{});
    var out: std.ArrayList(u8) = .empty;
    try render(t, a, args.value, env_map, stubEnv, &out);
    return out.toOwnedSlice(a);
}

fn renderErr(a: Allocator, t: *const TextTool, args_json: []const u8, env_map: *std.StaticStringMap([]const u8)) ![]u8 {
    const args = try std.json.parseFromSlice(std.json.Value, a, args_json, .{});
    var out: std.ArrayList(u8) = .empty;
    render(t, a, args.value, env_map, stubEnv, &out) catch |e| {
        if (e == error.OutOfMemory) return e;
        return out.toOwnedSlice(a);
    };
    return error.TestUnexpectedResult; // expected an error
}

test "the documented tool example loads" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // extract the +++ example from TOOL_FILE_HELP: count ALL +++ lines;
    // collect only lines strictly between fence 1 and fence 2 (opens == 1;
    // after the closing fence opens == 2 and collection must stop).
    var lines = std.mem.splitScalar(u8, TOOL_FILE_HELP, '\n');
    var collected: std.ArrayList(u8) = .empty;
    var in_example = false;
    var opens: usize = 0;
    while (lines.next()) |l| {
        const trimmed = std.mem.trim(u8, l, " ");
        if (std.mem.eql(u8, trimmed, "+++")) opens += 1;
        in_example = opens == 1;
        if (in_example and !std.mem.eql(u8, trimmed, "+++")) {
            try collected.appendSlice(a, l);
            try collected.append(a, '\n');
        }
    }
    try testing.expectEqual(@as(usize, 2), opens); // one example: 2 fences
    var err: std.ArrayList(u8) = .empty;
    const body = try a.print("+++\n{s}+++\n", .{collected.items});
    const path = try fixture(a, "docexample", body);
    defer dropFixture("docexample");
    const t = loadTextTool(a, testing.io, path, &config.Tuning{}, &err) catch |e| {
        std.debug.print("LT: {s}: {s}\n", .{ @errorName(e), err.items });
        return e;
    };
    try testing.expectEqualStrings("otx_domain_dns", t.name);
}

// regex subset, wider than the tool-file grammar needs; std has no regex).
// The tool-file grammar and grep need: `^`/`$` anchors (pattern edges only),
// char classes `[...]` (ranges, `^` negation, escapes), `.`, `*`, `+`, `?`,
// `{n}` `{n,}` `{n,m}`, groups `(...)`/`(?:...)`, alternation `|`, and the
// escapes `\d \D \w \W \s \S \b \B` plus `\`-punctuation and `\n \r \t \f
// \v \0`. Everything else is rejected AT COMPILE as a bad pattern — the
// engine never mis-matches syntax it does not understand. Lazy quantifiers
// (`a*?`), POSIX classes (`[:alpha:]`), backreferences and mid-pattern
// anchors are outside the subset; an operator pattern using them fails the
// load with `param `k` bad pattern`, never silently matches something else.
// Two bugs of the previous subset are fixed by construction here: the old
// terminal condition required every match to run to end-of-text (a suffix
// match), and a trailing `$` was parsed but never enforced.

const ClassItem = struct { lo: u8, hi: u8 };

const RegexNode = union(enum) {
    literal: u8,
    dot,
    class: struct { neg: bool, items: []ClassItem },
    /// zero-width: true = `\b`, false = `\B`
    boundary: bool,
    /// `(...)`: the inner alternation node, matched as-is (no capture
    /// bookkeeping — isMatch only)
    group: *RegexNode,
    /// `a|b`: each branch is a sequence; an empty branch matches empty
    alt: [][]RegexNode,
    /// `*` `+` `?` `{n,m}`: greedy. max = maxInt(usize) means unbounded.
    repeat: struct { inner: *RegexNode, min: usize, max: usize },
};

const REP_CAP: usize = 1000; // {n,m} bound; beyond is a bad pattern
const GROUP_DEPTH_CAP: usize = 100;
// Work ceiling for one isMatch call. The matcher has no memoization, so a
// nested/overlapping quantifier backtracks exponentially; this bounds the
// total steps so a hostile pattern over a long arg fails fast (no match)
// instead of freezing the process. Generous for any real pattern+arg pair.
const STEP_CAP: usize = 1_000_000;

pub const Regex = struct {
    arena: std.heap.ArenaAllocator,
    /// the whole pattern as one alternation node
    root: *RegexNode,
    anchored_start: bool,
    anchored_end: bool,

    pub fn compile(gpa: Allocator, src: []const u8) (Allocator.Error || error{BadPattern})!*Regex {
        const rx = try gpa.create(Regex);
        rx.* = Regex{
            .arena = std.heap.ArenaAllocator.init(gpa),
            .root = undefined,
            .anchored_start = false,
            .anchored_end = false,
        };
        errdefer {
            rx.arena.deinit();
            gpa.destroy(rx);
        }
        const al = rx.arena.allocator();
        var s = src;
        if (s.len > 0 and s[0] == '^') {
            rx.anchored_start = true;
            s = s[1..];
        }
        if (endsWithUnescapedDollar(s)) {
            rx.anchored_end = true;
            s = s[0 .. s.len - 1];
        }
        var p = Parser{ .a = al, .s = s, .depth = 0 };
        rx.root = try p.parseAlt();
        if (p.s.len != 0) return error.BadPattern; // stray `)` or rejected syntax
        return rx;
    }

    pub fn deinit(self: *Regex) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self);
    }

    fn endsWithUnescapedDollar(s: []const u8) bool {
        if (s.len == 0 or s[s.len - 1] != '$') return false;
        var back: usize = 0;
        var i = s.len - 1;
        while (i > 0 and s[i - 1] == '\\') : (i -= 1) back += 1;
        return back % 2 == 0;
    }

    // parser ------------------------------------------------------------

    const Parser = struct {
        a: Allocator,
        s: []const u8,
        depth: usize,

        fn node(self: *Parser, n: RegexNode) Allocator.Error!*RegexNode {
            const p = try self.a.create(RegexNode);
            p.* = n;
            return p;
        }

        fn parseAlt(self: *Parser) (Allocator.Error || error{BadPattern})!*RegexNode {
            var branches: std.ArrayList([]RegexNode) = .empty;
            errdefer branches.deinit(self.a);
            while (true) {
                try branches.append(self.a, try self.parseSeq());
                if (self.s.len > 0 and self.s[0] == '|') {
                    self.s = self.s[1..];
                    continue;
                }
                break;
            }
            return self.node(.{ .alt = try branches.toOwnedSlice(self.a) });
        }

        /// One branch: atoms until `|`, `)` or end of input.
        fn parseSeq(self: *Parser) (Allocator.Error || error{BadPattern})![]RegexNode {
            var items: std.ArrayList(RegexNode) = .empty;
            errdefer items.deinit(self.a);
            while (self.s.len > 0 and self.s[0] != '|' and self.s[0] != ')') {
                var atom: *RegexNode = undefined;
                const c = self.s[0];
                switch (c) {
                    '(' => atom = try self.parseGroup(),
                    '[' => atom = try self.parseClassNode(),
                    '.' => {
                        self.s = self.s[1..];
                        atom = try self.node(.dot);
                    },
                    '^', '$' => return error.BadPattern, // mid-pattern anchor
                    ']' => return error.BadPattern, // unopened class
                    '*', '+', '?', '{' => return error.BadPattern, // quantifier with no atom
                    '\\' => atom = try self.parseEscape(),
                    else => {
                        self.s = self.s[1..];
                        atom = try self.node(.{ .literal = c });
                    },
                }
                atom = try self.parseQuantifier(atom);
                try items.append(self.a, atom.*);
            }
            return try items.toOwnedSlice(self.a);
        }

        fn parseGroup(self: *Parser) (Allocator.Error || error{BadPattern})!*RegexNode {
            self.s = self.s[1..]; // consume '('
            if (self.depth >= GROUP_DEPTH_CAP) return error.BadPattern;
            if (self.s.len >= 2 and self.s[0] == '?' and self.s[1] == ':') {
                self.s = self.s[2..]; // non-capturing marker: same matching
            } else if (self.s.len > 0 and self.s[0] == '?') {
                return error.BadPattern; // (?= (?<! etc — outside the subset
            }
            self.depth += 1;
            defer self.depth -= 1;
            const inner = try self.parseAlt();
            if (self.s.len == 0 or self.s[0] != ')') return error.BadPattern;
            self.s = self.s[1..];
            return self.node(.{ .group = inner });
        }

        const Rep = struct { min: usize, max: usize };

        fn parseQuantifier(self: *Parser, atom: *RegexNode) (Allocator.Error || error{BadPattern})!*RegexNode {
            const q: ?Rep = blk: {
                if (self.s.len == 0) break :blk null;
                switch (self.s[0]) {
                    '*' => {
                        self.s = self.s[1..];
                        break :blk .{ .min = 0, .max = std.math.maxInt(usize) };
                    },
                    '+' => {
                        self.s = self.s[1..];
                        break :blk .{ .min = 1, .max = std.math.maxInt(usize) };
                    },
                    '?' => {
                        self.s = self.s[1..];
                        break :blk .{ .min = 0, .max = 1 };
                    },
                    '{' => break :blk try self.parseBraces(),
                    else => break :blk null,
                }
            };
            const rep = q orelse return atom;
            if (self.s.len > 0 and (self.s[0] == '*' or self.s[0] == '+' or self.s[0] == '?' or self.s[0] == '{'))
                return error.BadPattern; // double/lazy quantifier — outside the subset
            if (rep.min > REP_CAP) return error.BadPattern;
            if (rep.max != std.math.maxInt(usize) and rep.max > REP_CAP) return error.BadPattern;
            if (rep.min > rep.max) return error.BadPattern;
            if (canEmptyNode(atom)) return error.BadPattern; // `(\b)*` loops forever on empty
            return self.node(.{ .repeat = .{ .inner = atom, .min = rep.min, .max = rep.max } });
        }

        /// `{n}` `{n,}` `{n,m}` — the caller has seen `{`; on any shape that
        /// is not a valid repetition this is a bad pattern.
        fn parseBraces(self: *Parser) (Allocator.Error || error{BadPattern})!Rep {
            var i: usize = 1;
            var n1: usize = 0;
            var digits: usize = 0;
            while (i < self.s.len and self.s[i] >= '0' and self.s[i] <= '9') : (i += 1) {
                n1 = n1 * 10 + (self.s[i] - '0');
                digits += 1;
                if (digits > 6) return error.BadPattern;
            }
            if (digits == 0 or i >= self.s.len) return error.BadPattern;
            if (self.s[i] == '}') {
                self.s = self.s[i + 1 ..];
                return .{ .min = n1, .max = n1 };
            }
            if (self.s[i] != ',') return error.BadPattern;
            i += 1;
            var n2: usize = 0;
            digits = 0;
            while (i < self.s.len and self.s[i] >= '0' and self.s[i] <= '9') : (i += 1) {
                n2 = n2 * 10 + (self.s[i] - '0');
                digits += 1;
                if (digits > 6) return error.BadPattern;
            }
            if (i >= self.s.len or self.s[i] != '}') return error.BadPattern;
            self.s = self.s[i + 1 ..];
            return .{ .min = n1, .max = if (digits == 0) std.math.maxInt(usize) else n2 };
        }

        fn parseEscape(self: *Parser) (Allocator.Error || error{BadPattern})!*RegexNode {
            self.s = self.s[1..]; // consume '\'
            if (self.s.len == 0) return error.BadPattern;
            const c = self.s[0];
            self.s = self.s[1..];
            switch (c) {
                'd' => return self.classNode(false, &wordDigitSpace.d),
                'D' => return self.classNode(true, &wordDigitSpace.d),
                'w' => return self.classNode(false, &wordDigitSpace.w),
                'W' => return self.classNode(true, &wordDigitSpace.w),
                's' => return self.classNode(false, &wordDigitSpace.s),
                'S' => return self.classNode(true, &wordDigitSpace.s),
                'b' => return self.node(.{ .boundary = true }),
                'B' => return self.node(.{ .boundary = false }),
                'n' => return self.node(.{ .literal = '\n' }),
                'r' => return self.node(.{ .literal = '\r' }),
                't' => return self.node(.{ .literal = '\t' }),
                'f' => return self.node(.{ .literal = 0x0C }),
                'v' => return self.node(.{ .literal = 0x0B }),
                '0' => return self.node(.{ .literal = 0 }),
                else => {
                    // escaped punctuation and space is that literal
                    if (std.ascii.isAlphanumeric(c)) return error.BadPattern;
                    return self.node(.{ .literal = c });
                },
            }
        }

        fn classNode(self: *Parser, neg: bool, items: []const ClassItem) Allocator.Error!*RegexNode {
            const owned = try self.a.alloc(ClassItem, items.len);
            @memcpy(owned, items);
            return self.node(.{ .class = .{ .neg = neg, .items = owned } });
        }

        fn parseClassNode(self: *Parser) (Allocator.Error || error{BadPattern})!*RegexNode {
            self.s = self.s[1..]; // consume '['
            var neg = false;
            if (self.s.len > 0 and self.s[0] == '^') {
                neg = true;
                self.s = self.s[1..];
            }
            if (self.s.len == 0 or self.s[0] == ']') return error.BadPattern; // `[]` is unclosed
            var items: std.ArrayList(ClassItem) = .empty;
            errdefer items.deinit(self.a);
            while (true) {
                if (self.s.len == 0) return error.BadPattern;
                if (self.s[0] == ']') {
                    self.s = self.s[1..];
                    break;
                }
                if (self.s.len >= 2 and self.s[0] == '[' and self.s[1] == ':')
                    return error.BadPattern; // POSIX classes are outside the subset
                var lo: u8 = undefined;
                if (self.s[0] == '\\') {
                    self.s = self.s[1..];
                    if (self.s.len == 0) return error.BadPattern;
                    const e = self.s[0];
                    self.s = self.s[1..];
                    switch (e) {
                        'd' => {
                            try items.append(self.a, .{ .lo = '0', .hi = '9' });
                            try classEscapeRangeGuard(self.s);
                            continue;
                        },
                        'w' => {
                            try items.appendSlice(self.a, &wordDigitSpace.w);
                            try classEscapeRangeGuard(self.s);
                            continue;
                        },
                        's' => {
                            try items.appendSlice(self.a, &wordDigitSpace.s);
                            try classEscapeRangeGuard(self.s);
                            continue;
                        },
                        'n' => lo = '\n',
                        'r' => lo = '\r',
                        't' => lo = '\t',
                        'f' => lo = 0x0C,
                        'v' => lo = 0x0B,
                        '0' => lo = 0,
                        'D', 'W', 'S', 'b', 'B' => return error.BadPattern, // negated/named escapes in a class
                        else => {
                            if (std.ascii.isAlphanumeric(e)) return error.BadPattern;
                            lo = e;
                        },
                    }
                } else {
                    lo = self.s[0];
                    self.s = self.s[1..];
                }
                if (self.s.len >= 2 and self.s[0] == '-' and self.s[1] != ']') {
                    const hi = self.s[1];
                    self.s = self.s[2..];
                    if (hi < lo) return error.BadPattern;
                    try items.append(self.a, .{ .lo = lo, .hi = hi });
                } else {
                    try items.append(self.a, .{ .lo = lo, .hi = lo });
                }
            }
            return self.node(.{ .class = .{ .neg = neg, .items = try items.toOwnedSlice(self.a) } });
        }

        /// `[\d-x]` — a range starting at a class escape is invalid syntax.
        fn classEscapeRangeGuard(s: []const u8) error{BadPattern}!void {
            if (s.len >= 2 and s[0] == '-' and s[1] != ']') return error.BadPattern;
        }
    };

    const wordDigitSpace = struct {
        const d = [_]ClassItem{.{ .lo = '0', .hi = '9' }};
        const w = [_]ClassItem{
            .{ .lo = 'A', .hi = 'Z' },
            .{ .lo = 'a', .hi = 'z' },
            .{ .lo = '0', .hi = '9' },
            .{ .lo = '_', .hi = '_' },
        };
        const s = [_]ClassItem{
            .{ .lo = ' ', .hi = ' ' },
            .{ .lo = '\t', .hi = '\t' },
            .{ .lo = '\n', .hi = '\n' },
            .{ .lo = '\r', .hi = '\r' },
            .{ .lo = 0x0B, .hi = 0x0B },
            .{ .lo = 0x0C, .hi = 0x0C },
        };
    };

    fn canEmptyNode(n: *const RegexNode) bool {
        return switch (n.*) {
            .literal, .dot, .class => false,
            .boundary => true,
            .group => |inner| return canEmptyNode(inner),
            .alt => |brs| blk: {
                for (brs) |br| {
                    var e = true;
                    for (br) |*it| if (!canEmptyNode(it)) {
                        e = false;
                        break;
                    };
                    if (e) break :blk true;
                }
                break :blk false;
            },
            .repeat => |rp| rp.min == 0 or canEmptyNode(rp.inner),
        };
    }

    // matcher (CPS backtracking, greedy) --------------------------------

    /// A continuation: what to match after the current node list is consumed.
    /// `rep` resumes a bounded repetition (matched `done` of min..max so far).
    const Cont = union(enum) {
        seq: struct { nodes: []const RegexNode, next: ?*const Cont },
        rep: struct { inner: *const RegexNode, done: usize, min: usize, max: usize, next: ?*const Cont },
    };

    pub fn isMatch(self: *const Regex, text: []const u8) bool {
        // A hard ceiling on matcher work: the CPS backtracker has no
        // memoization, so a nested/overlapping quantifier like `(a+)+$`
        // backtracks exponentially. A user `--tool` pattern runs on a
        // model-supplied arg, so an unbounded match would freeze the whole
        // process. When the budget runs out the match reports "no match" —
        // fail-closed: the param is refused with "fails its pattern" (a
        // clear, recoverable error) instead of hanging the run.
        var steps: usize = STEP_CAP;
        if (self.anchored_start) return self.matchRoot(null, text, &steps);
        var i: usize = 0;
        while (i <= text.len) : (i += 1) {
            const left: ?u8 = if (i == 0) null else text[i - 1];
            if (self.matchRoot(left, text[i..], &steps)) return true;
            if (steps == 0) return false;
        }
        return false;
    }

    /// The root is an alternation: try every branch.
    fn matchRoot(self: *const Regex, left: ?u8, s: []const u8, steps: *usize) bool {
        for (self.root.alt) |br| {
            if (matchC(br, null, left, s, self.anchored_end, steps)) return true;
            if (steps.* == 0) return false;
        }
        return false;
    }

    /// `left` is the byte immediately before `s` (null at text start) — the
    /// only state a zero-width `\b` needs. `steps` is the shared work budget;
    /// reaching zero makes every further branch fail.
    fn matchC(nodes: []const RegexNode, cont: ?*const Cont, left: ?u8, s: []const u8, anchored_end: bool, steps: *usize) bool {
        if (steps.* == 0) return false;
        steps.* -= 1;
        if (nodes.len == 0) {
            const c = cont orelse return if (anchored_end) s.len == 0 else true;
            return switch (c.*) {
                .seq => |k| matchC(k.nodes, k.next, left, s, anchored_end, steps),
                .rep => |k| repMatch(k.inner, k.done, k.min, k.max, k.next, left, s, anchored_end, steps),
            };
        }
        const head = &nodes[0];
        const rest = nodes[1..];
        switch (head.*) {
            .literal, .dot, .class => {
                if (!matchOne(head, s)) return false;
                return matchC(rest, cont, s[0], s[1..], anchored_end, steps);
            },
            .boundary => |want| {
                if (isBoundaryAt(left, s) != want) return false;
                return matchC(rest, cont, left, s, anchored_end, steps);
            },
            .group => |inner| {
                for (inner.alt) |br| {
                    const c = Cont{ .seq = .{ .nodes = rest, .next = cont } };
                    if (matchC(br, &c, left, s, anchored_end, steps)) return true;
                    if (steps.* == 0) return false;
                }
                return false;
            },
            .alt => |branches| {
                for (branches) |br| {
                    const c = Cont{ .seq = .{ .nodes = rest, .next = cont } };
                    if (matchC(br, &c, left, s, anchored_end, steps)) return true;
                    if (steps.* == 0) return false;
                }
                return false;
            },
            .repeat => |rp| {
                // fast path: a single-byte inner (literal/dot/class) with no
                // upper bound is the classic greedy loop — the count stays
                // iterative instead of recursing once per matched copy.
                if (rp.max == std.math.maxInt(usize) and isByteAtom(rp.inner)) {
                    var n: usize = 0;
                    while (n < rp.min) : (n += 1) {
                        if (!matchOne(rp.inner, s[n..])) return false;
                    }
                    while (n < s.len and matchOne(rp.inner, s[n..])) n += 1;
                    while (true) {
                        const after: ?u8 = if (n == 0) left else s[n - 1];
                        if (matchC(rest, cont, after, s[n..], anchored_end, steps)) return true;
                        if (steps.* == 0) return false;
                        if (n == rp.min) return false;
                        n -= 1;
                    }
                }
                const c = Cont{ .seq = .{ .nodes = rest, .next = cont } };
                return repMatch(rp.inner, 0, rp.min, rp.max, &c, left, s, anchored_end, steps);
            },
        }
    }

    fn isByteAtom(n: *const RegexNode) bool {
        return switch (n.*) {
            .literal, .dot, .class => true,
            else => false,
        };
    }

    fn isWordByte(c: u8) bool {
        return std.ascii.isAlphanumeric(c) or c == '_';
    }

    fn isBoundaryAt(left: ?u8, s: []const u8) bool {
        const lw = left != null and isWordByte(left.?);
        const rw = s.len > 0 and isWordByte(s[0]);
        return lw != rw;
    }

    /// One more copy of `inner`, then the rest of the repetition. Every copy
    /// consumes at least one byte (compile rejects empty-matchable inners),
    /// so the recursion depth is bounded by the subject length.
    fn repMatch(inner: *const RegexNode, done: usize, min: usize, max: usize, cont: ?*const Cont, left: ?u8, s: []const u8, anchored_end: bool, steps: *usize) bool {
        if (done < max) {
            var one = [1]RegexNode{inner.*};
            const c = Cont{ .rep = .{ .inner = inner, .done = done + 1, .min = min, .max = max, .next = cont } };
            if (matchC(&one, &c, left, s, anchored_end, steps)) return true;
            if (steps.* == 0) return false;
        }
        if (done >= min) return matchC(&.{}, cont, left, s, anchored_end, steps);
        return false;
    }

    fn matchOne(node: *const RegexNode, s: []const u8) bool {
        return switch (node.*) {
            .literal => |c| s.len >= 1 and s[0] == c,
            .dot => s.len >= 1 and s[0] != '\n',
            .class => |cl| s.len >= 1 and blk: {
                var in = false;
                for (cl.items) |it| {
                    if (s[0] >= it.lo and s[0] <= it.hi) in = true;
                }
                break :blk (if (cl.neg) !in else in);
            },
            else => false,
        };
    }
};
pub fn textAskEnv(_: ?*anyopaque, name: []const u8) ?[]const u8 {
    // the process environment, read live:
    return @import("config.zig").processEnv(null, name);
}

pub fn engineTool(self: *TextTool) Engine.Tool {
    return .{ .ptr = self, .nameFn = tName, .descriptionFn = tDesc, .schemaFn = tSchema, .runFn = tRun };
}

fn tName(p: *anyopaque) []const u8 {
    const s: *TextTool = @ptrCast(@alignCast(p));
    return s.name;
}

fn tDesc(p: *anyopaque) []const u8 {
    const s: *TextTool = @ptrCast(@alignCast(p));
    return s.desc;
}

fn tSchema(p: *anyopaque, alloc: Allocator) anyerror![]const u8 {
    const s: *TextTool = @ptrCast(@alignCast(p));
    return alloc.dupe(u8, s.schema_json);
}

fn tRun(p: *anyopaque, args: []const u8, eng: *Engine.Engine, alloc: Allocator) anyerror!Engine.ToolResult {
    const s: *TextTool = @ptrCast(@alignCast(p));
    const shell: *ShellCtx = @ptrCast(@alignCast(eng.shell_ctx orelse return Engine.ToolResult.errResult("text tool: no shell session")));
    const av: ?std.json.Value = if (args.len == 0) null else blk: {
        const parsed = std.json.parseFromSlice(std.json.Value, alloc, args, .{}) catch
            return Engine.ToolResult.errResult(try alloc.print("{s}: bad args", .{s.name}));
        break :blk parsed.value;
    };
    var rendered: std.ArrayList(u8) = .empty;
    render(s, alloc, av, null, textAskEnv, &rendered) catch {
        // the render error text IS the model-facing result:
        // it names the param and what it wanted, so the model can fix the
        // call. A generic label forced a blind retry.
        if (rendered.items.len > 0)
            return Engine.ToolResult.errResult(try alloc.dupe(u8, rendered.items));
        return Engine.ToolResult.errResult("text tool: render failed");
    };
    var ask_buf: std.ArrayList(u8) = .empty;
    try approvalLabel(alloc, s.name, av, &ask_buf);
    if (try eng.gateTextTool(alloc, rendered.items, s.name, ask_buf.items)) |blocked| return blocked;
    const io = eng.io orelse return Engine.ToolResult.errResult("text tool: io missing");
    const out = shell.runWithCancel(alloc, io, eng.ctx.cwd, rendered.items, s.timeout_secs * std.time.ms_per_s, eng.ctx.tuning, eng.cancel) catch |e|
        return Engine.ToolResult.errResult(try alloc.print("{s} error: {s}", .{ s.name, @errorName(e) }));
    defer alloc.free(out.text);
    if (out.cwd) |c| eng.ctx.cwd = c;
    return @import("tools_shell.zig").renderOutput(alloc, out.text, out.rc, out.timed_out, eng.ctx.tuning.shell_inflight_chars, out.cwd);
}

const ShellCtx = @import("tools_shell.zig").Shell;

// regex engine: the wider subset -----------------------------------------
test "rx groups alternation opt braces and escapes" {
    const a = testing.allocator;
    const cases = [_]struct { pat: []const u8, hay: []const u8, want: bool }{
        // alternation preference is irrelevant to isMatch; both branches work
        .{ .pat = "(ab|a)c", .hay = "abc", .want = true },
        .{ .pat = "(ab|a)c", .hay = "ac", .want = true },
        .{ .pat = "(ab|a)c", .hay = "axc", .want = false },
        .{ .pat = "colou?r", .hay = "color", .want = true },
        .{ .pat = "colou?r", .hay = "colour", .want = true },
        .{ .pat = "colou?r", .hay = "colouur", .want = false },
        .{ .pat = "a{2,3}", .hay = "aa", .want = true },
        .{ .pat = "a{2,3}", .hay = "aaa", .want = true },
        .{ .pat = "a{2,3}", .hay = "a", .want = false },
        .{ .pat = "a{2}", .hay = "aa", .want = true },
        .{ .pat = "a{2}", .hay = "a", .want = false },
        .{ .pat = "ab{2,}", .hay = "abb", .want = true },
        .{ .pat = "ab{2,}", .hay = "ab", .want = false },
        .{ .pat = "(ab)+", .hay = "abab", .want = true },
        .{ .pat = "(ab)+", .hay = "aba", .want = true }, // prefix of the slide
        .{ .pat = "(ab)+c", .hay = "ababc", .want = true },
        .{ .pat = "\\d+", .hay = "x123", .want = true },
        .{ .pat = "\\d+", .hay = "xyz", .want = false },
        .{ .pat = "\\w+@\\w+\\.com", .hay = "mail a@b.com!", .want = true },
        .{ .pat = "\\s", .hay = "a b", .want = true },
        .{ .pat = "\\bword\\b", .hay = "a word here", .want = true },
        .{ .pat = "\\bword\\b", .hay = "sword", .want = false },
        .{ .pat = "\\bword", .hay = "sword", .want = false },
        .{ .pat = "\\Bword", .hay = "sword", .want = true },
        .{ .pat = "a\\.b", .hay = "a.b", .want = true },
        .{ .pat = "a\\.b", .hay = "axb", .want = false },
        .{ .pat = "^(ab|cd)+$", .hay = "abcd", .want = true },
        .{ .pat = "^(ab|cd)+$", .hay = "abcde", .want = false },
        .{ .pat = "x", .hay = "abcxdef", .want = true }, // unanchored search
        .{ .pat = "^x", .hay = "abcxdef", .want = false },
        .{ .pat = "(?:ab)+", .hay = "abab", .want = true },
        .{ .pat = "[\\d]{3}-\\d{4}", .hay = "call 555-1234", .want = true },
        .{ .pat = "(a|)", .hay = "zzz", .want = true }, // empty branch matches empty
        .{ .pat = "(ab)", .hay = "xab", .want = true },
    };
    for (cases) |c| {
        const r = try Regex.compile(a, c.pat);
        defer r.deinit();
        const got = r.isMatch(c.hay);
        try testing.expectEqual(c.want, got);
    }
}

test "a catastrophic-backtracking pattern over a long arg still finishes" {
    // red state: `(a+)+$` against `a…a!` backtracks exponentially (n=26 took
    // ~ms, n=28 ran past 30s) and froze the process; a user `--tool` pattern
    // runs on a model-supplied arg, so this was a one-line DoS. The matcher
    // now carries a step budget and fails closed (no match) when spent.
    const a = testing.allocator;
    const re = try Regex.compile(a, "(a+)+$");
    defer re.deinit();
    var n: usize = 20;
    while (n <= 40) : (n += 2) {
        const buf = try a.alloc(u8, n + 1);
        defer a.free(buf);
        @memset(buf[0..n], 'a');
        buf[n] = '!';
        // must not match, must not hang: the call returns within the budget
        try testing.expect(!re.isMatch(buf));
    }
    // a genuine match still works (the budget is generous for real input)
    try testing.expect(re.isMatch("aaaaaaaaaa"));
    // and an overlapping-alternation bomb is bounded too
    const re2 = try Regex.compile(a, "(a|aa)+$");
    defer re2.deinit();
    const big = try a.alloc(u8, 41);
    defer a.free(big);
    @memset(big[0..40], 'a');
    big[40] = '!';
    try testing.expect(!re2.isMatch(big));
}

test "frontmatter split survives a missing trailing newline and a BOM" {
    // red state: a closing `+++` at EOF with no trailing newline sliced
    // text[pos + l.len + 1..] past the end — "start index 19 is larger than
    // end index 18" — a panic on a tool file saved without a final newline.
    // A BOM before the opening fence hid the frontmatter (silently ignored).

    const no_nl = "+++\nname = \"x\"\n+++";
    const r1 = splitFrontmatter(no_nl) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("name = \"x\"\n", r1.front);
    try testing.expectEqualStrings("", r1.template);

    const no_nl_body = "+++\nname = \"x\"\n+++\ntemplate hi";
    const r2 = splitFrontmatter(no_nl_body) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("name = \"x\"\n", r2.front);
    try testing.expectEqualStrings("template hi", r2.template);

    const bom = "\xEF\xBB\xBF+++\nname = \"x\"\n+++\nbody";
    const r3 = splitFrontmatter(bom) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("name = \"x\"\n", r3.front);
    try testing.expectEqualStrings("body", r3.template);

    // no opening fence is still a clean null, not a slice
    try testing.expect(splitFrontmatter("plain text") == null);
}

test "an int param accepts an integral float, not a fraction (JSON has one number type)" {
    // red state: `type="int"` rejected `3.0` (`std.json` tags it.float),
    // so a model writing the integer as `3.0` — common — got "wants int".
    try testing.expect(ParamType.int.matches(.{ .float = 3.0 }));
    try testing.expect(ParamType.int.matches(.{ .integer = 3 }));
    try testing.expect(ParamType.int.matches(.{ .number_string = "3" }));
    try testing.expect(!ParamType.int.matches(.{ .float = 3.5 }));
    try testing.expect(!ParamType.int.matches(.{ .float = std.math.inf(f64) }));
    try testing.expect(!ParamType.int.matches(.{ .string = "3" }));
}

test "rx rejects outside-subset syntax" {
    const a = testing.allocator;
    const bad = [_][]const u8{
        "a(",     "a)",      "[]",  "[[:digit:]]", "a**", "a*?", "(?=x)", "(\\b)+",
        "a{2,1}", "a{1001}", "^a^", "a$b",         "\\q",
    };
    for (bad) |pat| {
        try testing.expectError(error.BadPattern, Regex.compile(a, pat));
    }
}

// 4g: load-time validation of defaults and patterns ----------------------
const TOOL_FMT = "+++\nname = \"{s}\"\ndescription = \"d\"\n\n[params.{s}]\ntype = \"string\"\npattern = \"{s}\"\n{s}\n+++\ntemplate {s}\n";

test "a default that fails its own pattern fails the load" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const body = try a.print("+++\nname = \"dt\"\ndescription = \"d\"\n\n[params.k]\ntype = \"string\"\npattern = \"^[0-9]+$\"\ndefault = \"abc\"\n+++\ntemplate {{k}}\n", .{});
    const path = try fixture(a, "baddefault", body);
    defer dropFixture("baddefault");
    var err: std.ArrayList(u8) = .empty;
    _ = loadTextTool(a, testing.io, path, &config.Tuning{}, &err) catch {
        try testing.expectEqualStrings(
            try a.print("{s}: param `k` default fails its pattern", .{path}),
            err.items,
        );
        return;
    };
    return error.TestUnexpectedResult; // loaded when it must fail
}

test "a pattern outside the subset fails the load naming the param" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const body = try a.print("+++\nname = \"pt\"\ndescription = \"d\"\n\n[params.k]\ntype = \"string\"\npattern = \"a(\"\n+++\ntemplate {{k}}\n", .{});
    const path = try fixture(a, "badpattern", body);
    defer dropFixture("badpattern");
    var err: std.ArrayList(u8) = .empty;
    _ = loadTextTool(a, testing.io, path, &config.Tuning{}, &err) catch {
        try testing.expect(std.mem.indexOf(u8, err.items, "param `k` bad pattern") != null);
        return;
    };
    return error.TestUnexpectedResult; // loaded when it must fail
}

test "render errors surface the specific reason not a generic label" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const body = try a.print("+++\nname = \"rt\"\ndescription = \"d\"\n\n[params.k]\ntype = \"string\"\nrequired = true\n+++\ntemplate {{k}}\n", .{});
    const path = try fixture(a, "rendererr", body);
    defer dropFixture("rendererr");
    var err: std.ArrayList(u8) = .empty;
    const t = try loadTextTool(a, testing.io, path, &config.Tuning{}, &err);
    // an integer argument to a string param: the message must name the param
    var rendered: std.ArrayList(u8) = .empty;
    var args = try std.json.parseFromSlice(std.json.Value, a, "{\"k\":5}", .{});
    defer args.deinit();
    render(&t, a, args.value, null, textAskEnv, &rendered) catch {
        try testing.expect(std.mem.indexOf(u8, rendered.items, "param `k` wants string, got 5") != null);
        return;
    };
    return error.TestUnexpectedResult; // rendered when it must fail
}
