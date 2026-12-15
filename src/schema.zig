//! blurb: The JSON Schema subset the report tool enforces.
//! The JSON Schema subset the `report` tool accepts and enforces.
//! Supported keywords: `type` (one name), `properties`, `required`, `enum`,
//! `items`, `additionalProperties` (a boolean or a schema) and `description`.
//! A schema that uses anything else is refused when it is loaded, naming the
//! keyword and where it is: a keyword that is accepted but not checked would
//! let a malformed report through while the model believes it was validated.
//! Errors carry the path inside the reported value, as a JSON pointer:
//! `/findings/2/file: expected string`.
//! Numbers follow JSON's one-number-type rule: an integral value (`1`, `1.0`,
//! `1e0`) satisfies `type:"integer"`, and `enum` compares numbers by value, so
//! `1.0` matches an `enum` of `1` and the reverse.
//! JSON values are std.json.Value.
//! Error strings are returned by value (caller frees) instead of thrown
//! `Result<(), String>`; the check/validate entry points take an allocator
//! for the message buffers (R1: explicit allocator, caller owns free).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

const KEYWORDS = [_][]const u8{
    "type",
    "properties",
    "required",
    "enum",
    "items",
    "additionalProperties",
    "description",
};

const TYPES = [_][]const u8{
    "string", "number", "integer", "boolean", "object", "array", "null",
};

/// Check that `schema` is a valid schema of the supported subset, and that its
/// top level is an object. Returns the first problem found, allocated with
/// `a` (caller frees), or null when the schema is fine.
pub fn checkSubset(a: Allocator, schema: Value) Allocator.Error!?[]u8 {
    const t = schema.object.get("type") orelse return try topMustBeObject(a);
    if (t != .string or !std.mem.eql(u8, t.string, "object")) {
        return try topMustBeObject(a);
    }
    return checkNode(a, schema, "");
}

fn topMustBeObject(a: Allocator) Allocator.Error![]u8 {
    return a.dupe(u8, "the top level must have \"type\": \"object\" (it becomes the parameters of the report tool)");
}

fn where_(a: Allocator, path: []const u8) Allocator.Error![]u8 {
    if (path.len == 0) return a.dupe(u8, "at the top level");
    return a.print("at {s}", .{path});
}

fn contains(comptime list: []const []const u8, s: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, s)) return true;
    }
    return false;
}

fn checkNode(a: Allocator, node: Value, path: []const u8) Allocator.Error!?[]u8 {
    if (node != .object) {
        const w = try where_(a, path);
        defer a.free(w);
        return try a.print("a schema must be an object, {s} it is not", .{w});
    }
    var it = node.object.iterator();
    while (it.next()) |entry| {
        const k = entry.key_ptr.*;
        const v = entry.value_ptr.*;
        if (!contains(&KEYWORDS, k)) {
            const w = try where_(a, path);
            defer a.free(w);
            const joined = try std.mem.join(a, ", ", &KEYWORDS);
            defer a.free(joined);
            return try a.print("unsupported schema keyword `{s}` {s} (supported: {s})", .{ k, w, joined });
        }
        if (std.mem.eql(u8, k, "type")) {
            const ok = v == .string and contains(&TYPES, v.string);
            if (!ok) {
                const w = try where_(a, path);
                defer a.free(w);
                const joined = try std.mem.join(a, ", ", &TYPES);
                defer a.free(joined);
                return try a.print("`type` must be one of {s} (a single name), {s}", .{ joined, w });
            }
        } else if (std.mem.eql(u8, k, "description")) {
            if (v != .string) {
                const w = try where_(a, path);
                defer a.free(w);
                return try a.print("`description` must be a string, {s}", .{w});
            }
        } else if (std.mem.eql(u8, k, "required")) {
            var ok = v == .array;
            if (ok) {
                for (v.array.items) |el| {
                    if (el != .string) {
                        ok = false;
                        break;
                    }
                }
            }
            if (!ok) {
                const w = try where_(a, path);
                defer a.free(w);
                return try a.print("`required` must be a list of names, {s}", .{w});
            }
        } else if (std.mem.eql(u8, k, "enum")) {
            const ok = v == .array and v.array.items.len > 0;
            if (!ok) {
                const w = try where_(a, path);
                defer a.free(w);
                return try a.print("`enum` must be a non-empty list, {s}", .{w});
            }
        } else if (std.mem.eql(u8, k, "properties")) {
            if (v != .object) {
                const w = try where_(a, path);
                defer a.free(w);
                return try a.print("`properties` must be an object, {s}", .{w});
            }
            var pit = v.object.iterator();
            while (pit.next()) |pe| {
                const child = try a.print("{s}/properties/{s}", .{ path, pe.key_ptr.* });
                defer a.free(child);
                if (try checkNode(a, pe.value_ptr.*, child)) |e| return e;
            }
        } else if (std.mem.eql(u8, k, "items")) {
            const child = try a.print("{s}/items", .{path});
            defer a.free(child);
            if (try checkNode(a, v, child)) |e| return e;
        } else if (std.mem.eql(u8, k, "additionalProperties")) {
            if (v != .bool) {
                const child = try a.print("{s}/additionalProperties", .{path});
                defer a.free(child);
                if (try checkNode(a, v, child)) |e| return e;
            }
        }
    }
    return null;
}

/// Validate `value` against a schema that passed `checkSubset`. Returns the
/// first problem found, allocated with `a` (caller frees), or null when valid.
pub fn validate(a: Allocator, schema: Value, value: Value) (Allocator.Error || std.Io.Writer.Error)!?[]u8 {
    return walk(a, schema, value, "");
}

fn shown(path: []const u8) []const u8 {
    return if (path.len == 0) "/" else path;
}

fn typeName(v: Value) []const u8 {
    return switch (v) {
        .null => "null",
        .bool => "boolean",
        .integer, .float, .number_string => "number",
        .string => "string",
        .array => "array",
        .object => "object",
    };
}

/// JSON has no int/float type: a number with a zero fractional part is an
/// integer whatever its representation. std.json gives `1` as.integer and
/// `1.0`/`1e0` as.float, so integrality is a property of the value, not the
/// tag. A non-finite value is not an integer (and never matches).
fn isIntegral(v: Value) bool {
    return switch (v) {
        .integer => true,
        .float => |f| std.math.isFinite(f) and @trunc(f) == f,
        .number_string => |s| blk: {
            if (std.fmt.parseFloat(f64, s)) |f| {
                break :blk std.math.isFinite(f) and @trunc(f) == f;
            } else |_| break :blk false;
        },
        else => false,
    };
}

/// Two values as JSON numbers, compared by value across the int/float tag
/// (`1` equals `1.0`). Returns null when either side is not a number.
fn numCompare(x: Value, y: Value) ?std.math.Order {
    const xn = toF64(x) orelse return null;
    const yn = toF64(y) orelse return null;
    return std.math.order(xn, yn);
}

fn toF64(v: Value) ?f64 {
    return switch (v) {
        .integer => |i| @floatFromInt(i),
        .float => |f| f,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

fn valueEql(x: Value, y: Value) bool {
    if (std.meta.activeTag(x) != std.meta.activeTag(y)) {
        // cross int/float: equal when both are numbers with the same value
        if (numCompare(x, y)) |ord| return ord == .eq;
        return false;
    }
    return switch (x) {
        .null => true,
        .bool => x.bool == y.bool,
        .integer => x.integer == y.integer,
        .float => x.float == y.float,
        .number_string => std.mem.eql(u8, x.number_string, y.number_string),
        .string => std.mem.eql(u8, x.string, y.string),
        .array => blk: {
            if (x.array.items.len != y.array.items.len) break :blk false;
            for (x.array.items, y.array.items) |xi, yi| {
                if (!valueEql(xi, yi)) break :blk false;
            }
            break :blk true;
        },
        .object => blk: {
            if (x.object.count() != y.object.count()) break :blk false;
            var it = x.object.iterator();
            while (it.next()) |entry| {
                const other = y.object.get(entry.key_ptr.*) orelse break :blk false;
                if (!valueEql(entry.value_ptr.*, other)) break :blk false;
            }
            break :blk true;
        },
    };
}

fn walk(a: Allocator, schema: Value, value: Value, path: []const u8) (Allocator.Error || std.Io.Writer.Error)!?[]u8 {
    if (schema.object.get("type")) |t| {
        if (t == .string) {
            const tn = t.string;
            const ok = if (std.mem.eql(u8, tn, "string"))
                value == .string
            else if (std.mem.eql(u8, tn, "number"))
                value == .integer or value == .float or value == .number_string
            else if (std.mem.eql(u8, tn, "integer"))
                isIntegral(value)
            else if (std.mem.eql(u8, tn, "boolean"))
                value == .bool
            else if (std.mem.eql(u8, tn, "object"))
                value == .object
            else if (std.mem.eql(u8, tn, "array"))
                value == .array
            else if (std.mem.eql(u8, tn, "null"))
                value == .null
            else
                true;
            if (!ok) {
                return try a.print("{s}: expected {s}, got {s}", .{ shown(path), tn, typeName(value) });
            }
        }
    }
    if (schema.object.get("enum")) |options| {
        if (options == .array) {
            var found = false;
            for (options.array.items) |opt| {
                if (valueEql(opt, value)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                var buf: std.Io.Writer.Allocating = .init(a);
                for (options.array.items, 0..) |opt, i| {
                    if (i > 0) try buf.writer.writeAll(", ");
                    try std.json.Stringify.value(opt, .{}, &buf.writer);
                }
                const list = try buf.toOwnedSlice();
                var gbuf: std.Io.Writer.Allocating = .init(a);
                try std.json.Stringify.value(value, .{}, &gbuf.writer);
                const got = try gbuf.toOwnedSlice();
                return try a.print("{s}: must be one of {s}, got {s}", .{ shown(path), list, headStr(got, 80) });
            }
        }
    }
    if (value == .object) {
        if (schema.object.get("required")) |req| {
            if (req == .array) {
                for (req.array.items) |name| {
                    if (name != .string) continue;
                    if (!value.object.contains(name.string)) {
                        return try a.print("{s}: missing required property `{s}`", .{ shown(path), name.string });
                    }
                }
            }
        }
        const props = if (schema.object.get("properties")) |p|
            (if (p == .object) p.object else null)
        else
            null;
        var it = value.object.iterator();
        while (it.next()) |entry| {
            const k = entry.key_ptr.*;
            const v = entry.value_ptr.*;
            const child = try a.print("{s}/{s}", .{ path, k });
            defer a.free(child);
            const sub = if (props) |p| p.get(k) else null;
            if (sub) |s| {
                if (try walk(a, s, v, child)) |e| return e;
            } else if (schema.object.get("additionalProperties")) |ap| {
                if (ap == .bool and ap.bool == false) {
                    return try a.print("{s}: property not allowed", .{child});
                } else if (ap == .object) {
                    if (try walk(a, ap, v, child)) |e| return e;
                }
            }
        }
    }
    if (schema.object.get("items")) |items| {
        if (value == .array) {
            for (value.array.items, 0..) |v, i| {
                const child = try a.print("{s}/{d}", .{ path, i });
                defer a.free(child);
                if (try walk(a, items, v, child)) |e| return e;
            }
        }
    }
    return null;
}

/// `head_str`: truncate to at most `max` bytes without splitting a
/// UTF-8 sequence (backs off to the last char boundary). Local copy so this
/// leaf does not depend on wire.zig (retired when wire.zig lands at L4).
fn headStr(s: []const u8, max: usize) []const u8 {
    var e = @min(s.len, max);
    // a char boundary: the byte at index e is not a UTF-8 continuation byte
    while (e > 0 and e < s.len and (s[e] & 0xC0) == 0x80) e -= 1;
    return s[0..e];
}

// tests

const testing = std.testing;

fn roleSchema(a: Allocator) (std.json.ParseError(std.json.Scanner) || Allocator.Error)!Value {
    return parse(a,
        \\{
        \\ "type": "object",
        \\ "description": "the result of the task",
        \\ "required": ["status", "detail"],
        \\ "additionalProperties": false,
        \\ "properties": {
        \\ "status": {"type": "string", "enum": ["done", "failed", "missing_skill"]},
        \\ "detail": {"type": "string"},
        \\ "attempts": {"type": "integer"},
        \\ "findings": {
        \\ "type": "array",
        \\ "items": {
        \\ "type": "object",
        \\ "required": ["file"],
        \\ "properties": {
        \\ "file": {"type": "string"},
        \\ "line": {"type": "integer"}
        \\ }
        \\ }
        \\ }
        \\ }
        \\}
    );
}

test "the supported subset loads" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const s = try roleSchema(a);
    const e = try checkSubset(a, s);
    try testing.expect(e == null);
    // additionalProperties may itself be a schema
    const loose = try parse(a, "{\"type\":\"object\",\"additionalProperties\":{\"type\":\"string\"}}");
    const e2 = try checkSubset(a, loose);
    try testing.expect(e2 == null);
}

test "every unsupported keyword is refused and named" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bad_kws = [_][]const u8{ "oneOf", "anyOf", "allOf", "$ref", "pattern", "minimum", "format", "default", "const", "minItems" };
    for (bad_kws) |kw| {
        const s = try schemaWithDetailKeyword(a, kw);
        const e = (try checkSubset(a, s)) orelse return error.TestUnexpectedResult;
        defer a.free(e);
        try testing.expect(std.mem.indexOf(u8, e, kw) != null);
        try testing.expect(std.mem.indexOf(u8, e, "/properties/detail") != null);
    }
    // at the top level too
    const s2 = try parse(a, "{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"type\":\"object\"}");
    const e2 = (try checkSubset(a, s2)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, e2, "`$schema`") != null);
    // and inside items
    const s3 = try parse(a, "{\"type\":\"object\",\"properties\":{\"findings\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"file\":{\"type\":\"string\",\"pattern\":\"^a\"}}}}}}");
    const e3 = (try checkSubset(a, s3)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, e3, "/properties/findings/items/properties/file") != null);
}

test "malformed schemas are refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bads = [_][]const u8{
        "{\"type\": \"string\"}",
        "{\"properties\": {}}",
        "{\"type\": \"object\", \"properties\": []}",
        "{\"type\": \"object\", \"required\": \"status\"}",
        "{\"type\": \"object\", \"required\": [1]}",
        "{\"type\": \"object\", \"properties\": {\"a\": {\"type\": [\"string\", \"null\"]}}}",
        "{\"type\": \"object\", \"properties\": {\"a\": {\"type\": \"text\"}}}",
        "{\"type\": \"object\", \"properties\": {\"a\": {\"enum\": []}}}",
        "{\"type\": \"object\", \"properties\": {\"a\": 5}}",
        "{\"type\": \"object\", \"description\": 5}",
    };
    for (bads) |b| {
        const v = try parse(a, b);
        const e = try checkSubset(a, v);
        try testing.expect(e != null);
    }
}

test "a valid report passes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const s = try roleSchema(a);
    const ok = try parse(a, "{\"status\": \"done\", \"detail\": \"x\", \"attempts\": 2, \"findings\": [{\"file\": \"a.rs\", \"line\": 3}, {\"file\": \"b.rs\"}]}");
    const e = try validate(a, s, ok);
    try testing.expect(e == null);
}

test "each keyword is enforced with the path of the failure" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const s = try roleSchema(a);
    const Case = struct { v: []const u8, want: []const u8 };
    const cases = [_]Case{
        .{ .v = "{\"detail\": \"x\"}", .want = "/: missing required property `status`" },
        .{ .v = "{\"status\": \"done\", \"detail\": 5}", .want = "/detail: expected string, got number" },
        .{ .v = "{\"status\": \"maybe\", \"detail\": \"x\"}", .want = "/status: must be one of" },
        .{ .v = "{\"status\": \"done\", \"detail\": \"x\", \"attempts\": 1.5}", .want = "/attempts: expected integer" },
        .{ .v = "{\"status\": \"done\", \"detail\": \"x\", \"extra\": 1}", .want = "/extra: property not allowed" },
        .{ .v = "{\"status\": \"done\", \"detail\": \"x\", \"findings\": [{\"file\": \"a\"}, {\"file\": 7}]}", .want = "/findings/1/file: expected string" },
        .{ .v = "{\"status\": \"done\", \"detail\": \"x\", \"findings\": [{\"line\": 1}]}", .want = "/findings/0: missing required property `file`" },
        .{ .v = "{\"status\": \"done\", \"detail\": \"x\", \"findings\": {\"file\": \"a\"}}", .want = "/findings: expected array" },
    };
    for (cases) |c| {
        const v = try parse(a, c.v);
        const e = (try validate(a, s, v)) orelse return error.TestUnexpectedResult;
        try testing.expect(std.mem.indexOf(u8, e, c.want) != null);
    }
    // a schema-valued additionalProperties checks the extra values
    const loose = try parse(a, "{\"type\":\"object\",\"additionalProperties\":{\"type\":\"string\"}}");
    const ok = try parse(a, "{\"a\": \"x\"}");
    try testing.expect((try validate(a, loose, ok)) == null);
    const bad = try parse(a, "{\"a\": 1}");
    const eb = (try validate(a, loose, bad)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, eb, "/a: expected string") != null);
    // a value that is not an object
    const text = try parse(a, "\"text\"");
    const et = (try validate(a, s, text)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, et, "/: expected object") != null);
}

test "an integral float is an integer and numbers compare by value (JSON Schema)" {
    // JSON has no distinct int/float type: `1` and `1.0` are the same value,
    // and a number with a zero fractional part IS an integer. std.json parses
    // `1` as.integer and `1.0` as.float, so a tag-exact check wrongly
    // rejects a valid report (a model writing `1.0` loops on the refusal).
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const intSchema = try parse(a, "{\"type\":\"integer\"}");
    const one_float = try parse(a, "1.0");
    try testing.expect((try validate(a, intSchema, one_float)) == null);

    // a real fraction stays rejected
    const frac = try parse(a, "1.5");
    const ef = (try validate(a, intSchema, frac)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, ef, "expected integer") != null);

    // enum compares numbers by value across the int/float tag
    const intEnum = try parse(a, "{\"enum\":[1]}");
    try testing.expect((try validate(a, intEnum, one_float)) == null);
    const floatEnum = try parse(a, "{\"enum\":[1.0]}");
    const one_int = try parse(a, "1");
    try testing.expect((try validate(a, floatEnum, one_int)) == null);
    // a different value still fails the enum
    const two = try parse(a, "2");
    try testing.expect((try validate(a, intEnum, two)) != null);
}

test "head_str never splits utf8" {
    try testing.expectEqualStrings("hello", headStr("hello", 400));
    try testing.expectEqualStrings("hel", headStr("hello", 3));
    // 2-byte chars: backs off to the boundary instead of panicking
    try testing.expectEqualStrings("é", headStr("éèabc", 3));
    try testing.expectEqualStrings("éè", headStr("éèabc", 4));
}

// test helpers (arena-owned)

fn parse(a: Allocator, text: []const u8) std.json.ParseError(std.json.Scanner)!Value {
    return std.json.parseFromSliceLeaky(Value, a, text, .{});
}

/// role schema with one extra keyword injected under properties/detail
/// (the schema's `properties.detail.<kw>` gets the literal value).
fn schemaWithDetailKeyword(a: Allocator, kw: []const u8) (std.json.ParseError(std.json.Scanner) || Allocator.Error)!Value {
    const fmt_text = try a.print(
        \\{{"type":"object","required":["status","detail"],"properties":{{"status":{{"type":"string"}},"detail":{{"type":"string","{s}":"x"}}}}}}
    , .{kw});
    return parse(a, fmt_text);
}
