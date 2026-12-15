//! blurb: The tool registry and the leaf tools.
//! tools.zig — the tool registry table and the two leaf tools (ask_user,
//! report) that do not need engine.zig's full surface.
//!
//! Shape notes:
//! `Tool` trait is owned by engine.zig. ask/report are
//! standalone functions taking the pieces of Engine they touch (mode,
//! ui.ask), so they wire into the tool table without a forward dependency.
//! The UI ask is `askFn`, a function pointer plus context; the Ui seam is
//! a callback returning
//! ?[]const u8).
//! Description → caller-provided allocation; the
//! leaked-string trick is not reproduced (R1: explicit ownership).
//! Schema literals → hand-built std.json.Value objects;
//! schema strings are static, so no allocation is needed. The maps use
//! the unmanaged pattern: `=.empty` declarations, allocator passed at
//! each put/append call site.

const std = @import("std");
const json = std.json;

// — module table. Zig has no `pub mod`; the tree is flat files. The remaining tools/ members (apply_patch, fs, grep, mcp, shell, skills, text) live in their own src/ files and register in this table. ----

pub const tool_names = [_][]const u8{
    "apply_patch", "ask_user", "fs", "grep", "mcp", "report", "shell", "skills", "text",
};

// (38 lines) ----

/// Mode — copied as the minimal surface touches
/// (PartialEq only). engine.zig will own the full enum; this alias keeps the
/// call sites stable until then.
pub const Mode = enum { Repl, Exec, Acp };

/// Outcome of a tool call (ToolResult, ok/err arms only).
pub const ToolResult = union(enum) {
    ok: []const u8,
    err: []const u8,
};

/// The slice of Engine uses: `eng.mode` and `eng.ui.ask`.
/// The UI ask is a function-pointer callback plus context.
pub const AskUi = struct {
    ctx: ?*anyopaque = null,
    askFn: *const fn (ctx: ?*anyopaque, question: []const u8) ?[]const u8,
};

/// `run`. `args` is the parsed tool-call arguments object.
/// The returned answer slice is owned by the Ui (an owned
/// String; here the Ui's backing store outlives the ToolResult by contract).
pub fn askUserRun(args: json.Value, mode: Mode, ui: AskUi) ToolResult {
    // a string "question" overrides the default
    var q: []const u8 = "What should I do?";
    if (args == .object) {
        if (args.object.get("question")) |v| {
            if (v == .string) q = v.string;
        }
    }
    if (mode == .Exec) {
        return .{ .err = "ask_user unavailable in exec mode — choose the most reasonable option yourself and state it" };
    }
    if (ui.askFn(ui.ctx, q)) |a| return .{ .ok = a };
    return .{ .err = "user gave no answer (EOF or declined)" };
}

/// `schema` — json! literal → hand-built Value (J1).
/// Static strings only; the Value borrows them, nothing to free.
pub fn askUserSchema() json.Value {
    const a = std.heap.page_allocator;
    var props: json.ObjectMap = .empty;
    var question: json.ObjectMap = .empty;
    question.put(a, "type", .{ .string = "string" }) catch return .null;
    question.put(a, "description", .{ .string = "the question, with concrete options if any" }) catch return .null;
    props.put(a, "question", .{ .object = question }) catch return .null;
    var top: json.ObjectMap = .empty;
    top.put(a, "type", .{ .string = "object" }) catch return .null;
    top.put(a, "properties", .{ .object = props }) catch return .null;
    var required = json.Array.init(a);
    required.append(.{ .string = "question" }) catch return .null;
    top.put(a, "required", .{ .array = required }) catch return .null;
    return .{ .object = top };
}

pub const ask_user_name = "ask_user";
pub const ask_user_description = "Ask the human a question; use only when blocked.";

// (56 lines) ----

pub const report_name = "report";

/// tools/ — invalid report calls before the run gives up.
pub const report_max_invalid: u32 = 3;

/// invalid report calls tolerated per turn.
pub const MAX_INVALID: u32 = 3;

const default_description = "Deliver the final result and end the task.";

/// ReportTool. `schema` is borrowed (the caller's parsed
/// report-schema Value must outlive the tool). The description is either
/// the schema's own top-level description or the default — a leak would
/// copy the string; here it borrows the schema's string,
/// which lives as long as the schema (R1: no leak).
pub const ReportTool = struct {
    schema_v: json.Value,
    description_v: []const u8,

    /// `new`. `schema` must have passed schema::check_subset.
    pub fn init(schema_in: json.Value) ReportTool {
        var d: []const u8 = default_description;
        if (schema_in == .object) {
            if (schema_in.object.get("description")) |v| {
                if (v == .string) d = v.string;
            }
        }
        return .{ .schema_v = schema_in, .description_v = d };
    }

    pub fn name(self: *const ReportTool) []const u8 {
        _ = self;
        return report_name;
    }

    pub fn description(self: *const ReportTool) []const u8 {
        return self.description_v;
    }

    /// `schema` returned a clone; Value here is borrowed, so
    /// the caller gets the same tree (no deep copy — see mapping log).
    pub fn schema(self: *const ReportTool) json.Value {
        return self.schema_v;
    }

    /// `run` — never reached in a normal run (the turn loop
    /// intercepts report calls before dispatch; see module doc).
    pub fn run(self: *const ReportTool, args: json.Value, mode: Mode) ToolResult {
        _ = self;
        _ = args;
        _ = mode;
        return .{ .err = "report: no report is expected in this run" };
    }
};

// Tests for the branches the turn loop relies on. ----

const testing = std.testing;

fn uiReturns(answer: []const u8) AskUi {
    const S = struct {
        fn ask(_: ?*anyopaque, _: []const u8) ?[]const u8 {
            return "the left one";
        }
    };
    _ = answer;
    return .{ .askFn = S.ask };
}

fn uiSilent() AskUi {
    const S = struct {
        fn ask(_: ?*anyopaque, _: []const u8) ?[]const u8 {
            return null;
        }
    };
    return .{ .askFn = S.ask };
}

test "ask_user: default question when args lack question" {
    var seen: []const u8 = "";
    const S = struct {
        fn ask(_: ?*anyopaque, q: []const u8) ?[]const u8 {
            return q; // echo: lets the test assert what was asked
        }
    };
    const r = askUserRun(.{ .object = .empty }, .Repl, .{ .askFn = S.ask });
    _ = &seen;
    try testing.expectEqualStrings("What should I do?", r.ok);
}

test "ask_user: exec mode refused before asking" {
    const r = askUserRun(.null, .Exec, uiReturns(""));
    try testing.expectEqualStrings(
        "ask_user unavailable in exec mode — choose the most reasonable option yourself and state it",
        r.err,
    );
}

test "ask_user: answer passes through, silence is an error" {
    const r1 = askUserRun(.null, .Repl, uiReturns(""));
    try testing.expectEqualStrings("the left one", r1.ok);
    const r2 = askUserRun(.null, .Repl, uiSilent());
    try testing.expectEqualStrings("user gave no answer (EOF or declined)", r2.err);
}

test "ask_user: question is read from args" {
    const S = struct {
        fn ask(_: ?*anyopaque, q: []const u8) ?[]const u8 {
            return q;
        }
    };
    var o: json.ObjectMap = .empty;
    defer o.deinit(testing.allocator);
    try o.put(testing.allocator, "question", .{ .string = "left or right?" });
    const r = askUserRun(.{ .object = o }, .Repl, .{ .askFn = S.ask });
    try testing.expectEqualStrings("left or right?", r.ok);
}

test "ask_user: schema shape" {
    const s = askUserSchema();
    try testing.expect(s == .object);
    try testing.expectEqualStrings("object", s.object.get("type").?.string);
    const props = s.object.get("properties").?.object;
    try testing.expectEqualStrings("string", props.get("question").?.object.get("type").?.string);
    try testing.expectEqual(@as(usize, 1), s.object.get("required").?.array.items.len);
}

test "report: description from schema, else default" {
    var o: json.ObjectMap = .empty;
    defer o.deinit(testing.allocator);
    try o.put(testing.allocator, "description", .{ .string = "custom" });
    const t1 = ReportTool.init(.{ .object = o });
    try testing.expectEqualStrings("custom", t1.description());
    const t2 = ReportTool.init(.null);
    try testing.expectEqualStrings(default_description, t2.description());
}

test "report: run always errors, name and max invalid are stable" {
    const t = ReportTool.init(.null);
    const r = t.run(.null, .Repl);
    try testing.expectEqualStrings("report: no report is expected in this run", r.err);
    try testing.expectEqualStrings("report", t.name());
    try testing.expectEqual(@as(u32, 3), MAX_INVALID);
}

// engine.Tool bridges for ask_user and report (both are engine-facing adapters over the pure run functions above). ----

const engine = @import("engine.zig");
const Allocator = std.mem.Allocator;

pub const AskUserTool = struct {
    pub fn tool() engine.Tool {
        return .{ .ptr = undefined, .nameFn = nameOf, .descriptionFn = descOf, .schemaFn = schemaOf, .runFn = runOf };
    }
    fn nameOf(_: *anyopaque) []const u8 {
        return ask_user_name;
    }
    fn descOf(_: *anyopaque) []const u8 {
        return ask_user_description;
    }
    fn schemaOf(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        return alloc.dupe(u8, "{\"type\":\"object\",\"properties\":{\"question\":{\"type\":\"string\",\"description\":\"the question, with concrete options if any\"}},\"required\":[\"question\"]}");
    }
    const AskBridge = struct {
        fn ask(ctx: ?*anyopaque, q: []const u8) ?[]const u8 {
            const u: *const engine.Ui = @ptrCast(@alignCast(ctx));
            return u.onAsk(u.self, q);
        }
    };
    fn runOf(_: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const parsed = std.json.parseFromSlice(json.Value, alloc, args, .{}) catch
            return engine.ToolResult.errResult("ask_user: bad args");
        defer parsed.deinit();
        const mode: Mode = switch (eng.mode) {
            .exec => .Exec,
            .repl => .Repl,
            .acp => .Acp,
        };
        const u = eng.ui orelse return engine.ToolResult.errResult("ask_user: no ui");
        const ui = AskUi{ .ctx = @ptrCast(@constCast(u)), .askFn = AskBridge.ask };
        const r = askUserRun(parsed.value, mode, ui);
        return switch (r) {
            .ok => |c| engine.ToolResult{ .content = c, .ok = true, .self_capped = false },
            .err => |c| engine.ToolResult{ .content = c, .ok = false, .self_capped = false },
        };
    }
};

pub const ReportToolBridge = struct {
    rt: *ReportTool,
    pub fn tool(self: *ReportToolBridge) engine.Tool {
        return .{ .ptr = self, .nameFn = nameOf, .descriptionFn = descOf, .schemaFn = schemaOf, .runFn = runOf };
    }
    fn nameOf(p: *anyopaque) []const u8 {
        _ = p;
        return report_name;
    }
    fn descOf(p: *anyopaque) []const u8 {
        const s: *ReportToolBridge = @ptrCast(@alignCast(p));
        return s.rt.description();
    }
    fn schemaOf(p: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        const s: *ReportToolBridge = @ptrCast(@alignCast(p));
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(alloc);
        var aw: std.Io.Writer.Allocating = .init(alloc);
        defer aw.deinit();
        var str = std.json.Stringify{ .writer = &aw.writer };
        try str.write(s.rt.schema());
        try aw.writer.flush();
        return alloc.dupe(u8, aw.written());
    }
    fn runOf(p: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const s: *ReportToolBridge = @ptrCast(@alignCast(p));
        const parsed = std.json.parseFromSlice(json.Value, alloc, args, .{}) catch {
            return engine.ToolResult.errResult("report: bad args");
        };
        defer parsed.deinit();
        const mode: Mode = switch (eng.mode) {
            .exec => .Exec,
            .repl => .Repl,
            .acp => .Acp,
        };
        const r = s.rt.run(parsed.value, mode);
        return switch (r) {
            .ok => |c| engine.ToolResult{ .content = c, .ok = true, .self_capped = false },
            .err => |c| engine.ToolResult{ .content = c, .ok = false, .self_capped = false },
        };
    }
};
