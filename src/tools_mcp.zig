//! blurb: One tool per MCP server tool.
//! tools_mcp.zig — one tool per MCP server tool.
//! One `Tool` per MCP server tool, registered beside the `--tool` builtins.
//! An MCP tool is never in PURE_READ (the static four-name set) and
//! cannot shadow a builtin: fetch_tools refuses name collisions at startup.
//! It is gated through the text-tool gate (fail-closed), label unchanged from
//! the proxy this replaced: `mcp <tool> key=value...`.
//! Ownership notes (tags decode in the main.zig //! header):
//! Name/description → one dupe per tool at registration,
//! freed by `RegisteredTool.deinit` (R1: explicit ownership; a leak
//! bounded the heap by the operator's servers — same bound here, with a
//! teardown path instead of a process-lifetime leak).
//! `async fn run` → plain function; the gate seam is a fn-ptr + ctx pair
//! (R5), mirroring tools.zig's AskUi.
//! Values are `std.json.Value`; stringification imports
//! mcp_client.stringifyValue (now pub).
//! `McpTool` → mcp_client.ToolInfo (same four fields).
//! Known gaps:
//! A wedged server blocks the caller until the client's per-call timeout
//! (handshake 30s, list 60s, call 600s) fires.
//! The policy-decision tests (policy.toml `decide`) live with policy.zig;
//! here the gate is a seam and the label contract is tested directly.

const std = @import("std");
const Allocator = std.mem.Allocator;
const mcp = @import("mcp_client.zig");
const engine = @import("engine.zig");
const agent = @import("agent.zig");
const config = @import("config.zig");
const json = std.json;

// gate_value —. One model-supplied string as it may appear in the gate text: whitespace percent-encoded, so a value is exactly one whitespace-delimited token; `%` encoded with it, so the encoding is injective. Quotes stay (they keep `>`/`;`/`$(` data); the value itself is untouched — this is gate text, never what the server gets. ----

pub fn gateValue(alloc: Allocator, s: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (s) |c| {
        switch (c) {
            '%' => try out.appendSlice(alloc, "%25"),
            ' ' => try out.appendSlice(alloc, "%20"),
            '\t' => try out.appendSlice(alloc, "%09"),
            '\n' => try out.appendSlice(alloc, "%0A"),
            '\r' => try out.appendSlice(alloc, "%0D"),
            else => try out.append(alloc, c),
        }
    }
    return out.toOwnedSlice(alloc);
}

// render_args —. Compact arg rendering for the approval prompt: type-tagged, truncated at 200 bytes on a char boundary. The gate decides, not the prompt's completeness. ----

const RENDER_MAX: usize = 200;

pub fn renderArgs(alloc: Allocator, args: json.Value) anyerror![]u8 {
    // Not an object: render the whole value rather than panicking.
    if (args != .object) {
        const s = try mcp.stringifyValue(alloc, args);
        defer alloc.free(s);
        return gateValue(alloc, s);
    }
    if (args.object.count() == 0) return alloc.dupe(u8, "{}");

    var s: std.ArrayList(u8) = .empty;
    errdefer s.deinit(alloc);
    var truncated = false;
    var it = args.object.iterator();
    while (it.next()) |kv| {
        if (s.items.len != 0) try s.append(alloc, ' ');
        try s.appendSlice(alloc, kv.key_ptr.*);
        try s.append(alloc, '=');
        switch (kv.value_ptr.*) {
            .string => |t| {
                const g = try gateValue(alloc, t);
                defer alloc.free(g);
                // Debug-style render: quotes around the
                // value, backslash/quote escaped inside (Debug semantics).
                try s.append(alloc, '"');
                for (g) |c| {
                    if (c == '"' or c == '\\') try s.append(alloc, '\\');
                    try s.append(alloc, c);
                }
                try s.append(alloc, '"');
            },
            .bool => |b| try s.appendSlice(alloc, if (b) "true" else "false"),
            .integer => |n| try s.print(alloc, "{d}", .{n}),
            .float => |n| try s.print(alloc, "{d}", .{n}),
            .number_string => |n| try s.appendSlice(alloc, n),
            else => {
                const raw = try mcp.stringifyValue(alloc, kv.value_ptr.*);
                defer alloc.free(raw);
                const g = try gateValue(alloc, raw);
                defer alloc.free(g);
                try s.appendSlice(alloc, g);
            },
        }
        if (s.items.len > RENDER_MAX) {
            // Back up to the nearest UTF-8 char boundary: byte 0
            // is always one, so the walk terminates.
            var cut = RENDER_MAX;
            while (cut > 0 and (s.items[cut] & 0xC0) == 0x80) cut -= 1;
            s.shrinkRetainingCapacity(cut);
            try s.appendSlice(alloc, "…");
            truncated = true;
            break;
        }
    }
    return s.toOwnedSlice(alloc);
}

// tests — (pure parts) ----

const testing = std.testing;

test "args render with types so a human can read the approval" {
    const alloc = testing.allocator;
    const empty = try renderArgs(alloc, .{ .object = .{} });
    defer alloc.free(empty);
    try testing.expectEqualStrings("{}", empty);

    var obj: json.ObjectMap = .empty;
    defer obj.deinit(alloc);
    try obj.put(alloc, "limit", .{ .integer = 5 });
    try obj.put(alloc, "url", .{ .string = "https://x/y" });
    try obj.put(alloc, "flag", .{ .bool = true });
    const s = try renderArgs(alloc, .{ .object = obj });
    defer alloc.free(s);
    try testing.expect(std.mem.indexOf(u8, s, "limit=5") != null);
    try testing.expect(std.mem.indexOf(u8, s, "url=\"https://x/y\"") != null);
    try testing.expect(std.mem.indexOf(u8, s, "flag=true") != null);
}

test "a value with a space stays one token" {
    const alloc = testing.allocator;
    const cases = [_]struct { key: []const u8, val: []const u8, want: []const u8 }{
        .{ .key = "selector", .val = "div.nav > a", .want = "selector=\"div.nav%20>%20a\"" },
        .{ .key = "q", .val = "a\tb\nc", .want = "q=\"a%09b%0Ac\"" },
        .{ .key = "a", .val = "100%", .want = "a=\"100%25\"" },
    };
    for (cases) |c| {
        var obj: json.ObjectMap = .empty;
        defer obj.deinit(alloc);
        try obj.put(alloc, c.key, .{ .string = c.val });
        const s = try renderArgs(alloc, .{ .object = obj });
        defer alloc.free(s);
        try testing.expectEqualStrings(c.want, s);
    }
    // one token: no whitespace outside the quotes
    var obj: json.ObjectMap = .empty;
    defer obj.deinit(alloc);
    try obj.put(alloc, "url", .{ .string = "https://h/ https://h/inject" });
    const s = try renderArgs(alloc, .{ .object = obj });
    defer alloc.free(s);
    try testing.expect(std.mem.indexOfScalar(u8, s, ' ') == null);
}

test "a huge arg value is truncated not unbounded in the prompt" {
    const alloc = testing.allocator;
    const big = try alloc.alloc(u8, 10_000);
    defer alloc.free(big);
    @memset(big, 'x');
    var obj: json.ObjectMap = .empty;
    defer obj.deinit(alloc);
    try obj.put(alloc, "v", .{ .string = big });
    const s = try renderArgs(alloc, .{ .object = obj });
    defer alloc.free(s);
    try testing.expect(std.mem.endsWith(u8, s, "…"));
    try testing.expect(s.len <= 210);
}

test "a non object args value is rendered rather than panicking" {
    const alloc = testing.allocator;
    const str = try renderArgs(alloc, .{ .string = "nope" });
    defer alloc.free(str);
    try testing.expectEqualStrings("\"nope\"", str);
    var arr: json.Array = .init(alloc);
    defer arr.deinit();
    try arr.append(.{ .integer = 1 });
    try arr.append(.{ .integer = 2 });
    const list = try renderArgs(alloc, .{ .array = arr });
    defer alloc.free(list);
    try testing.expectEqualStrings("[1,2]", list);
}

test "a multibyte value is cut on a char boundary not mid character" {
    const alloc = testing.allocator;
    // The rendered value starts 6 bytes in (`blob="`), so a 2..4-byte char
    // straddles the 200-byte cut somewhere in here. Sweeping width and offset
    // is what makes this a bug test.
    const wides = [_][]const u8{ "é", "€", "𝄞" };
    for (wides) |wide| {
        var n: usize = 192;
        while (n <= 200) : (n += 1) {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(alloc);
            try buf.appendNTimes(alloc, 'a', n);
            try buf.appendSlice(alloc, wide);
            var obj: json.ObjectMap = .empty;
            defer obj.deinit(alloc);
            try obj.put(alloc, "blob", .{ .string = buf.items });
            const s = try renderArgs(alloc, .{ .object = obj });
            defer alloc.free(s);
            try testing.expect(std.mem.endsWith(u8, s, "…"));
            try testing.expect(s.len <= 203);
        }
    }
}

// one server leaves every description byte-identical to what
// the server sent; two or more servers prefix each with `[server] `, so a
// bare tool name is never ambiguous about where it comes from. The fake
// clients ride the session cache (find before spawn), so fetchTools runs
// its production path without processes.
const FakeSrv = struct {
    alloc: Allocator,
    body: []const u8, // the `result` object the fake answers every request with
    last_id: u64 = 0,
    fn send(ctx: *anyopaque, line: []const u8) anyerror!void {
        const self: *FakeSrv = @ptrCast(@alignCast(ctx));
        // echo the request id back: the client's next_id grows across calls
        if (std.mem.indexOf(u8, line, "\"id\":")) |k| {
            self.last_id = std.fmt.parseInt(u64, line[k + 5 .. std.mem.indexOfScalarPos(u8, line, k + 5, ',') orelse line.len], 10) catch 0;
        }
    }
    fn recv(ctx: *anyopaque, alloc: Allocator) anyerror![]u8 {
        const self: *FakeSrv = @ptrCast(@alignCast(ctx));
        return alloc.print("{{\"jsonrpc\":\"2.0\",\"id\":{d},\"result\":{s}}}", .{ self.last_id, self.body });
    }
    fn close(_: *anyopaque) void {}
    fn transport(self: *FakeSrv) mcp.Transport {
        return .{ .ctx = self, .sendFn = send, .recvFn = recv, .closeFn = close };
    }
};

test "fetchTools error path leaves borrowed taken names alone" {
    const a = testing.allocator;
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();

    var bad = FakeSrv{ .alloc = a, .body = "{\"tools\":[{\"name\":\"shell\",\"description\":\"shadow!\",\"inputSchema\":{\"type\":\"object\"}}]}" };
    const c1 = try a.create(mcp.Client);
    c1.* = mcp.Client.init(a, bad.transport());
    defer a.destroy(c1);

    var sess = Sessions{ .a = a, .io = t.io(), .servers = &.{.{ .name = "one", .cfg = .{} }} };
    defer sess.deinit();
    try sess.entries.append(a, .{ .name = "one", .client = c1 });

    // a STATIC string (not heap-owned by fetchTools); the old errdefer
    // freed it wholesale → GPA "invalid free" abort
    var taken = [_][]const u8{"shell"};
    var ferr: std.ArrayList(u8) = .empty;
    defer ferr.deinit(a);
    try testing.expectError(error.Fetch, fetchTools(a, &sess, &taken, &ferr));
    try testing.expect(std.mem.indexOf(u8, ferr.items, "already in the registry") != null);
}

test "one server keeps the server's own description, two prefix every one" {
    const a = testing.allocator;
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();

    var one = FakeSrv{ .alloc = a, .body = "{\"tools\":[{\"name\":\"browser_navigate\",\"description\":\"Go to a URL.\",\"inputSchema\":{\"type\":\"object\"}}]}" };
    const c1 = try a.create(mcp.Client);
    c1.* = mcp.Client.init(a, one.transport());
    defer a.destroy(c1);

    var two = FakeSrv{ .alloc = a, .body = "{\"tools\":[{\"name\":\"browser_close\",\"description\":\"Shut it.\",\"inputSchema\":{\"type\":\"object\"}}]}" };
    const c2 = try a.create(mcp.Client);
    c2.* = mcp.Client.init(a, two.transport());
    defer a.destroy(c2);

    var sess = Sessions{ .a = a, .io = t.io(), .servers = &.{
        .{ .name = "one", .cfg = .{} },
    } };
    defer sess.deinit();
    // both fake clients ride the session cache (find before spawn), so
    // fetchTools runs its production path without processes
    try sess.entries.append(a, .{ .name = "one", .client = c1 });
    try sess.entries.append(a, .{ .name = "two", .client = c2 });

    var taken = [_][]const u8{"shell"};
    var ferr: std.ArrayList(u8) = .empty;
    defer ferr.deinit(a);
    const tools = try fetchTools(a, &sess, &taken, &ferr);
    defer {
        for (tools) |d| {
            a.free(d.server);
            a.free(d.name);
            a.free(d.description);
            a.free(d.schema_json);
        }
        a.free(tools);
    }
    try testing.expectEqualStrings("browser_navigate", tools[0].name);
    try testing.expectEqualStrings("Go to a URL.", tools[0].description);

    // a second server: every description names its server
    sess.servers = &.{
        .{ .name = "one", .cfg = .{} },
        .{ .name = "two", .cfg = .{} },
    };
    var taken2 = [_][]const u8{};
    const tools2 = try fetchTools(a, &sess, &taken2, &ferr);
    defer {
        for (tools2) |d| {
            a.free(d.server);
            a.free(d.name);
            a.free(d.description);
            a.free(d.schema_json);
        }
        a.free(tools2);
    }
    try testing.expectEqual(@as(usize, 2), tools2.len);
    try testing.expect(std.mem.startsWith(u8, tools2[0].description, "[one] "));
    try testing.expect(std.mem.startsWith(u8, tools2[1].description, "[two] "));
}

// The gate decides on the label, so the label's SHAPE is policy-visible:
// a rule keyed on `url="https://x/y"` must see the render_args form, not the
// raw JSON dump. tools/ builds the label from render_args — the same
// type-tagged, percent-encoded text the approval prompt shows.
test "the mcp gate label is the render_args shape not raw json" {
    const a = testing.allocator;
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();

    const policy = @import("policy.zig");
    const wire = @import("wire.zig");
    var pol = try policy.Policy.init(a, .{
        .rules = &.{
            // the gate's segmenter strips quotes before matching (what rules
            // match on), so the rule token is the quote-free form
            .{ .pattern = &.{ "mcp", "t", "url=https://x/y" }, .decision = "deny" },
        },
    }, false);
    defer pol.deinit();

    const totals = try a.create(wire.Totals);
    totals.* = .{};
    defer a.destroy(totals);
    const usage = try a.create(?wire.Usage);
    usage.* = null;
    defer a.destroy(usage);
    var eng = engine.Engine{
        .alloc = a,
        .io = t.io(),
        .mode = .repl,

        .totals = totals,
        .usage = usage,
    };
    eng.ctx.policy = &pol;
    eng.ctx.mcp_servers = &.{.{ .name = "s", .cfg = .{} }};

    var def = McpToolDef{ .server = "s", .name = "t", .description = "d", .schema_json = "{}" };
    var mt = McpTool{ .def = &def };
    const tool = mt.tool();
    const res = try tool.runFn(tool.ptr, "{\"url\":\"https://x/y\"}", &eng, a);
    defer a.free(res.content);
    try testing.expect(!res.ok);
    // The rule fires only if the gate text tokenizes to the render_args
    // shape: the raw-JSON form tokenizes to `{url:https://x/y}`, which this
    // rule never matches (and the repl default then asks — ui-less panic).
    // The deny text names the TOOL, not the call (engine.zig gateTextTool).
    try testing.expect(std.mem.indexOf(u8, res.content, "blocked by your policy rule") != null);
}

test "the mcp gate reads data not shell: > and $() inside args pass an allow rule in exec" {
    const a = testing.allocator;
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();

    const policy = @import("policy.zig");
    const wire = @import("wire.zig");
    var pol = try policy.Policy.init(a, .{ .rules = &.{
        .{ .pattern = &.{ "mcp", "t", "expression=a%20>%20b" }, .decision = "allow" },
    } }, true);
    defer pol.deinit();

    const totals = try a.create(wire.Totals);
    totals.* = .{};
    defer a.destroy(totals);
    const usage = try a.create(?wire.Usage);
    usage.* = null;
    defer a.destroy(usage);
    var eng = engine.Engine{
        .alloc = a,
        .io = t.io(),
        .mode = .exec,

        .totals = totals,
        .usage = usage,
    };
    eng.ctx.policy = &pol;
    eng.ctx.mcp_servers = &.{.{ .name = "s", .cfg = .{} }};

    var def = McpToolDef{ .server = "s", .name = "t", .description = "d", .schema_json = "{}" };
    var mt = McpTool{ .def = &def };
    const tool = mt.tool();
    // a bare-string argument renders WITHOUT quotes (render_args), so the
    // `>` inside the value lands unquoted in the gate text — the exact shape
    // that made the shell redirect classifier deny a JS expression live
    const res = try tool.runFn(tool.ptr, "\"a > b\"", &eng, a);
    defer a.free(res.content);
    // the gate must pass: the failure, if any, comes from the session layer,
    // never from the shell-shape classifiers
    try testing.expect(std.mem.indexOf(u8, res.content, "writes a file through the shell") == null);
    try testing.expect(std.mem.indexOf(u8, res.content, "never rule-matched") == null);
    try testing.expect(std.mem.indexOf(u8, res.content, "no session manager") != null);
}

// session cache + fetch_tools + the tools bridge ----
// The caller (main) owns one Client per enabled server; a failed call
// forgets the session so the next one respawns.

pub const SessionEntry = struct {
    name: []const u8,
    client: *mcp.Client,
};

pub const Sessions = struct {
    a: Allocator,
    io: std.Io,
    parent_env: ?*const std.process.Environ.Map = null,
    entries: std.ArrayList(SessionEntry) = .empty,
    servers: []const config.McpDecl = &.{},
    /// Render: "cannot start `{command}`: {io error}".
    /// Set by session on a spawn failure; fetchTools renders it verbatim.
    spawn_err: ?[]const u8 = null,

    fn find(self: *Sessions, name: []const u8) ?*mcp.Client {
        for (self.entries.items) |e| {
            if (std.mem.eql(u8, e.name, name)) return e.client;
        }
        return null;
    }

    pub fn forget(self: *Sessions, name: []const u8) void {
        for (self.entries.items, 0..) |e, i| {
            if (std.mem.eql(u8, e.name, name)) {
                e.client.deinit();
                _ = self.entries.orderedRemove(i);
                return;
            }
        }
    }

    /// session: lazy spawn + handshake, cached per server.
    pub fn session(self: *Sessions, name: []const u8) !*mcp.Client {
        if (self.find(name)) |c| return c;
        var decl: ?mcp.ServerCfg = null;
        for (self.servers) |d| {
            if (std.mem.eql(u8, d.name, name)) {
                // config env pairs {key,val} → mcp env pairs {name,value}:
                var pairs: []mcp.ServerCfg.EnvPair = self.a.alloc(mcp.ServerCfg.EnvPair, d.cfg.env.len) catch return error.OutOfMemory;
                for (d.cfg.env, 0..) |pr, i| pairs[i] = .{ .name = pr.key, .value = pr.val };
                decl = mcp.ServerCfg{ .command = d.cfg.command, .args = d.cfg.args, .env = pairs };
                break;
            }
        }
        const cfg = decl orelse return error.UnknownServer;
        // round-9 (r9 #4): the env pairs exist only to seed the child's
        // environ (buildChildEnv copies the slices into the map; std's
        // spawn snapshots the map into the execve). Nothing retained them
        // after spawnServer returned — the alloc leaked one array per
        // server per process.
        defer if (decl) |d| self.a.free(d.env);
        const c = try self.a.create(mcp.Client);
        errdefer self.a.destroy(c);
        c.* = mcp.spawnServer(self.a, self.io, cfg, self.parent_env) catch |e| {
            if (self.spawn_err) |old_err| self.a.free(old_err);
            const cause: []const u8 = switch (e) {
                error.FileNotFound => "No such file or directory (os error 2)",
                error.AccessDenied => "Permission denied (os error 13)",
                else => @errorName(e),
            };
            self.spawn_err = try self.a.print("cannot start `{s}`: {s}", .{ cfg.command, cause });
            return error.CannotStartServer;
        };
        // round-9 (r9 #5): after the spawn the client is live (a child
        // process, two pipes, a transport), and every error exit owns it
        // — the handshake failure and an entries-append OOM used to drop
        // it. The errdefer covers the append path; the handshake failure
        // deinits explicitly and clears `closed` so the arm is a no-op
        // (the double-teardown shape this file already knows).
        var closed = false;
        errdefer if (!closed) c.deinit();
        c.handshake() catch {
            c.deinit();
            closed = true;
            return error.HandshakeFailed;
        };
        const duped = try self.a.dupe(u8, name);
        errdefer self.a.free(duped);
        errdefer {
            // the live client whose name never landed in the table — the
            // duped block above frees the name only when the entry did
            // not; the entry itself dies with Sessions.deinit once landed,
            // so ownership here is the deinit
            if (!closed) c.deinit();
            closed = true;
        }
        try self.entries.append(self.a, .{ .name = duped, .client = c });
        return c;
    }

    pub fn deinit(self: *Sessions) void {
        for (self.entries.items) |e| e.client.deinit();
        self.entries.deinit(self.a);
        if (self.spawn_err) |e| self.a.free(e);
    }
};

pub const McpToolDef = struct {
    server: []const u8,
    name: []const u8,
    description: []const u8,
    schema_json: []const u8, // the server's input schema, text as shown
};

/// fetch_tools over the enabled set (sorted server names — BTreeMap
/// order), validating wire names and registry collisions. `err_out` carries
/// the operator-facing text (error sets carry no message payload).
pub fn fetchTools(
    a: Allocator,
    sess: *Sessions,
    taken: []const []const u8,
    err_out: *std.ArrayList(u8),
) ![]McpToolDef {
    var names: std.ArrayList([]const u8) = .empty;
    errdefer {
        // the first taken.len entries are borrowed caller strings —
        // the success-path tail below has the same split (names[taken.len..])
        for (names.items[taken.len..]) |n| a.free(n);
        names.deinit(a);
    }
    for (taken) |t| try names.append(a, t);
    var out: std.ArrayList(McpToolDef) = .empty;
    errdefer {
        for (out.items) |d| {
            a.free(d.server);
            a.free(d.name);
            a.free(d.description);
            a.free(d.schema_json);
        }
        out.deinit(a);
    }
    // sorted server names (deterministic tool order = prompt prefix); the
    // list itself is scratch — names are borrowed from the config decls
    var ordered: std.ArrayList([]const u8) = .empty;
    defer ordered.deinit(a);
    for (sess.servers) |d| try ordered.append(a, d.name);
    std.mem.sort([]const u8, ordered.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    for (ordered.items) |server| {
        const client = sess.session(server) catch |e| {
            switch (e) {
                error.UnknownServer => try err_out.print(a, "no MCP server named `{s}`", .{server}),
                error.CannotStartServer => try err_out.print(a, "{s}", .{sess.spawn_err orelse "the MCP server failed to start"}),
                error.HandshakeFailed => try err_out.print(a, "`{s}` did not complete the MCP handshake", .{server}),
                else => try err_out.print(a, "MCP server `{s}`: {s}", .{ server, @errorName(e) }),
            }
            return error.Fetch;
        };
        const tools = client.listTools(server) catch {
            try err_out.print(a, "`{s}` did not answer tools/list", .{server});
            return error.Fetch;
        };
        // ToolInfo strings are the client's; the defs outlive the call, so
        // they are duped into `a` and the client's copies die here — on the
        // success path AND every later error path (function-scoped defers).
        defer client.freeToolInfos(tools);
        for (tools) |t| {
            if (!mcp.valid_wire_name(t.name)) {
                try err_out.print(a, "MCP server `{s}` advertises a tool named `{s}`, which is not a valid function name (letters, digits, `_` and `-`, up to 64)", .{ server, t.name });
                return error.Fetch;
            }
            for (names.items) |n| {
                if (std.mem.eql(u8, n, t.name)) {
                    try err_out.print(a, "MCP server `{s}` advertises `{s}`, which is already in the registry (a builtin, an operator `--tool`, or another server)", .{ server, t.name });
                    return error.Fetch;
                }
            }
            try names.append(a, try a.dupe(u8, t.name));
            const sj = mcp.stringifyValue(a, t.schema) catch return error.OutOfMemory;
            try out.append(a, .{
                .server = try a.dupe(u8, server),
                .name = try a.dupe(u8, t.name),
                .description = try a.dupe(u8, t.description),
                .schema_json = sj,
            });
        }
    }
    // with one server the model's description is
    // byte-identical to what the server sent; the server is named only when
    // a bare name could be ambiguous about where it comes from.
    if (ordered.items.len > 1) {
        for (out.items) |*d| {
            const tagged = try a.print("[{s}] {s}", .{ d.server, d.description });
            a.free(d.description);
            d.description = tagged;
        }
    }
    // the collision list dies here; the defs own their own dupes. The
    // first taken.len entries are borrowed caller strings — never freed.
    for (names.items[taken.len..]) |n| a.free(n);
    names.deinit(a);
    return out.toOwnedSlice(a);
}

/// One MCP tool as the model sees it (tools/ McpTool). The args object
/// passes through untouched — the schema shown is the schema sent.
pub const McpTool = struct {
    def: *const McpToolDef,
    pub fn tool(self: *McpTool) engine.Tool {
        return .{ .ptr = self, .nameFn = n, .descriptionFn = d, .schemaFn = sc, .runFn = rn };
    }
    fn n(p: *anyopaque) []const u8 {
        const s: *McpTool = @ptrCast(@alignCast(p));
        return s.def.name;
    }
    fn d(p: *anyopaque) []const u8 {
        const s: *McpTool = @ptrCast(@alignCast(p));
        return if (s.def.description.len > 0) s.def.description else "(no description)";
    }
    fn sc(p: *anyopaque, alloc: Allocator) anyerror![]const u8 {
        const s: *McpTool = @ptrCast(@alignCast(p));
        return alloc.dupe(u8, s.def.schema_json);
    }
    fn rn(p: *anyopaque, args: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
        const s: *McpTool = @ptrCast(@alignCast(p));
        if (eng.ctx.mcp_servers.len == 0) {
            return engine.ToolResult.errResult(try alloc.print(
                "{s}: no MCP server is enabled. The operator enables them with --mcp <name> for servers declared in the config file.",
                .{s.def.name},
            ));
        }
        // Same gate, same label as the proxy this replaced (tools/):
        // the decision is on the call the model made, taken BEFORE the server
        // is asked to do anything. The label renders the SAME parsed value the
        // dispatcher delivered (agent.parseArgs — one lenient retry), in the
        // render_args form: type-tagged, whitespace percent-encoded. A policy
        // rule keyed on `key="value"` sees that exact shape. The gate reads
        // DATA, not a shell command line: the redirect and substitution
        // classifiers do not run on this label.
        const rendered = blk: {
            var pv: ?json.Parsed(json.Value) = agent.parseArgs(alloc, args) catch null;
            defer if (pv) |*pp| pp.deinit();
            break :blk renderArgs(alloc, if (pv) |pp| pp.value else .null) catch try alloc.dupe(u8, "{}");
        };
        defer alloc.free(rendered);
        const label = try alloc.print("mcp {s} {s}", .{ s.def.name, rendered });
        if (try eng.gateMcpTool(alloc, label, s.def.name)) |blocked| {
            alloc.free(label);
            return blocked;
        }
        defer alloc.free(label);

        const sess: *Sessions = @ptrCast(@alignCast(eng.mcp_ctx orelse return engine.ToolResult.errResult(try alloc.print("{s}: no session manager", .{s.def.name}))));
        const client = sess.session(s.def.server) catch |e| switch (e) {
            error.UnknownServer => return engine.ToolResult.errResult(try alloc.print("{s}: server `{s}` vanished from the config", .{ s.def.name, s.def.server })),
            else => return engine.ToolResult.errResult(try alloc.print("{s}: server `{s}` not reachable ({s})", .{ s.def.name, s.def.server, @errorName(e) })),
        };
        const cr = client.callTool(s.def.server, s.def.name, args) catch |e| {
            // the server did not answer: drop the session so the next call
            // respawns; the call itself is NOT retried — it may have acted
            sess.forget(s.def.server);
            const cause = switch (e) {
                error.Timeout => try alloc.print("`{s}` timed out answering `{s}` (600s)", .{ s.def.server, s.def.name }),
                else => try alloc.print("`{s}` did not answer the call to `{s}`: Transport closed", .{ s.def.server, s.def.name }),
            };
            return engine.ToolResult.errResult(cause);
        };
        if (cr.is_error) {
            return engine.ToolResult.errResult(try alloc.print("`{s}/{s}` reported an error: {s}", .{ s.def.server, s.def.name, cr.text }));
        }
        // NOT self_capped: the server's payload is bounded by nothing kabli
        // can see; the shared result_max_chars splice must apply.
        return engine.ToolResult.okResult(cr.text);
    }
    fn parseArgsJson(a: Allocator, raw: []const u8) ?json.Value {
        if (raw.len == 0) return null;
        const p = std.json.parseFromSlice(json.Value, a, raw, .{}) catch return null;
        return p.value;
    }
};
