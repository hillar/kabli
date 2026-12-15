//! blurb: MCP client over stdio (JSON-RPC 2.0).
//! MCP client over stdio: JSON-RPC 2.0, newline-delimited framing.
//! with a hand-rolled protocol
//! layer. Transport is behind a vtable so unit tests drive a fake
//! transport; the real transport is a spawned child's stdin/stdout pipes.
//! Known gaps:
//! Per-request timeouts ride an OPTIONAL transport poll hook: the real
//! stdio transport polls the stdout pipe with `posix.poll` [src: posix.zig] for the window the original's 30s/60s/600s timeouts
//! covered (handshake/list/call); a fake transport without the hook is
//! unbounded, which keeps the unit tests' shape.
//! No session cache/`forget` here: the caller owns one Client per server.
//! `env` is a slice of pairs, not a HashMap (order preserved, dupes on the
//! operator).
//! Server-side `notifications/initialized` is sent, but no capability
//! negotiation beyond echoing the protocol version.

const std = @import("std");
const proc_claim = @import("proc_claim.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// One configured server: command + args, spawned on demand.
/// (parsed by hand).
pub const ServerCfg = struct {
    command: []const u8,
    args: []const []const u8 = &.{},
    /// Extra environment for the child. Secrets belong here only by env-var
    /// NAME; kabli does not resolve them into the config.
    env: []const EnvPair = &.{},

    pub const EnvPair = struct { name: []const u8, value: []const u8 };

    /// Parse from a JSON object (config file glue).
    pub fn parse(alloc: Allocator, v: std.json.Value) !ServerCfg {
        const obj = switch (v) {
            .object => |o| o,
            else => return error.InvalidServerCfg,
        };
        const command = switch (obj.get("command") orelse return error.MissingCommand) {
            .string => |s| s,
            else => return error.InvalidCommand,
        };
        var args: std.ArrayList([]const u8) = .empty;
        errdefer args.deinit(alloc);
        if (obj.get("args")) |av| switch (av) {
            .array => |arr| for (arr.items) |item| switch (item) {
                .string => |s| try args.append(alloc, s),
                else => return error.InvalidArgs,
            },
            else => return error.InvalidArgs,
        };
        var env: std.ArrayList(EnvPair) = .empty;
        errdefer env.deinit(alloc);
        if (obj.get("env")) |ev| switch (ev) {
            .object => |eo| {
                var it = eo.iterator();
                while (it.next()) |kv| switch (kv.value_ptr.*) {
                    .string => |s| try env.append(alloc, .{ .name = kv.key_ptr.*, .value = s }),
                    else => return error.InvalidEnv,
                };
            },
            else => return error.InvalidEnv,
        };
        return .{
            .command = command,
            .args = try args.toOwnedSlice(alloc),
            .env = try env.toOwnedSlice(alloc),
        };
    }
};

/// A tool as advertised by a server (`ToolInfo`/`McpTool`).
pub const ToolInfo = struct {
    server: []const u8,
    name: []const u8,
    description: []const u8,
    schema: std.json.Value,
};

/// The wire's function-name shape: `[A-Za-z0-9_-]{1,64}`.
pub fn valid_wire_name(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

/// Transport vtable: one JSON-RPC message per send/recv (newline framing is
/// the real transport's job). Tests install a fake.
pub const Transport = struct {
    ctx: *anyopaque,
    sendFn: *const fn (ctx: *anyopaque, line: []const u8) anyerror!void,
    recvFn: *const fn (ctx: *anyopaque, alloc: Allocator) anyerror![]u8,
    closeFn: *const fn (ctx: *anyopaque) void,
    /// Optional read-bound hook: return true when data can arrive within
    /// timeout_ms (the real transport polls the stdout pipe; fakes leave it
    /// null and reads are unbounded).
    pollFn: ?*const fn (ctx: *anyopaque, timeout_ms: i32) bool = null,
    /// Optional windowed line read: bound the WHOLE line — poll only
    /// guarantees bytes, not the newline, so a partial line that stalls
    /// used to park `recv` forever with the window never enforced inside
    /// the read. Null falls back to plain recv (the fake-transport path).
    recvWindowFn: ?*const fn (ctx: *anyopaque, alloc: Allocator, timeout_ms: i32) anyerror![]u8 = null,

    pub fn send(self: Transport, line: []const u8) !void {
        return self.sendFn(self.ctx, line);
    }
    pub fn recv(self: Transport, alloc: Allocator) ![]u8 {
        return self.recvFn(self.ctx, alloc);
    }
    pub fn close(self: Transport) void {
        self.closeFn(self.ctx);
    }
    pub fn pollReadable(self: Transport, timeout_ms: i32) bool {
        const f = self.pollFn orelse return true;
        return f(self.ctx, timeout_ms);
    }
    pub fn recvWindow(self: Transport, alloc: Allocator, timeout_ms: i32) ![]u8 {
        const f = self.recvWindowFn orelse return self.recv(alloc);
        return f(self.ctx, alloc, timeout_ms);
    }
};

pub const Client = struct {
    alloc: Allocator,
    transport: Transport,
    next_id: u64 = 1,
    /// Real clock for the request deadlines (: 30s handshake, 60s
    /// list, 600s call). Null in fake-transport tests: unbounded reads.
    io: ?std.Io = null,

    pub fn init(alloc: Allocator, transport: Transport) Client {
        return .{ .alloc = alloc, .transport = transport };
    }

    pub fn deinit(self: *Client) void {
        self.transport.close();
    }

    /// MCP handshake: `initialize` request, then `notifications/initialized`.
    pub fn handshake(self: *Client) !void {
        const id = self.next_id;
        self.next_id += 1;
        const line = try self.alloc.print("{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{}},\"clientInfo\":{{\"name\":\"kabli\",\"version\":\"0\"}}}}}}", .{id});
        defer self.alloc.free(line);
        try self.transport.send(line);
        const reply = try self.expectReply(id, 30);
        defer self.alloc.free(reply.bytes);
        if (reply.is_error) return error.HandshakeRejected;
        // notification: no id, no reply expected
        try self.transport.send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    }

    // the parsed reply tree dies with expectReply's scope, so a
    // borrowed `error` Value would dangle in the caller's hands. Every
    // consumer only needs presence — carry a flag, never a borrow.
    pub const Reply = struct { bytes: []u8, is_error: bool };

    /// Read lines until one answers `id`. Returns the raw line (caller frees)
    /// plus the parsed `error` object if the reply was an error. `window_s`
    /// bounds the whole wait (0 = unbounded, the fake-transport path).
    pub fn expectReply(self: *Client, id: u64, window_s: u64) !Reply {
        const deadline_ns: ?i96 = blk: {
            if (window_s == 0) break :blk null;
            const io = self.io orelse break :blk null;
            // round-7: elapsed window on the jump-immune clock
            const start = Io.Clock.Timestamp.now(io, .awake);
            break :blk start.raw.nanoseconds + @as(i96, @intCast(window_s * std.time.ns_per_s));
        };
        for (0..1000) |_| {
            var remaining_ms: i32 = 0;
            // bound THIS line's read by the remaining window
            if (deadline_ns) |dl| {
                const io = self.io.?;
                const now = Io.Clock.Timestamp.now(io, .awake);
                remaining_ms = @intCast(@max(0, @divTrunc(dl - now.raw.nanoseconds, std.time.ns_per_ms)));
                if (remaining_ms <= 0) return error.Timeout;
                if (!self.transport.pollReadable(remaining_ms)) return error.Timeout;
            }
            // the window bounds the whole line read, not just the
            // wait before it — a partial line that stalls dies here
            const line = if (deadline_ns != null)
                try self.transport.recvWindow(self.alloc, remaining_ms)
            else
                try self.transport.recv(self.alloc);
            errdefer self.alloc.free(line);
            var parsed = std.json.parseFromSlice(std.json.Value, self.alloc, line, .{}) catch {
                self.alloc.free(line);
                continue; // junk line: skip, not fatal
            };
            defer parsed.deinit();
            const obj = switch (parsed.value) {
                .object => |o| o,
                else => {
                    self.alloc.free(line);
                    continue;
                },
            };
            const rid = switch (obj.get("id") orelse {
                self.alloc.free(line);
                continue; // notification: not ours
            }) {
                .integer => |n| n,
                else => {
                    self.alloc.free(line);
                    continue;
                },
            };
            if (rid != id) {
                self.alloc.free(line);
                continue; // stale or foreign reply: skip
            }
            return .{ .bytes = line, .is_error = obj.get("error") != null };
        }
        return error.NoMatchingReply;
    }

    /// `tools/list` -> ToolInfo slice (caller frees slice; strings are owned
    /// copies; schema is a deep-copied Value the caller must free via
    /// freeToolInfos).
    pub fn listTools(self: *Client, server: []const u8) ![]ToolInfo {
        const id = self.next_id;
        self.next_id += 1;
        const line = try self.alloc.print("{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"tools/list\",\"params\":{{}}}}", .{id});
        defer self.alloc.free(line);
        try self.transport.send(line);
        const reply = try self.expectReply(id, 60);
        defer self.alloc.free(reply.bytes);
        if (reply.is_error) return error.ToolsListRejected;
        var parsed = try std.json.parseFromSlice(std.json.Value, self.alloc, reply.bytes, .{});
        defer parsed.deinit();
        // round-9 (r9 #3): a server that answers "result": null, or with
        // an array/string, used to panic here — a union-field access on
        // server-controlled shape. Illegal behavior is a typed error.
        const result = switch (parsed.value) {
            .object => |o| switch (o.get("result") orelse return error.MalformedReply) {
                .object => |r| r,
                else => return error.MalformedReply,
            },
            else => return error.MalformedReply,
        };
        const tools_v = result.get("tools") orelse return error.MalformedReply;
        const arr = switch (tools_v) {
            .array => |a| a,
            else => return error.MalformedReply,
        };
        var out: std.ArrayList(ToolInfo) = .empty;
        errdefer out.deinit(self.alloc);
        for (arr.items) |item| {
            const o = switch (item) {
                .object => |o| o,
                else => return error.MalformedReply,
            };
            const name = switch (o.get("name") orelse return error.MalformedReply) {
                .string => |s| s,
                else => return error.MalformedReply,
            };
            const desc = switch (o.get("description") orelse .null) {
                .string => |s| s,
                else => "",
            };
            const schema = o.get("inputSchema") orelse std.json.Value{ .object = .{} };
            try out.append(self.alloc, .{
                .server = try self.alloc.dupe(u8, server),
                .name = try self.alloc.dupe(u8, name),
                .description = try self.alloc.dupe(u8, desc),
                .schema = try cloneValue(self.alloc, schema),
            });
        }
        return out.toOwnedSlice(self.alloc);
    }

    /// Free a listTools result (strings + cloned schemas).
    pub fn freeToolInfos(self: *Client, tools: []ToolInfo) void {
        for (tools) |t| {
            self.alloc.free(t.server);
            self.alloc.free(t.name);
            self.alloc.free(t.description);
            freeValue(self.alloc, t.schema);
        }
        self.alloc.free(tools);
    }

    pub const CallResult = struct { text: []u8, is_error: bool };

    /// `tools/call`. Returns rendered text + the server's own error flag.
    /// `args_json` must be a JSON object literal (or "{}").
    pub fn callTool(self: *Client, server: []const u8, tool: []const u8, args_json: []const u8) !CallRender {
        const id = self.next_id;
        self.next_id += 1;
        const line = try self.alloc.print("{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"tools/call\",\"params\":{{\"name\":\"{s}\",\"arguments\":{s}}}}}", .{ id, tool, args_json });
        defer self.alloc.free(line);
        try self.transport.send(line);
        const reply = try self.expectReply(id, 600);
        defer self.alloc.free(reply.bytes);
        if (reply.is_error) return error.ToolCallRejected;
        var parsed = try std.json.parseFromSlice(std.json.Value, self.alloc, reply.bytes, .{});
        defer parsed.deinit();
        // round-9 (r9 #3): the same guard as listTools — result must be
        // an object before it is touched (server-controlled shape).
        switch (parsed.value) {
            .object => |o| switch (o.get("result") orelse return error.MalformedReply) {
                .object => {},
                else => return error.MalformedReply,
            },
            else => return error.MalformedReply,
        }
        const rendered = renderCallResult(self.alloc, parsed.value.object.get("result") orelse std.json.Value{ .object = .{} }) catch return error.MalformedReply;
        _ = server;
        return rendered;
    }
};

/// Flatten an MCP content array into text; non-text parts are counted and
/// named, never dropped silently. (`flatten_content`.)
pub fn flattenContent(alloc: Allocator, parts: []const std.json.Value) ![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(alloc);
    var other: usize = 0;
    for (parts) |p| {
        const o = switch (p) {
            .object => |o| o,
            else => {
                other += 1;
                continue;
            },
        };
        const kind = switch (o.get("type") orelse .null) {
            .string => |s| s,
            else => {
                other += 1;
                continue;
            },
        };
        if (std.mem.eql(u8, kind, "text")) {
            switch (o.get("text") orelse .null) {
                .string => |t| {
                    if (text.items.len > 0) try text.append(alloc, '\n');
                    try text.appendSlice(alloc, t);
                },
                else => {},
            }
        } else other += 1;
    }
    if (other > 0) {
        if (text.items.len > 0) try text.append(alloc, '\n');
        try text.print(alloc, "[{d} non-text content item(s) omitted — this tool returned data kabli cannot render as text]", .{other});
    }
    return text.toOwnedSlice(alloc);
}

/// The rendered result of one `tools/call`: the tool text plus the error flag.
pub const CallRender = struct { text: []u8, is_error: bool };

/// Convert a `tools/call` result into a tool result string, honouring
/// `isError`. (`render_call_result`.)
pub fn renderCallResult(alloc: Allocator, result: std.json.Value) !CallRender {
    const o = switch (result) {
        .object => |o| o,
        else => return error.MalformedResult,
    };
    const is_error = switch (o.get("isError") orelse .null) {
        .bool => |b| b,
        else => false,
    };
    const text = blk: {
        if (o.get("content")) |cv| switch (cv) {
            .array => |arr| break :blk try flattenContent(alloc, arr.items),
            else => break :blk try stringifyValue(alloc, result),
        };
        break :blk try stringifyValue(alloc, result);
    };
    errdefer alloc.free(text);
    return .{ .text = text, .is_error = is_error };
}

/// Deep-copy a parsed JSON Value so it outlives a parse arena.
pub fn cloneValue(alloc: Allocator, v: std.json.Value) Allocator.Error!std.json.Value {
    return switch (v) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |i| .{ .integer = i },
        .float => |f| .{ .float = f },
        .number_string => |s| .{ .number_string = try alloc.dupe(u8, s) },
        .string => |s| .{ .string = try alloc.dupe(u8, s) },
        .array => |a| blk: {
            var out: std.ArrayList(std.json.Value) = .empty;
            errdefer out.deinit(alloc);
            for (a.items) |item| try out.append(alloc, try cloneValue(alloc, item));
            const items = try out.toOwnedSlice(alloc);
            break :blk .{ .array = .{ .items = items, .capacity = items.len, .allocator = alloc, .pointer_stability = .{} } };
        },
        .object => |o| blk: {
            var out: std.json.ObjectMap = .{};
            errdefer out.deinit(alloc);
            var it = o.iterator();
            while (it.next()) |kv|
                try out.put(alloc, try alloc.dupe(u8, kv.key_ptr.*), try cloneValue(alloc, kv.value_ptr.*));
            break :blk .{ .object = out };
        },
    };
}

pub fn stringifyValue(alloc: Allocator, v: std.json.Value) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var aw: std.Io.Writer.Allocating = .fromArrayList(alloc, &out);
    try std.json.Stringify.value(v, .{}, &aw.writer);
    return aw.toOwnedSlice();
}

pub fn freeValue(alloc: Allocator, v: std.json.Value) void {
    switch (v) {
        .number_string => |s| alloc.free(s),
        .string => |s| alloc.free(s),
        .array => |a| {
            for (a.items) |item| freeValue(alloc, item);
            a.deinit();
        },
        .object => |o| {
            var it = o.iterator();
            while (it.next()) |kv| {
                alloc.free(kv.key_ptr.*);
                freeValue(alloc, kv.value_ptr.*);
            }
            var mo = o;
            mo.deinit(alloc);
        },
        else => {},
    }
}

/// The environment an MCP child is given: nothing inherited except PATH and
/// HOME (execvp needs them for bare names), plus the operator's declared
/// pairs. (`child_env` + `spawn` env posture.)
pub fn buildChildEnv(
    alloc: Allocator,
    cfg: ServerCfg,
    parent: ?*const std.process.Environ.Map,
) !std.process.Environ.Map {
    var map = std.process.Environ.Map.init(alloc);
    errdefer map.deinit();
    if (parent) |p| {
        var it = p.iterator();
        while (it.next()) |kv| {
            if (std.mem.eql(u8, kv.key_ptr.*, "PATH") or std.mem.eql(u8, kv.key_ptr.*, "HOME")) {
                try map.put(kv.key_ptr.*, kv.value_ptr.*);
            }
        }
    }
    for (cfg.env) |pair| try map.put(pair.name, pair.value);
    return map;
}

/// Spawn a server child and wrap its stdio pipes in a Transport.
/// Caller owns the returned Client (deinit closes pipes; child is killed).
pub fn spawnServer(
    alloc: Allocator,
    io: std.Io,
    cfg: ServerCfg,
    parent: ?*const std.process.Environ.Map,
) !Client {
    var env = try buildChildEnv(alloc, cfg, parent);
    defer env.deinit();
    const argv = try alloc.alloc([]const u8, 1 + cfg.args.len);
    argv[0] = cfg.command;
    for (cfg.args, 0..) |arg, i| argv[i + 1] = arg;
    const child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .inherit,
        .environ_map = &env,
    }) catch |e| return e;
    // claim the pid so the orphan reaper never steals our wait
    if (child.id) |pid| {
        proc_claim.claim(@intCast(pid));
    }
    // round-7: on OOM the spawned child and both pipes leaked — the
    // kill+wait tears the process down (and std's wait closes the fds)
    const t = alloc.create(StdioTransport) catch |e| {
        var torn = child;
        if (torn.id) |pid| proc_claim.release(@intCast(pid));
        _ = std.c.kill(@intCast(torn.id.?), std.c.SIG.KILL);
        _ = torn.wait(io) catch {};
        return e;
    };
    t.* = .{ .child = child, .stdin = child.stdin.?, .stdout = child.stdout.?, .io = io, .alloc = alloc };
    var c = Client.init(alloc, t.transport());
    c.io = io;
    return c;
}

const StdioTransport = struct {
    child: std.process.Child,
    stdin: std.Io.File,
    stdout: std.Io.File,
    io: std.Io,
    alloc: Allocator,
    /// the stdout reader + its buffer live HERE, not per recv call —
    /// a fresh stack reader per call lost whatever fill had pulled past
    /// the current line, so a second frame batched into one packet was
    /// discarded with the pipe already drained.
    rbuf: [512]u8 = undefined,
    rd: ?std.Io.File.Reader = null,

    /// poll the stdout pipe: data readable within the window (/// per-request timeouts, sync form)
    fn pollStdout(ctx: *anyopaque, timeout_ms: i32) bool {
        const self: *StdioTransport = @ptrCast(@alignCast(ctx));
        if (self.stdout.handle < 0) return true;
        var fds = [_]std.posix.pollfd{.{ .fd = self.stdout.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const n = std.posix.poll(&fds, timeout_ms) catch return true;
        return n > 0;
    }

    fn send(ctx: *anyopaque, line: []const u8) anyerror!void {
        const self: *StdioTransport = @ptrCast(@alignCast(ctx));
        var wbuf: [512]u8 = undefined;
        var w = self.stdin.writer(self.io, &wbuf);
        w.interface.writeAll(line) catch return error.TransportClosed;
        w.interface.writeAll("\n") catch return error.TransportClosed;
        w.interface.flush() catch return error.TransportClosed;
    }

    fn recv(ctx: *anyopaque, alloc: Allocator) anyerror![]u8 {
        const self: *StdioTransport = @ptrCast(@alignCast(ctx));
        // lazily create the reader ONCE; the buffered remainder
        // between lines survives across recv calls
        if (self.rd == null) self.rd = self.stdout.reader(self.io, &self.rbuf);
        const r: *std.Io.File.Reader = &self.rd.?;
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(alloc);
        while (true) {
            const b = r.interface.takeByte() catch return error.TransportClosed;
            if (b == '\n') break;
            buf.append(alloc, b) catch return error.TransportClosed;
        }
        return buf.toOwnedSlice(alloc) catch return error.TransportClosed;
    }

    /// one line, the whole read inside the window. The buffered
    /// reader may already hold the line end; only a dry
    /// buffer goes to the pipe, and every pipe wait is bounded by the
    /// remaining window — a partial line that stalls dies at error.Timeout
    /// instead of parking takeByte forever.
    fn recvWindow(ctx: *anyopaque, alloc: Allocator, timeout_ms: i32) anyerror![]u8 {
        const self: *StdioTransport = @ptrCast(@alignCast(ctx));
        if (self.rd == null) self.rd = self.stdout.reader(self.io, &self.rbuf);
        const r: *std.Io.File.Reader = &self.rd.?;
        // round-7: the window is an ELAPSED comparison —.awake is
        // immune to the wall-clock jumps std documents for.real
        // [std: Io.zig]; a backward NTP step used to stretch a
        // stall deadline, a forward step cut a healthy stream.
        const start = Io.Clock.Timestamp.now(self.io, .awake);
        const deadline_ns: i96 = start.raw.nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(alloc);
        while (true) {
            if (r.interface.buffered().len == 0) {
                const now = Io.Clock.Timestamp.now(self.io, .awake);
                const left_ms: i32 = @intCast(@max(0, @divTrunc(deadline_ns - now.raw.nanoseconds, std.time.ns_per_ms)));
                if (left_ms <= 0) return error.Timeout;
                if (!pollStdout(ctx, left_ms)) return error.Timeout;
            }
            const b = r.interface.takeByte() catch return error.TransportClosed;
            if (b == '\n') break;
            buf.append(alloc, b) catch return error.TransportClosed;
        }
        return buf.toOwnedSlice(alloc) catch return error.TransportClosed;
    }

    fn close(ctx: *anyopaque) void {
        const self: *StdioTransport = @ptrCast(@alignCast(ctx));
        // round-7: std's child.kill sends SIGTERM and then blocks in
        // wait4 with NO timeout [std: Io/Threaded.zig] — a
        // server that ignores SIGTERM parked Sessions.deinit and process
        // exit forever. SIGKILL is unignorable: the reap that follows
        // terminates.
        if (self.child.id) |pid| {
            proc_claim.release(@intCast(pid));
            _ = std.c.kill(@intCast(pid), std.c.SIG.KILL);
        }
        _ = self.child.wait(self.io) catch {};
        self.alloc.destroy(self);
    }

    fn transport(self: *StdioTransport) Transport {
        return .{ .ctx = self, .sendFn = send, .recvFn = recv, .closeFn = close, .pollFn = pollStdout, .recvWindowFn = recvWindow };
    }
};

// tests

const FakeTransport = struct {
    alloc: Allocator,
    sent: std.ArrayList([]u8) = .empty,
    replies: []const []const u8,
    idx: usize = 0,

    fn sendFn(ctx: *anyopaque, line: []const u8) anyerror!void {
        const self: *FakeTransport = @ptrCast(@alignCast(ctx));
        try self.sent.append(self.alloc, try self.alloc.dupe(u8, line));
    }

    fn recvFn(ctx: *anyopaque, alloc: Allocator) anyerror![]u8 {
        const self: *FakeTransport = @ptrCast(@alignCast(ctx));
        if (self.idx >= self.replies.len) return error.NoMatchingReply;
        const r = self.replies[self.idx];
        self.idx += 1;
        return alloc.dupe(u8, r);
    }

    fn closeFn(ctx: *anyopaque) void {
        const self: *FakeTransport = @ptrCast(@alignCast(ctx));
        for (self.sent.items) |s| self.alloc.free(s);
        self.sent.deinit(self.alloc);
    }

    fn transport(self: *FakeTransport) Transport {
        return .{ .ctx = self, .sendFn = sendFn, .recvFn = recvFn, .closeFn = closeFn };
    }
};

test "handshake sends initialize then the initialized notification" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ft = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"stub\",\"version\":\"1\"}}}",
    } };
    var client = Client.init(arena.allocator(), ft.transport());
    try client.handshake();
    try std.testing.expectEqual(@as(usize, 2), ft.sent.items.len);
    try std.testing.expect(std.mem.indexOf(u8, ft.sent.items[0], "\"method\":\"initialize\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, ft.sent.items[0], "\"id\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, ft.sent.items[1], "notifications/initialized") != null);
}

test "listTools parses the tools array into owned ToolInfos" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ft = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"browser_navigate\",\"description\":\"Go to a URL.\",\"inputSchema\":{\"type\":\"object\"}}]}}",
    } };
    var client = Client.init(arena.allocator(), ft.transport());
    const tools = try client.listTools("one");
    defer client.freeToolInfos(tools);
    try std.testing.expectEqual(@as(usize, 1), tools.len);
    try std.testing.expectEqualStrings("browser_navigate", tools[0].name);
    try std.testing.expectEqualStrings("one", tools[0].server);
    try std.testing.expectEqualStrings("Go to a URL.", tools[0].description);
    try std.testing.expectEqualStrings("object", tools[0].schema.object.get("type").?.string);
}

test "callTool renders text content and honours isError" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ft = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"connection refused\"}],\"isError\":true}}",
    } };
    var client = Client.init(arena.allocator(), ft.transport());
    const res = try client.callTool("dead", "ping", "{}");
    defer arena.allocator().free(res.text);
    try std.testing.expect(res.is_error);
    try std.testing.expectEqualStrings("connection refused", res.text);
    try std.testing.expect(std.mem.indexOf(u8, ft.sent.items[0], "\"method\":\"tools/call\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, ft.sent.items[0], "\"name\":\"ping\"") != null);
}

test "non-text content is counted never dropped silently" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, arena.allocator(),
        \\[{"type":"text","text":"screenshot taken"},{"type":"image","data":"...","mimeType":"image/png"},{"type":"text","text":"done"}]
    , .{});
    defer parsed.deinit();
    const out = try flattenContent(arena.allocator(), parsed.value.array.items);
    try std.testing.expect(std.mem.indexOf(u8, out, "screenshot taken") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "done") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "1 non-text content item(s) omitted") != null);
}

test "a wire name is validated before it reaches a request" {
    var big: [64]u8 = undefined;
    @memset(&big, 'x');
    for ([_][]const u8{ "browser_navigate", "a", "A-b_9", big[0..] }) |ok| {
        try std.testing.expect(valid_wire_name(ok));
    }
    var big65: [65]u8 = undefined;
    @memset(&big65, 'x');
    for ([_][]const u8{ "", "browser navigate", "browser:navigate", "a/b", big65[0..] }) |bad| {
        try std.testing.expect(!valid_wire_name(bad));
    }
}

test "junk lines and foreign ids are skipped until the matching reply" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ft = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "not json at all",
        "{\"jsonrpc\":\"2.0\",\"method\":\"tools/updated\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}",
    } };
    var client = Client.init(arena.allocator(), ft.transport());
    const tools = try client.listTools("one");
    defer client.freeToolInfos(tools);
    try std.testing.expectEqual(@as(usize, 0), tools.len);
}

test "an error reply surfaces as a typed error, not a success" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ft = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"no such tool\"}}",
    } };
    var client = Client.init(arena.allocator(), ft.transport());
    try std.testing.expectError(error.ToolsListRejected, client.listTools("one"));
}

test "ServerCfg.parse reads command, args and env pairs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, arena.allocator(),
        \\{"command":"docs-server","args":["--stdio"],"env":{"DOCS_TOKEN":"declared-secret"}}
    , .{});
    defer parsed.deinit();
    const cfg = try ServerCfg.parse(arena.allocator(), parsed.value);
    try std.testing.expectEqualStrings("docs-server", cfg.command);
    try std.testing.expectEqual(@as(usize, 1), cfg.args.len);
    try std.testing.expectEqual(@as(usize, 1), cfg.env.len);
    try std.testing.expectEqualStrings("DOCS_TOKEN", cfg.env[0].name);
    try std.testing.expectEqualStrings("declared-secret", cfg.env[0].value);
}

test "buildChildEnv is an allowlist: PATH, HOME and declared pairs only" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cfg = ServerCfg{
        .command = "docs-server",
        .env = &.{.{ .name = "DOCS_TOKEN", .value = "declared-secret" }},
    };
    var parent = std.process.Environ.Map.init(arena.allocator());
    try parent.put("PATH", "/usr/bin:/bin");
    try parent.put("HOME", "/home/op");
    try parent.put("INJECTED_SECRET", "should-not-pass");
    var env = try buildChildEnv(arena.allocator(), cfg, &parent);
    defer env.deinit();
    try std.testing.expect(env.get("DOCS_TOKEN") != null);
    try std.testing.expect(env.get("PATH") != null);
    try std.testing.expect(env.get("HOME") != null);
    try std.testing.expect(env.get("INJECTED_SECRET") == null);
    var it = env.iterator();
    while (it.next()) |kv| {
        const declared = std.mem.eql(u8, kv.key_ptr.*, "DOCS_TOKEN");
        const base = std.mem.eql(u8, kv.key_ptr.*, "PATH") or std.mem.eql(u8, kv.key_ptr.*, "HOME");
        if (!declared and !base) return error.UnexpectedChildVariable;
    }
}

test "recv keeps buffered bytes across calls: a batched second line survives" {
    // red state: recv built a FRESH 512-byte reader per call, so whatever
    // fill had already pulled past the first '\n' died with the stack
    // buffer — an MCP server writing two frames back-to-back lost the
    // second one (the pipe was already drained into the dead buffer).
    // With the fix the reader lives in the transport, so the leftover
    // stays buffered for the next recv.
    var fds: [2]std.c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    var tio = std.Io.Threaded.init(std.testing.allocator, .{});
    defer tio.deinit();
    const io = tio.io();
    defer (std.Io.File{ .handle = fds[0], .flags = .{ .nonblocking = false } }).close(io);
    var t = StdioTransport{
        .child = undefined,
        .stdin = undefined,
        .stdout = .{ .handle = fds[0], .flags = .{ .nonblocking = false } },
        .io = io,
        .alloc = std.testing.allocator,
    };
    try std.testing.expectEqual(@as(isize, 6), std.c.write(fds[1], "l1\nl2\n", 6));
    (std.Io.File{ .handle = fds[1], .flags = .{ .nonblocking = false } }).close(io); // EOF after the batched write
    const tr = t.transport();
    const l1 = try tr.recvFn(tr.ctx, std.testing.allocator);
    defer std.testing.allocator.free(l1);
    try std.testing.expectEqualStrings("l1", l1);
    const l2 = try tr.recvFn(tr.ctx, std.testing.allocator);
    defer std.testing.allocator.free(l2);
    try std.testing.expectEqualStrings("l2", l2);
}

test "close tears down a server that ignores SIGTERM (round-7)" {
    // red state: StdioTransport.close ran std's child.kill — SIGTERM
    // then a wait4 with NO timeout [std: Io/Threaded.zig] —
    // so a wedged server that ignored SIGTERM parked Sessions.deinit
    // and process exit forever. SIGKILL is unignorable; the close must
    // come back. The thread + done-flag shape bounds the assertion the
    // same way the FIFO red tests do.
    const testing = std.testing;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const child = try std.process.spawn(io, .{
        .argv = &.{ "/bin/sh", "-c", "trap '' TERM; sleep 60" },
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    const t = try a.create(StdioTransport);
    t.* = .{ .child = child, .stdin = child.stdin.?, .stdout = child.stdout.?, .io = io, .alloc = a };
    const Holder = struct {
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), tp: *StdioTransport) void {
            const tr = tp.transport();
            tr.closeFn(tr.ctx);
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, t });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 5000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // close must not park on a TERM-ignorer
}

test "a wedged server dies at the request window, not after 1000 junk lines" {
    const Wedged = struct {
        fn send(_: *anyopaque, _: []const u8) anyerror!void {}
        fn recv(_: *anyopaque, _: Allocator) anyerror![]u8 {
            // never answers our id: with a working poll hook the client
            // never even reaches this
            return try std.heap.page_allocator.print("{{\"jsonrpc\":\"2.0\",\"id\":999}}", .{});
        }
        fn close(_: *anyopaque) void {}
        fn poll(_: *anyopaque, _: i32) bool {
            return false; // nothing readable within any window
        }
    };
    var w = Wedged{};
    var c = Client.init(std.heap.page_allocator, .{ .ctx = &w, .sendFn = Wedged.send, .recvFn = Wedged.recv, .closeFn = Wedged.close, .pollFn = Wedged.poll });
    var t = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer t.deinit();
    c.io = t.io();
    c.next_id = 5;
    try std.testing.expectError(error.Timeout, c.expectReply(5, 1));
}

test "a partial line that stalls dies at the window, not forever" {
    // red state: the line loop read takeByte with no bound inside — poll
    // guarantees bytes, not the newline, so a server that wrote a partial
    // line and stalled parked recv forever; the request window only
    // bounded the wait BEFORE the read.
    var fds: [2]std.c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    var tio = std.Io.Threaded.init(std.testing.allocator, .{});
    defer tio.deinit();
    const io = tio.io();
    defer (std.Io.File{ .handle = fds[0], .flags = .{ .nonblocking = false } }).close(io);
    var t = StdioTransport{
        .child = undefined,
        .stdin = undefined,
        .stdout = .{ .handle = fds[0], .flags = .{ .nonblocking = false } },
        .io = io,
        .alloc = std.testing.allocator,
    };
    // a partial JSON-RPC line, no newline, then silence forever — the
    // write end stays OPEN: EOF would end the read honestly, a stall is
    // the shape under test
    _ = std.c.write(fds[1], "{\"jsonrpc\":\"2.0\",\"id\":1,\"res", 29);
    var c = Client.init(std.testing.allocator, t.transport());
    c.io = io;
    try std.testing.expectError(error.Timeout, c.expectReply(1, 1));
}

test "a non-object result answers MalformedReply, not a panic (r9 #3)" {
    // red state: `(...).object` on the result field — a server (or a
    // compromised stdio child) answering {"id":1,"result":null} crashed
    // the whole kabli process on safe-mode union access.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ft = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}",
    } };
    var client = Client.init(arena.allocator(), ft.transport());
    try std.testing.expectError(error.MalformedReply, client.listTools("srv"));
    // an array result is equally illegal shape
    var ft2 = FakeTransport{ .alloc = arena.allocator(), .replies = &.{
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[\"nope\"]}",
    } };
    var client2 = Client.init(arena.allocator(), ft2.transport());
    try std.testing.expectError(error.MalformedReply, client2.listTools("srv"));
}
