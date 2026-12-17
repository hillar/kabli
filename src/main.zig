//! blurb: The driver: argv parser, exec pipeline, repl wiring.
//! main.zig — the driver (module table + argv parser + exec pipeline).
//! Parts: M-A (pure decision fns), M-B (Cli parse +
//! flag/tuning layers), M-C (exec pipeline incl. MCP fetch + signals),
//! M-D (repl + handle_slash + sessions/acp).
//! Legs above this file (wire/schema/skills/config/engine/agent/compact/
//! checks/policy/rollout/client/acp/tools/mcp_client/text/fs/shell/patch/grep/
//! report/ask/skills-tool) are fully ported; this file wires them.
//!
//! Comment tags. A comment may carry a short tag where a construct became a
//! particular Zig shape. Each tag is ONE rule:
//! (R1) ownership is explicit: an allocating fn takes `a: Allocator` and the
//! caller frees the result; unmanaged containers take the allocator per
//! call site.
//! (R2) a fallible fn whose failure carried a formatted message returns a
//! tagged result whose `.err` arm is an allocated message the caller
//! frees (Zig error unions carry no payload).
//! (R3) keyed maps are `std.AutoHashMapUnmanaged`/`std.StringHashMapUnmanaged`,
//! freed in the owner's `deinit`.
//! (R5) iterator chains and closures become explicit loops; a callback seam
//! is a plain `fn ptr + ctx` pair.
//! (R6) no owned path buffers; slices into caller-owned memory or a growable
//! byte list.
//! (E4) io error kinds fold into named error-set members.
//! (F4) `errdefer` for the error-path cleanup of freshly allocated memory.
//! (F8) formatted strings via `std.fmt.allocPrint`-style, never a fixed buffer
//! that can overflow.
//! (J1) literal JSON is a hand-built `std.json.Value` object, not a string.
//! (GAP) a recorded, deliberate behavior deviation; the comment states WHAT
//! differs and WHY it is safe, at the site. An unexplained difference is
//! a bug, not a GAP.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

/// Stack-trace machinery is compiled in even for a stripped binary. The
/// comptime gate (`std.options.allow_stack_tracing`) defaults to
/// `!strip_debug_info`, so a shipped (stripped) binary cannot print a trace
/// at all. Setting it true here keeps the code available; the runtime switch
/// `g_full_stack` (`--stacktrace` / KABLI_STACKTRACE) decides whether a panic
/// uses it. A stripped binary prints frames/addresses; `-Dstrip=false` (or a
/// Debug build) adds source lines.
pub const std_options: std.Options = .{ .allow_stack_tracing = true };

/// Whether a panic or a failed run prints a full stack trace. Set from
/// KABLI_STACKTRACE early in main (so it survives an argv-parse panic) and
/// refined from `--stacktrace` after the parse. Default false: the shipped
/// one-line `thread N panic: <msg>` is the terse, unsurprising shape.
var g_full_stack: bool = false;

/// True when `--dump-wire` or `KABLI_DUMP_WIRE` asks for a per-request wire
/// dump. Read from the environment at startup and refined from the flag after
/// the parse; the exec pipeline tees each request and its streamed reply to
/// `<session-dir>/wire-<id>-<n>.json` while it is set.
var g_dump_wire: bool = false;

/// Parse a boolean environment flag. Accepted true spellings are `1`, `true`,
/// `yes` (case-sensitive, matching the documented KABLI_* route); everything
/// else, and an absent var, is false.
fn envTruthy(val: ?[]const u8) bool {
    const v = val orelse return false;
    return std.mem.eql(u8, v, "1") or std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "yes");
}

/// Read an environment variable as a borrowed slice (process lifetime).
/// std.c.getenv needs a null-terminated name; a name over 255 bytes is not a
/// var we set, so treat it as absent.
fn getenvSpan(name: []const u8) ?[]const u8 {
    if (name.len >= 256) return null;
    var buf: [256:0]u8 = undefined;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    const v = std.c.getenv(&buf) orelse return null;
    return std.mem.span(v);
}

/// Custom panic namespace (root override; std uses it for every safety panic).
/// FullPanic routes outOfBounds/unwrapNull/etc. through `panicHandler`, so one
/// function controls the whole surface.
pub const panic = std.debug.FullPanic(panicHandler);

fn panicHandler(msg: []const u8, ra: ?usize) noreturn {
    // Full trace when asked, or always when the build carries debug info
    // (Debug / -Dstrip=false): a non-stripped binary can map frames to source.
    // The trace is printed here and the process then exits 134. std's
    // defaultPanic ends in abort, which a container's PID 1 survives (the
    // kernel default-ignores the signal there) and static musl then turns
    // into a null write, reporting 139. An explicit exit keeps the status
    // 134 on every OS, PID 1 included.
    if (g_full_stack or !builtin.strip_debug_info) {
        const stderr = std.debug.lockStderr(&.{}).terminal();
        defer std.debug.unlockStderr();
        const w = stderr.writer;
        if (builtin.single_threaded) {
            w.print("panic: ", .{}) catch {};
        } else {
            w.print("thread {d} panic: ", .{std.Thread.getCurrentId()}) catch {};
        }
        w.print("{s}\n", .{msg}) catch {};
        if (@errorReturnTrace()) |t| if (t.index > 0) {
            w.writeAll("error return context:\n") catch {};
            std.debug.writeErrorReturnTrace(t, stderr) catch {};
            w.writeAll("\nstack trace:\n") catch {};
        };
        std.debug.writeCurrentStackTrace(.{
            .first_address = ra orelse @returnAddress(),
            .allow_unsafe_unwind = true,
        }, stderr) catch {};
        std.process.exit(134);
    }
    // Terse path: one line naming the thread and message, then exit 134.
    std.debug.print("thread {d} panic: {s}\n", .{ std.Thread.getCurrentId(), msg });
    std.process.exit(134);
}

pub const system_prompt = @import("system_prompt.zig");
pub const schema = @import("schema.zig");
pub const skills = @import("skills.zig");
pub const wire = @import("wire.zig");
pub const wire_dump = @import("wire_dump.zig");
pub const rollout = @import("rollout.zig");
pub const policy = @import("policy.zig");
pub const config = @import("config.zig");
pub const tools = @import("tools.zig");
pub const tools_shell = @import("tools_shell.zig");
pub const tools_fs = @import("tools_fs.zig");
pub const tools_patch = @import("tools_patch.zig");
pub const tools_text = @import("text.zig");
pub const tools_mcp = @import("tools_mcp.zig");
pub const tools_skills = @import("tools_skills.zig");
pub const jooksupoiss = @import("jooksupoiss.zig");
pub const help_text = @import("help_text.zig");
pub const strings = @import("strings.zig");
pub const grep = @import("grep.zig");
pub const checks = @import("checks.zig");
pub const client = @import("client.zig");
pub const mcp_client = @import("mcp_client.zig");
pub const engine = @import("engine.zig");
pub const compact = @import("compact.zig");
pub const agent = @import("agent.zig");
pub const uni = @import("uni.zig");
pub const acp = @import("acp.zig");

/// exec_outcome — the stop reason as (exit code, label). The
/// codes are the documented contract (e2e's exit-code test, --help text):
/// 0 finished, 1 the run failed (including an empty reply before any work),
/// 3 cut by output limit, 4 budget stop, 5 ended without a
/// valid report, 6 a check broken at the end, 7 the same answer kept
/// repeating, 8 the work needs more context than the window holds,
/// 9 stopped at the time limit (max_run_seconds), 130 interrupted,
/// 143 interrupted by SIGTERM (the flushed exit).
pub fn execOutcome(stop: agent.Stop, term_seen: bool) struct { code: i32, label: []const u8 } {
    return switch (stop) {
        .end_turn => .{ .code = 0, .label = "finished" },
        .max_tokens => .{ .code = 3, .label = "reply cut by the output limit" },
        .step_limit => .{ .code = 4, .label = "stopped at the step limit" },
        .repeat_loop => .{ .code = 4, .label = "stopped: the same calls kept repeating" },
        .no_progress => .{ .code = 4, .label = "stopped: tool calls with no progress" },
        .stream_loop => .{ .code = 7, .label = "stopped: the same answer kept repeating" },
        // a distinct code from 4: a coordinator must tell "ran out of time"
        // from "ran out of steps". Not timeout(1)'s 124 — this is a clean
        // stop with a session end row and (if it arrived) a report.
        .timeout => .{ .code = 9, .label = "stopped at the time limit" },
        // SIGTERM asks for the flushed exit — 143, the shell's
        // 128+SIGTERM; Ctrl-C keeps 130
        .cancelled => .{ .code = if (term_seen) 143 else 130, .label = "cancelled" },
        .reported => .{ .code = 0, .label = "finished" },
        .no_report => .{ .code = 5, .label = "ended without a valid report" },
        .empty_reply => .{ .code = 1, .label = "the model returned an empty reply before doing any work" },
        .checks_failed => .{ .code = 6, .label = "a check was broken when the run ended" },
        .context_exhausted => .{ .code = 8, .label = "stopped: the work needs more context than the window holds — split it or narrow it, and redefine the task" },
    };
}

/// "delivered" | "missing" when the run expected a report (a schema was
/// set), null otherwise. Written into the session's `end` event so a
/// coordinator reading only the file knows whether a report arrived.
pub fn reportPresence(eng: *const engine.Engine) ?[]const u8 {
    if (eng.ctx.report == null) return null;
    return if (eng.ctx.reported != null) "delivered" else "missing";
}

/// the end-of-run POST error line. A non-2xx answer stores its status and
/// body head in the client; show them, else the operator sees an opaque
/// "HttpError" with no way to tell a bad request from a rate limit. When no
/// HTTP error was recorded (a transport failure), the bare error name is
/// the only fact there is.
fn postErrorLine(a: std.mem.Allocator, base: []const u8, e: anyerror, http_err: ?client.HttpError) std.mem.Allocator.Error![]u8 {
    if (http_err) |he| {
        return a.print("Error: POST {s}/chat/completions\nCaused by:\n 0: {s}\n", .{ base, try he.message(a) });
    }
    if (e == error.Transport) {
        // A bare `Caused by: Transport` hides that the request sat silent.
        // Name it: a stall (no progress) or a dropped connection after the
        // retries. Exit stays 1 (a failure).
        return a.print(
            "Error: POST {s}/chat/completions\nCaused by:\n 0: Transport — the server stalled (no progress) or the connection dropped; the retries were exhausted. If diagnosis is complete, change approach or narrow the task.\n",
            .{base},
        );
    }
    return a.print("Error: POST {s}/chat/completions\nCaused by:\n 0: {s}\n", .{ base, @errorName(e) });
}

/// Write the failed request and the server's answer beside the session, so
/// the operator can replay a rejected POST (a strict host's 400 names what
/// it disliked; the stored log does not carry the wire body). Best-effort:
/// a write failure is not allowed to mask the original error. The API key
/// is redacted from both sides (it rides a header, but be safe).
/// Point the wire dumper at this run's session dir and key. Called once the
/// exec/repl/acp entry has resolved both; a no-op switch leaves it inert.
fn armDump(a: std.mem.Allocator, sdir: []const u8, key: []const u8) void {
    wire_dump.init(a);
    wire_dump.enabled = g_dump_wire;
    wire_dump.dir = sdir;
    wire_dump.secret = key;
}

fn dumpWireFailure(io: std.Io, dir_path: []const u8, id: []const u8, base: []const u8, req_body: []const u8, http_err: ?client.HttpError, key: []const u8) void {
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const name = std.mem.printSentinel(&dbuf, "wire-fail-{s}.json", .{id}, 0) catch return;
    const d = std.Io.Dir.cwd().openDir(io, dir_path, .{}) catch return;
    defer d.close(io);
    const f = d.createFile(io, name, .{}) catch return;
    defer f.close(io);
    const pa = std.heap.page_allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(pa);
    const masked_req = redactKey(pa, req_body, key) catch req_body;
    buf.print(pa, "{{\"base_url\":\"{s}\",\"status\":{d},\"request\":\"", .{ base, if (http_err) |h| @as(u32, h.status) else 0 }) catch return;
    writeJsonEscaped(&buf, pa, masked_req) catch return;
    buf.appendSlice(pa, "\",\"response\":\"") catch return;
    const resp = if (http_err) |h| h.body else "";
    const masked_resp = redactKey(pa, resp, key) catch resp;
    writeJsonEscaped(&buf, pa, masked_resp) catch return;
    buf.appendSlice(pa, "\"}\n") catch return;
    f.writeStreamingAll(io, buf.items) catch return;
}

fn redactKey(a: std.mem.Allocator, body: []const u8, key: []const u8) ![]const u8 {
    if (key.len == 0) return body;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, body, i, key)) |j| {
        try out.appendSlice(a, body[i..j]);
        try out.appendSlice(a, "REDACTED");
        i = j + key.len;
    }
    try out.appendSlice(a, body[i..]);
    return out.items;
}

fn writeJsonEscaped(buf: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8) !void {
    for (s) |c| switch (c) {
        '"' => try buf.appendSlice(a, "\\\""),
        '\\' => try buf.appendSlice(a, "\\\\"),
        '\n' => try buf.appendSlice(a, "\\n"),
        '\r' => try buf.appendSlice(a, "\\r"),
        '\t' => try buf.appendSlice(a, "\\t"),
        else => if (c < 0x20) {
            try buf.print(a, "\\u{x:0>4}", .{c});
        } else try buf.append(a, c),
    };
}

/// yolo_from — `--yolo` plus the config's own yolo flag.
pub fn yoloFrom(flag: bool, cfg: config.Config) bool {
    return flag or cfg.yolo;
}

/// shellOpenFrom — the effective shell gate mode: the config's `shell` key
/// with the per-run flags already merged into cfg.shell by the flag layer
/// (`--shell-open` / `--shell-gated` replace it).
pub fn shellOpenFrom(cfg: config.Config) bool {
    return cfg.shell == .open;
}

/// The process-wide dumpable-hardening outcome, set once after the key is
/// read (`tools_shell.hardenProcess`). Null until then; a later warning asks
/// whether the /proc/<ppid>/environ route to the key is closed.
var g_dumpable: ?tools_shell.Dumpable = null;

/// hardenOnce — run the dumpable hardening at most once per process, after
/// the key has been resolved. Safe to call from every mode's startup path.
pub fn hardenOnce() tools_shell.Dumpable {
    if (g_dumpable) |d| return d;
    const d = tools_shell.hardenProcess();
    g_dumpable = d;
    return d;
}

/// shellOpenWarning — the one loud line printed when the shell gate is open.
/// `with_key_caveat` adds the key-reachability sentence: the key the agent
/// needs to call the model is reachable from a same-user shell unless the
/// process was hardened (Linux PR_SET_DUMPABLE=0 after the key read); even
/// then the api_key_file path and a best-effort shell key guard remain the
/// operator's boundary, and a gateway is the real fix. The `\n` is part of
/// the returned line.
pub fn shellOpenWarning(with_key_caveat: bool) []const u8 {
    const base = "warning: shell gate OPEN (shell = \"open\") — shell commands and text tools run without policy: unmatched commands, redirects and $() are allowed; explicit deny rules, the api-key-file check, the file-tool gate, MCP and jooksupoiss stay gated.\n";
    if (!with_key_caveat) return base;
    return base ++ "warning: the shell runs as this user: the key is reachable (api_key_file path, best-effort shell guard); PR_SET_DUMPABLE is not active here, so /proc/<ppid>/environ is readable too. The container/gateway is the real boundary.\n";
}

/// The first stderr line of an `exec` run: the policy posture at a glance.
/// The trailing clause is only present when no report schema was given,
/// because a budget stop (exit 4) is silent without one — no report tool, no
/// extra final request, no assistant text. A harness that expects a message
/// on every stop should pass --report-schema.
pub fn execSummary(a: Allocator, yolo: bool, allow_unmatched: bool, n_tool_rules: usize, has_report_schema: bool) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(a, "exec: yolo={s}, unmatched-default={s}, tool-rules={d} (file tools policy-gated){s}\n", .{
        if (yolo) "on" else "off",
        if (yolo and allow_unmatched) "allow" else "deny",
        n_tool_rules,
        if (has_report_schema) "" else ", no report schema: a budget stop (exit 4) is silent",
    });
}

/// Whether the open-mode warning needs the key-reachability sentence: only
/// when a key is present AND the dumpable hardening did not succeed (Linux
/// call failed, or a non-Linux platform where it does not exist).
pub fn openNeedsKeyCaveat(has_key: bool) bool {
    if (!has_key) return false;
    const d = g_dumpable orelse return true;
    return d != .ok;
}

/// checks are exec-only; other modes warn that they are ignored here
/// (the warning is tested verbatim in e2e).
pub fn warnExecOnly(cfg: config.Config) void {
    if (cfg.checks.len > 0) {
        std.debug.print("warning: checks apply to `exec` only; they are ignored here\n", .{});
    }
}

/// resolve_cwd — canonicalize when it works, keep the spelling
/// otherwise (the value only needs to be stable, not canonical).
pub fn resolveCwd(io: std.Io, a: Allocator, p: []const u8) Allocator.Error![]const u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = std.Io.Dir.cwd();
    if (std.fs.path.isAbsolute(p)) {
        if (dir.realPathFile(io, p, &buf)) |n| return a.dupe(u8, buf[0..n]) else |_| {}
        // Could not canonicalize: the run continues, but the symlink-trap
        // boundary is now the lexical path. Make the degraded run VISIBLE.
        std.debug.print("warning: root not canonicalized: {s} (symlink-trap boundary is lexical)\n", .{p});
        return a.dupe(u8, p);
    }
    // relative: canonicalize joins the cwd implicitly via openat:
    const n = dir.realPathFile(io, p, &buf) catch {
        std.debug.print("warning: root not canonicalized: {s} (symlink-trap boundary is lexical)\n", .{p});
        return a.dupe(u8, p);
    };
    return a.dupe(u8, buf[0..n]);
}

/// home_dir — carries HOME as a plain string; config.kabliHome covers the
/// $HOME/.kabli join.
pub fn homeDir() ?[]const u8 {
    return std.posix.getenv("HOME");
}

/// print_endpoint_banner — only an ENV-supplied endpoint echoes;
/// a file-configured one stays silent.
pub fn printEndpointBanner(source: config.EndpointSource, base_url: []const u8, model: []const u8) void {
    if (source == .file) return;
    std.debug.print("endpoint: {s} (KABLI_BASE_URL) · model {s} ({s})\n", .{ base_url, model, "environment" });
}

test {
    _ = system_prompt;
    _ = schema;
    _ = skills;
    _ = wire;
    _ = wire_dump;
    _ = rollout;
    _ = policy;
    _ = config;
    _ = tools;
    _ = tools_shell;
    _ = tools_fs;
    _ = tools_patch;
    _ = @import("test_baredir.zig");
    _ = strings;
    _ = tools_text;
    _ = tools_mcp;
    _ = tools_skills;
    _ = jooksupoiss;
    _ = grep;
    _ = checks;
    _ = client;
    _ = mcp_client;
    _ = @import("proc_claim.zig");
    _ = engine;
    _ = compact;
    _ = agent;
    _ = acp;
    // Pinned so the runner always analyzes them (it only runs tests for
    // analyzed modules). dbg had no product reference at all, so without this
    // its tests never ran; compact_fold/guard/uni are reached today via
    // agent/rollout, but anchoring them stops their tests silently dropping if
    // a refactor ever removes the only importing reference.
    _ = @import("compact_fold.zig");
    _ = @import("guard.zig");
    _ = @import("dbg.zig");
    _ = uni;
}

// M-A tests ----

const testing = std.testing;

/// context_window from the default (not declared): one warning at startup,
/// never per request. A local server that silently truncates the front of
/// the history is the failure shape this guards against. Where the server
/// exposes its true limit, the comparison happens at startup; no
/// OpenAI-compatible endpoint declares one in a standard field, so the
/// default itself is what the warning names.
fn contextWindowWarning(cfg: config.Config) ?[]const u8 {
    if (cfg.context_window != null) return null;
    return std.fmt.comptimePrint("warning: context_window is not set; using the default {d}. Local servers can truncate the front of the history with no visible error — set --context-window (or context_window in the config) to the model's real window.\n", .{config.default_context_window});
}

test "the default context window warns once at startup; a declared one does not" {
    // 3.7: when the limit comes from the default and not from a declaration,
    // the program warns at startup — local servers can truncate the front of
    // the history with no visible error.
    const def = config.Config{};
    try testing.expect(contextWindowWarning(def) != null);
    try testing.expect(std.mem.indexOf(u8, contextWindowWarning(def).?, std.fmt.comptimePrint("{d}", .{config.default_context_window})) != null);
    var declared = config.Config{};
    declared.context_window = 4096;
    try testing.expect(contextWindowWarning(declared) == null);
}

test "post error line carries the http status and body, not a bare name" {
    // a non-2xx answer stores status+body in the client; the end-of-run
    // error must show them, else an operator sees an opaque "HttpError"
    // and cannot tell a 400 from a 429 from a 503.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const line = try postErrorLine(a, "http://x/v1", error.HttpError, .{
        .status = 400,
        .body = "{\"error\":\"maximum context length is 262144 tokens\"}",
    });
    try testing.expect(std.mem.indexOf(u8, line, "HTTP 400") != null);
    try testing.expect(std.mem.indexOf(u8, line, "maximum context length") != null);
    try testing.expect(std.mem.indexOf(u8, line, "Caused by:\n 0: HttpError") == null);
    // no stored http error (e.g. a transport failure): fall back to the name
    const bare = try postErrorLine(a, "http://x/v1", error.Transport, null);
    try testing.expect(std.mem.indexOf(u8, bare, "0: Transport") != null);
    // F3: a stall/transport must be NAMED, not a bare error name
    try testing.expect(std.mem.indexOf(u8, bare, "stalled (no progress)") != null);
}

test "exec_outcome maps every stop to its code and label" {
    // the full contract, one row per Stop variant:
    try testing.expectEqual(@as(i32, 0), execOutcome(.end_turn, false).code);
    try testing.expectEqualStrings("finished", execOutcome(.end_turn, false).label);
    try testing.expectEqual(@as(i32, 3), execOutcome(.max_tokens, false).code);
    try testing.expectEqualStrings("reply cut by the output limit", execOutcome(.max_tokens, false).label);
    try testing.expectEqual(@as(i32, 4), execOutcome(.step_limit, false).code);
    try testing.expectEqualStrings("stopped at the step limit", execOutcome(.step_limit, false).label);
    try testing.expectEqual(@as(i32, 4), execOutcome(.repeat_loop, false).code);
    try testing.expectEqualStrings("stopped: the same calls kept repeating", execOutcome(.repeat_loop, false).label);
    try testing.expectEqual(@as(i32, 4), execOutcome(.no_progress, false).code);
    try testing.expectEqualStrings("stopped: tool calls with no progress", execOutcome(.no_progress, false).label);
    try testing.expectEqual(@as(i32, 7), execOutcome(.stream_loop, false).code);
    try testing.expectEqualStrings("stopped: the same answer kept repeating", execOutcome(.stream_loop, false).label);
    // a time limit is its own code, not the budget family (4) and not
    // timeout(1)'s 124: a coordinator tells "ran out of time" from "ran
    // out of steps"
    try testing.expectEqual(@as(i32, 9), execOutcome(.timeout, false).code);
    try testing.expectEqualStrings("stopped at the time limit", execOutcome(.timeout, false).label);
    try testing.expectEqualStrings("timeout", agent.Stop.timeout.name());
    try testing.expectEqual(@as(i32, 130), execOutcome(.cancelled, false).code);
    try testing.expectEqualStrings("cancelled", execOutcome(.cancelled, false).label);
    // a SIGTERM-cancelled run exits 143, a Ctrl-C stays 130
    try testing.expectEqual(@as(i32, 143), execOutcome(.cancelled, true).code);
    try testing.expectEqualStrings("cancelled", execOutcome(.cancelled, true).label);
    try testing.expectEqual(@as(i32, 0), execOutcome(.reported, false).code);
    try testing.expectEqualStrings("finished", execOutcome(.reported, false).label);
    try testing.expectEqual(@as(i32, 5), execOutcome(.no_report, false).code);
    try testing.expectEqualStrings("ended without a valid report", execOutcome(.no_report, false).label);
    try testing.expectEqual(@as(i32, 6), execOutcome(.checks_failed, false).code);
    try testing.expectEqualStrings("a check was broken when the run ended", execOutcome(.checks_failed, false).label);
    try testing.expectEqual(@as(i32, 8), execOutcome(.context_exhausted, false).code);
    try testing.expectEqualStrings("stopped: the work needs more context than the window holds — split it or narrow it, and redefine the task", execOutcome(.context_exhausted, false).label);
}

test "m9: the first SIGTERM asks for the flushed 143 exit, Ctrl-C does not" {
    g_cancel.store(false, .monotonic);
    g_term_seen.store(false, .monotonic);
    g_signals_seen.store(0, .monotonic);
    onSigterm(std.c.SIG.TERM);
    try testing.expect(g_cancel.load(.monotonic));
    try testing.expect(g_term_seen.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), g_signals_seen.load(.monotonic));
    g_cancel.store(false, .monotonic);
    g_term_seen.store(false, .monotonic);
    g_signals_seen.store(0, .monotonic);
    onSigint(std.c.SIG.INT);
    try testing.expect(g_cancel.load(.monotonic));
    try testing.expect(!g_term_seen.load(.monotonic));
    g_cancel.store(false, .monotonic);
    g_term_seen.store(false, .monotonic);
    g_signals_seen.store(0, .monotonic);
}

test "yolo_from: flag or config" {
    var cfg = config.Config{};
    try testing.expect(!yoloFrom(false, cfg));
    try testing.expect(yoloFrom(true, cfg));
    cfg.yolo = true;
    try testing.expect(yoloFrom(false, cfg));
}

test "envTruthy: only 1/true/yes are true, absent is false" {
    try testing.expect(envTruthy(null) == false);
    try testing.expect(envTruthy("") == false);
    try testing.expect(envTruthy("0") == false);
    try testing.expect(envTruthy("no") == false);
    try testing.expect(envTruthy("TRUE") == false); // case-sensitive
    try testing.expect(envTruthy("1") == true);
    try testing.expect(envTruthy("true") == true);
    try testing.expect(envTruthy("yes") == true);
}

// M-B: the argv parser. The Cli struct mirrors the declared surface; the parser is an explicit loop (R5: iterator chains → loops). ----

pub const Mode = enum { exec, repl, sessions, acp, help };

pub const Cli = struct {
    /// no subcommand word was seen; legal while --print-config/--how-to fire,
    /// otherwise a bail (Error: exit 1, NOT a usage error)
    has_cmd: bool = false,
    // globals (valid at every level)
    config_file: ?[]const u8 = null,
    tools: ?[]const u8 = null,
    tool: []const []const u8 = &.{},
    skill: []const []const u8 = &.{},
    mcp: []const []const u8 = &.{},
    print_config: bool = false,
    how_to: ?[]const u8 = null,
    stacktrace: bool = false,
    dump_wire: bool = false,
    instructions: ?[]const u8 = null,
    report_schema: ?[]const u8 = null,
    check_file: []const []const u8 = &.{},
    session_dir: ?[]const u8 = null,
    model: ?[]const u8 = null,
    base_url: ?[]const u8 = null,
    api_key_env: ?[]const u8 = null,
    api_key_file: ?[]const u8 = null,
    temperature: ?f32 = null,
    context_window: ?u64 = null,
    max_tokens: ?u64 = null,
    max_continuations: ?u64 = null,
    max_steps: ?u64 = null,
    max_run_seconds: ?u64 = null,
    // tuning keys, all reachable from the flag layer (the test
    // every_tuning_key_has_a_flag guards the set):
    shell_bin: ?[]const u8 = null,
    shell_default_timeout_s: ?u64 = null,
    shell_max_timeout_s: ?u64 = null,
    shell_env_passthrough: []const []const u8 = &.{},
    verify_exempt: []const []const u8 = &.{},
    read_max_lines: ?u64 = null,
    grep_max_matches: ?u64 = null,
    grep_max_line_chars: ?u64 = null,
    grep_max_dirs: ?u64 = null,
    grep_max_files: ?u64 = null,
    grep_skip_dirs: []const []const u8 = &.{},
    skill_max_chars: ?u64 = null,
    result_max_chars: ?u64 = null,
    read_max_bytes: ?u64 = null,
    read_max_file_bytes: ?u64 = null,
    shell_inflight_chars: ?u64 = null,
    shell_inflight_keep: ?u64 = null,
    acp_max_frame_bytes: ?u64 = null,
    acp_replay_max_chars: ?u64 = null,
    post_timeout_s: ?u64 = null,
    stall_timeout_s: ?u64 = null,
    post_json_timeout_s: ?u64 = null,
    chat_retries: ?u64 = null,
    chat_retry_budget_s: ?u64 = null,
    retry_backoff_s: ?u64 = null,
    retry_max_wait_s: ?u64 = null,
    compact_pct: ?u64 = null,
    compact_headroom: ?u64 = null,
    compact_floor: ?u64 = null,
    compact_keep_pct: ?u64 = null,
    compact_replay_max_bytes: ?u64 = null,
    compact_soft_pct: ?u64 = null,
    compact_min_fold_pct: ?u64 = null,
    compact_summary_budget_pct: ?u64 = null,
    spill_max_bytes: ?u64 = null,
    prompt_budget_bytes: ?u64 = null,
    repeat_call_limit: ?u64 = null,
    repeat_stop_after: ?u64 = null,
    no_progress_warn_steps: ?u64 = null,
    shell_repeat_limit: ?u64 = null,
    repeat_exec_limit: ?u64 = null,
    verify_fail_warn: ?u64 = null,
    verify_fail_stop: ?u64 = null,
    repeat_run_limit: ?u64 = null,
    stream_loop_run_strikes: ?u64 = null,
    repeat_error_stop: ?u64 = null,
    parallel_max: ?u64 = null,
    parallel_jooksupoiss_max: ?u64 = null,
    session_header: ?bool = null, // tri-state: --session-header/--no-session-header
    session_header_name: ?[]const u8 = null,
    // subcommand:
    mode: Mode = .exec,
    // exec:
    prompt: ?[]const u8 = null,
    prompt_file: ?[]const u8 = null,
    checks_out: ?[]const u8 = null,
    report_out: ?[]const u8 = null,
    yolo: bool = false,
    /// shell gate mode from the flags (null = not set on the command line)
    shell: ?config.ShellMode = null,
    allow_unmatched: bool = false,
    acp_allow_escalation: bool = false,
    cwd: []const u8 = ".",
    // repl:
    resume_id: ?[]const u8 = null,
    // help:
    topic: ?[]const u8 = null,
};

pub const Parse = union(enum) {
    ok: Cli,
    err: []const u8, // fully-rendered usage error text, exit 2
    version,
    help: struct { topic: ?[]const u8 = null, cmd: bool = false },
};

/// The tuning-flag table: CLI spelling (kebab) ↔ Cli field ↔ tuning key ↔
/// kind. Data, so the help renderer and the parser agree by construction.
const TuningFlag = struct {
    cli_name: []const u8,
    tuning_key: []const u8,
    kind: enum { num, text, list, flag },
};
const TUNING_FLAGS = [_]TuningFlag{
    .{ .cli_name = "shell-bin", .tuning_key = "shell_bin", .kind = .text },
    .{ .cli_name = "shell-default-timeout-s", .tuning_key = "shell_default_timeout_s", .kind = .num },
    .{ .cli_name = "shell-max-timeout-s", .tuning_key = "shell_max_timeout_s", .kind = .num },
    .{ .cli_name = "shell-env-passthrough", .tuning_key = "shell_env_passthrough", .kind = .list },
    .{ .cli_name = "read-max-lines", .tuning_key = "read_max_lines", .kind = .num },
    .{ .cli_name = "grep-max-matches", .tuning_key = "grep_max_matches", .kind = .num },
    .{ .cli_name = "grep-max-line-chars", .tuning_key = "grep_max_line_chars", .kind = .num },
    .{ .cli_name = "grep-max-dirs", .tuning_key = "grep_max_dirs", .kind = .num },
    .{ .cli_name = "grep-max-files", .tuning_key = "grep_max_files", .kind = .num },
    .{ .cli_name = "grep-skip-dir", .tuning_key = "grep_skip_dirs", .kind = .list },
    .{ .cli_name = "skill-max-chars", .tuning_key = "skill_max_chars", .kind = .num },
    .{ .cli_name = "result-max-chars", .tuning_key = "result_max_chars", .kind = .num },
    .{ .cli_name = "read-max-bytes", .tuning_key = "read_max_bytes", .kind = .num },
    .{ .cli_name = "read-max-file-bytes", .tuning_key = "read_max_file_bytes", .kind = .num },
    .{ .cli_name = "shell-inflight-chars", .tuning_key = "shell_inflight_chars", .kind = .num },
    .{ .cli_name = "shell-inflight-keep", .tuning_key = "shell_inflight_keep", .kind = .num },
    .{ .cli_name = "acp-max-frame-bytes", .tuning_key = "acp_max_frame_bytes", .kind = .num },
    .{ .cli_name = "acp-replay-max-chars", .tuning_key = "acp_replay_max_chars", .kind = .num },
    .{ .cli_name = "post-timeout-s", .tuning_key = "post_timeout_s", .kind = .num },
    .{ .cli_name = "stall-timeout-s", .tuning_key = "stall_timeout_s", .kind = .num },
    .{ .cli_name = "post-json-timeout-s", .tuning_key = "post_json_timeout_s", .kind = .num },
    .{ .cli_name = "chat-retries", .tuning_key = "chat_retries", .kind = .num },
    .{ .cli_name = "retry-backoff-s", .tuning_key = "retry_backoff_s", .kind = .num },
    .{ .cli_name = "retry-max-wait-s", .tuning_key = "retry_max_wait_s", .kind = .num },
    .{ .cli_name = "chat-retry-budget-s", .tuning_key = "chat_retry_budget_s", .kind = .num },
    .{ .cli_name = "text-repeat-limit", .tuning_key = "text_repeat_limit", .kind = .num },
    .{ .cli_name = "stream-words-n", .tuning_key = "stream_words_n", .kind = .num },
    .{ .cli_name = "stream-span-a", .tuning_key = "stream_span_a", .kind = .num },
    .{ .cli_name = "stream-span-b", .tuning_key = "stream_span_b", .kind = .num },
    .{ .cli_name = "stream-capacity", .tuning_key = "stream_capacity", .kind = .num },
    .{ .cli_name = "stream-sep-run", .tuning_key = "stream_sep_run", .kind = .num },
    .{ .cli_name = "stream-reply-strictness-pct", .tuning_key = "stream_reply_strictness_pct", .kind = .num },
    .{ .cli_name = "compact-pct", .tuning_key = "compact_pct", .kind = .num },
    .{ .cli_name = "compact-headroom", .tuning_key = "compact_headroom", .kind = .num },
    .{ .cli_name = "compact-floor", .tuning_key = "compact_floor", .kind = .num },
    .{ .cli_name = "compact-keep-pct", .tuning_key = "compact_keep_pct", .kind = .num },
    .{ .cli_name = "compact-replay-max-bytes", .tuning_key = "compact_replay_max_bytes", .kind = .num },
    .{ .cli_name = "compact-soft-pct", .tuning_key = "compact_soft_pct", .kind = .num },
    .{ .cli_name = "compact-min-fold-pct", .tuning_key = "compact_min_fold_pct", .kind = .num },
    .{ .cli_name = "compact-summary-budget-pct", .tuning_key = "compact_summary_budget_pct", .kind = .num },
    .{ .cli_name = "spill-max-bytes", .tuning_key = "spill_max_bytes", .kind = .num },
    .{ .cli_name = "prompt-budget-bytes", .tuning_key = "prompt_budget_bytes", .kind = .num },
    .{ .cli_name = "repetition-penalty-milli", .tuning_key = "repetition_penalty_milli", .kind = .num },
    .{ .cli_name = "frequency-penalty-milli", .tuning_key = "frequency_penalty_milli", .kind = .num },
    .{ .cli_name = "presence-penalty-milli", .tuning_key = "presence_penalty_milli", .kind = .num },
    .{ .cli_name = "repeat-call-limit", .tuning_key = "repeat_call_limit", .kind = .num },
    .{ .cli_name = "repeat-stop-after", .tuning_key = "repeat_stop_after", .kind = .num },
    .{ .cli_name = "no-progress-warn-steps", .tuning_key = "no_progress_warn_steps", .kind = .num },
    .{ .cli_name = "shell-repeat-limit", .tuning_key = "shell_repeat_limit", .kind = .num },
    .{ .cli_name = "repeat-exec-limit", .tuning_key = "repeat_exec_limit", .kind = .num },
    .{ .cli_name = "verify-fail-warn", .tuning_key = "verify_fail_warn", .kind = .num },
    .{ .cli_name = "verify-fail-stop", .tuning_key = "verify_fail_stop", .kind = .num },
    .{ .cli_name = "repeat-run-limit", .tuning_key = "repeat_run_limit", .kind = .num },
    .{ .cli_name = "stream-loop-run-strikes", .tuning_key = "stream_loop_run_strikes", .kind = .num },
    .{ .cli_name = "repeat-error-stop", .tuning_key = "repeat_error_stop", .kind = .num },
    .{ .cli_name = "verify-exempt", .tuning_key = "verify_exempt", .kind = .list },
    .{ .cli_name = "step-repeat-limit", .tuning_key = "step_repeat_limit", .kind = .num },
    .{ .cli_name = "step-repeat-jaccard-pct", .tuning_key = "step_repeat_jaccard_pct", .kind = .num },
    .{ .cli_name = "step-repeat-cycle-len", .tuning_key = "step_repeat_cycle_len", .kind = .num },
    .{ .cli_name = "step-repeat-cycles", .tuning_key = "step_repeat_cycles", .kind = .num },
    .{ .cli_name = "step-repeat-error-steps", .tuning_key = "step_repeat_error_steps", .kind = .num },
    .{ .cli_name = "session-header", .tuning_key = "session_header", .kind = .flag },
    .{ .cli_name = "no-session-header", .tuning_key = "session_header", .kind = .flag },
    .{ .cli_name = "session-header-name", .tuning_key = "session_header_name", .kind = .text },
    .{ .cli_name = "await-reply-s", .tuning_key = "await_reply_s", .kind = .num },
    .{ .cli_name = "parallel-max", .tuning_key = "parallel_max", .kind = .num },
    .{ .cli_name = "parallel-jooksupoiss-max", .tuning_key = "parallel_jooksupoiss_max", .kind = .num },
};

fn setGlobalNum(cli: *Cli, key: []const u8, v: u64) void {
    if (std.mem.eql(u8, key, "context_window")) cli.context_window = v else if (std.mem.eql(u8, key, "max_tokens")) cli.max_tokens = v else if (std.mem.eql(u8, key, "max_continuations")) cli.max_continuations = v else if (std.mem.eql(u8, key, "max_steps")) cli.max_steps = v else if (std.mem.eql(u8, key, "max_run_seconds")) cli.max_run_seconds = v;
}
fn setTunedNum(cli: *Cli, key: []const u8, v: u64) void {
    if (std.mem.eql(u8, key, "shell_default_timeout_s")) cli.shell_default_timeout_s = v else if (std.mem.eql(u8, key, "shell_max_timeout_s")) cli.shell_max_timeout_s = v else if (std.mem.eql(u8, key, "read_max_lines")) cli.read_max_lines = v else if (std.mem.eql(u8, key, "grep_max_matches")) cli.grep_max_matches = v else if (std.mem.eql(u8, key, "grep_max_line_chars")) cli.grep_max_line_chars = v else if (std.mem.eql(u8, key, "grep_max_dirs")) cli.grep_max_dirs = v else if (std.mem.eql(u8, key, "grep_max_files")) cli.grep_max_files = v else if (std.mem.eql(u8, key, "skill_max_chars")) cli.skill_max_chars = v else if (std.mem.eql(u8, key, "result_max_chars")) cli.result_max_chars = v else if (std.mem.eql(u8, key, "read_max_bytes")) cli.read_max_bytes = v else if (std.mem.eql(u8, key, "read_max_file_bytes")) cli.read_max_file_bytes = v else if (std.mem.eql(u8, key, "shell_inflight_chars")) cli.shell_inflight_chars = v else if (std.mem.eql(u8, key, "shell_inflight_keep")) cli.shell_inflight_keep = v else if (std.mem.eql(u8, key, "acp_max_frame_bytes")) cli.acp_max_frame_bytes = v else if (std.mem.eql(u8, key, "acp_replay_max_chars")) cli.acp_replay_max_chars = v else if (std.mem.eql(u8, key, "post_timeout_s")) cli.post_timeout_s = v else if (std.mem.eql(u8, key, "stall_timeout_s")) cli.stall_timeout_s = v else if (std.mem.eql(u8, key, "post_json_timeout_s")) cli.post_json_timeout_s = v else if (std.mem.eql(u8, key, "chat_retries")) cli.chat_retries = v else if (std.mem.eql(u8, key, "chat_retry_budget_s")) cli.chat_retry_budget_s = v else if (std.mem.eql(u8, key, "retry_backoff_s")) cli.retry_backoff_s = v else if (std.mem.eql(u8, key, "retry_max_wait_s")) cli.retry_max_wait_s = v else if (std.mem.eql(u8, key, "compact_pct")) cli.compact_pct = v else if (std.mem.eql(u8, key, "compact_headroom")) cli.compact_headroom = v else if (std.mem.eql(u8, key, "compact_floor")) cli.compact_floor = v else if (std.mem.eql(u8, key, "compact_keep_pct")) cli.compact_keep_pct = v else if (std.mem.eql(u8, key, "compact_replay_max_bytes")) cli.compact_replay_max_bytes = v else if (std.mem.eql(u8, key, "compact_soft_pct")) cli.compact_soft_pct = v else if (std.mem.eql(u8, key, "compact_min_fold_pct")) cli.compact_min_fold_pct = v else if (std.mem.eql(u8, key, "compact_summary_budget_pct")) cli.compact_summary_budget_pct = v else if (std.mem.eql(u8, key, "spill_max_bytes")) cli.spill_max_bytes = v else if (std.mem.eql(u8, key, "prompt_budget_bytes")) cli.prompt_budget_bytes = v else if (std.mem.eql(u8, key, "repeat_call_limit")) cli.repeat_call_limit = v else if (std.mem.eql(u8, key, "repeat_stop_after")) cli.repeat_stop_after = v else if (std.mem.eql(u8, key, "no_progress_warn_steps")) cli.no_progress_warn_steps = v else if (std.mem.eql(u8, key, "shell_repeat_limit")) cli.shell_repeat_limit = v else if (std.mem.eql(u8, key, "repeat_exec_limit")) cli.repeat_exec_limit = v else if (std.mem.eql(u8, key, "verify_fail_warn")) cli.verify_fail_warn = v else if (std.mem.eql(u8, key, "verify_fail_stop")) cli.verify_fail_stop = v else if (std.mem.eql(u8, key, "repeat_error_stop")) cli.repeat_error_stop = v else if (std.mem.eql(u8, key, "repeat_run_limit")) cli.repeat_run_limit = v else if (std.mem.eql(u8, key, "stream_loop_run_strikes")) cli.stream_loop_run_strikes = v else if (std.mem.eql(u8, key, "parallel_max")) cli.parallel_max = v else if (std.mem.eql(u8, key, "parallel_jooksupoiss_max")) cli.parallel_jooksupoiss_max = v;
}
fn setTunedText(cli: *Cli, key: []const u8, v: []const u8) void {
    if (std.mem.eql(u8, key, "shell_bin")) cli.shell_bin = v else if (std.mem.eql(u8, key, "session_header_name")) cli.session_header_name = v;
}

const USAGE = "usage: kabli [--config F] [--tools L] [--tool F]... [--skill F]... [--mcp N]... [--print-config] [--how-to PROBE] [--stacktrace] [--dump-wire] [--instructions F] [--report-schema F] [--check-file F]... [--session-dir D] [--model M] [--base-url U] [--api-key-env N] [--api-key-file F] [--temperature T] [--context-window N] [--max-tokens N] [--max-continuations N] [--max-steps N] [--max-run-seconds N] [--shell-open|--shell-gated] [tuning flags] <exec|repl|sessions|acp|help>...";

fn parseU64(s: []const u8) ?u64 {
    const t = std.mem.trim(u8, s, " \t");
    return std.fmt.parseInt(u64, t, 10) catch null;
}
fn parseF32(s: []const u8) ?f32 {
    const t = std.mem.trim(u8, s, " \t");
    return std.fmt.parseFloat(f32, t) catch null;
}

/// Parse argv. Unknown or valueless options are exit-2
/// style errors with the usage line, byte-exact. The subcommand picks
/// the mode; exec carries the positional PROMPT.
pub fn parseArgs(a: Allocator, argv: []const []const u8) Allocator.Error!Parse {
    // automatic --help / --version, before anything is validated: a
    // broken or missing config must never block the operator from reading help
    {
        var help_pos: ?usize = null;
        for (argv, 0..) |tok, k| {
            if (std.mem.eql(u8, tok, "--version") or std.mem.eql(u8, tok, "-V")) return .version;
            if (std.mem.eql(u8, tok, "--help") or std.mem.eql(u8, tok, "-h")) help_pos = k;
        }
        if (help_pos) |hp| {
            // only a command word BEFORE the flag takes over the help context
            var topic: ?[]const u8 = null;
            for (argv[0..hp]) |t2| {
                if (std.mem.eql(u8, t2, "exec") or std.mem.eql(u8, t2, "repl") or
                    std.mem.eql(u8, t2, "sessions") or std.mem.eql(u8, t2, "acp"))
                {
                    topic = t2;
                    break;
                }
            }
            return .{ .help = .{ .topic = topic, .cmd = false } };
        }
        // `kabli help …` is a command, handled by the mode dispatch below
    }
    var cli = Cli{};
    var tool_list: std.ArrayList([]const u8) = .empty;
    var skill_list: std.ArrayList([]const u8) = .empty;
    var mcp_list: std.ArrayList([]const u8) = .empty;
    var check_list: std.ArrayList([]const u8) = .empty;
    var sep_list: std.ArrayList([]const u8) = .empty;
    var exempt_list: std.ArrayList([]const u8) = .empty;
    var skip_list: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    var sub_seen = false;
    var sub_name: ?[]const u8 = null;
    var seen_frags: std.ArrayList([]const u8) = .empty;
    var occ_list: std.ArrayList([]const u8) = .empty;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (!std.mem.startsWith(u8, arg, "--")) {
            if (!sub_seen) {
                if (std.mem.eql(u8, arg, "exec")) {
                    cli.mode = .exec;
                    sub_seen = true;
                    sub_name = "exec";
                } else if (std.mem.eql(u8, arg, "repl")) {
                    cli.mode = .repl;
                    sub_seen = true;
                    sub_name = "repl";
                } else if (std.mem.eql(u8, arg, "sessions")) {
                    cli.mode = .sessions;
                    sub_seen = true;
                    sub_name = "sessions";
                } else if (std.mem.eql(u8, arg, "acp")) {
                    cli.mode = .acp;
                    sub_seen = true;
                    sub_name = "acp";
                } else if (std.mem.eql(u8, arg, "help")) {
                    cli.mode = .help;
                    sub_seen = true;
                    sub_name = "help";
                } else return .{ .err = try help_text.unrecognizedSub(a, arg) };
                continue;
            }
            if (cli.mode == .exec) {
                if (cli.prompt != null) return .{ .err = try help_text.unexpectedArg(a, arg, try help_text.basicUsageIn(a, sub_name)) };
                cli.prompt = arg;
                continue;
            }
            if (cli.mode == .help) {
                if (cli.topic != null) return .{ .err = try help_text.unexpectedArg(a, arg, try help_text.basicUsageIn(a, sub_name)) };
                cli.topic = arg;
                continue;
            }
            return .{ .err = try help_text.unexpectedArg(a, arg, try help_text.basicUsageIn(a, if (sub_seen) sub_name else null)) };
        }
        var name = arg[2..];
        var ival: ?[]const u8 = null;
        // a following token starting with `--` is a flag, not a value —
        // VALUED flags then fail with the missing-value error immediately
        // (bool flags take nothing and parse on)
        const takes_value = help_text.flagTakesValue(name);
        if (takes_value and std.mem.indexOfScalar(u8, name, '=') == null and i + 1 < argv.len and
            std.mem.startsWith(u8, argv[i + 1], "--") and argv[i + 1].len > 2)
        {
            return .{ .err = try help_text.missingValue(a, .{ .name = name, .usage = arg, .meta = try help_text.metaOf(a, name) }) };
        }
        if (std.mem.indexOfScalar(u8, name, '=')) |e| {
            ival = name[e + 1 ..];
            name = name[0..e];
        }
        // sub-only flags must follow their subcommand (declaration placement)
        {
            const sub_only = [_][]const u8{ "yolo", "shell-open", "shell-gated", "cwd", "allow-unmatched", "prompt-file", "report-out", "checks-out", "resume", "acp-allow-escalation" };
            for (sub_only) |so| {
                if (std.mem.eql(u8, name, so)) {
                    if (!sub_seen or !help_text.subFlagOk(sub_name orelse "", name)) {
                        return .{ .err = try help_text.unexpectedIn(a, arg, if (sub_seen) sub_name else null, seen_frags.items) };
                    }
                }
            }
        }
        // the eight compact tuning knobs and the session-header pair are
        // top-level-only (declaration placement): every subcommand rejects them
        // with the sub context usage (a similar-arg tip rides along when
        // one exists — the renderer decides).
        if (sub_seen and (std.mem.startsWith(u8, name, "compact-") or
            std.mem.eql(u8, name, "no-session-header") or std.mem.eql(u8, name, "session-header")))
        {
            return .{ .err = try help_text.unexpectedIn(a, arg, sub_name, seen_frags.items) };
        }
        // global strings/bools first — a plain table would be a 60-branch
        // switch; the tuning flags come from TUNING_FLAGS at the end:
        if (std.mem.eql(u8, name, "config")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "config") };
                ival = argv[i];
            }
            cli.config_file = ival.?;
        } else if (std.mem.eql(u8, name, "tools")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "tools") };
                ival = argv[i];
            }
            cli.tools = ival.?;
        } else if (std.mem.eql(u8, name, "tool")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "tool") };
                ival = argv[i];
            }
            try tool_list.append(a, ival.?);
        } else if (std.mem.eql(u8, name, "skill")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "skill") };
                ival = argv[i];
            }
            try skill_list.append(a, ival.?);
        } else if (std.mem.eql(u8, name, "mcp")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "mcp") };
                ival = argv[i];
            }
            try mcp_list.append(a, ival.?);
        } else if (std.mem.eql(u8, name, "check-file")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "check-file") };
                ival = argv[i];
            }
            try check_list.append(a, ival.?);
        } else if (std.mem.eql(u8, name, "print-config")) {
            cli.print_config = true;
        } else if (std.mem.eql(u8, name, "stacktrace")) {
            cli.stacktrace = true;
        } else if (std.mem.eql(u8, name, "dump-wire")) {
            cli.dump_wire = true;
        } else if (std.mem.eql(u8, name, "how-to")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "how-to") };
                ival = argv[i];
            }
            cli.how_to = ival.?;
        } else if (std.mem.eql(u8, name, "instructions")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "instructions") };
                ival = argv[i];
            }
            cli.instructions = ival.?;
        } else if (std.mem.eql(u8, name, "report-schema")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "report-schema") };
                ival = argv[i];
            }
            cli.report_schema = ival.?;
        } else if (std.mem.eql(u8, name, "session-dir")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "session-dir") };
                ival = argv[i];
            }
            cli.session_dir = ival.?;
        } else if (std.mem.eql(u8, name, "model")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "model") };
                ival = argv[i];
            }
            cli.model = ival.?;
        } else if (std.mem.eql(u8, name, "base-url")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "base-url") };
                ival = argv[i];
            }
            cli.base_url = ival.?;
        } else if (std.mem.eql(u8, name, "api-key-env")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "api-key-env") };
                ival = argv[i];
            }
            cli.api_key_env = ival.?;
        } else if (std.mem.eql(u8, name, "api-key-file")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "api-key-file") };
                ival = argv[i];
            }
            cli.api_key_file = ival.?;
        } else if (std.mem.eql(u8, name, "temperature")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "temperature") };
                ival = argv[i];
            }
            cli.temperature = parseF32(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--temperature'", .{ival.?}) };
        } else if (std.mem.eql(u8, name, "context-window")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "context-window") };
                ival = argv[i];
            }
            cli.context_window = parseU64(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--context-window'", .{ival.?}) };
        } else if (std.mem.eql(u8, name, "max-tokens")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "max-tokens") };
                ival = argv[i];
            }
            cli.max_tokens = parseU64(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--max-tokens'", .{ival.?}) };
        } else if (std.mem.eql(u8, name, "max-continuations")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "max-continuations") };
                ival = argv[i];
            }
            cli.max_continuations = parseU64(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--max-continuations'", .{ival.?}) };
        } else if (std.mem.eql(u8, name, "max-steps")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "max-steps") };
                ival = argv[i];
            }
            cli.max_steps = parseU64(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--max-steps'", .{ival.?}) };
        } else if (std.mem.eql(u8, name, "max-run-seconds")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "max-run-seconds") };
                ival = argv[i];
            }
            cli.max_run_seconds = parseU64(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--max-run-seconds'", .{ival.?}) };
        } else if (std.mem.eql(u8, name, "yolo")) {
            cli.yolo = true;
        } else if (std.mem.eql(u8, name, "shell-open")) {
            cli.shell = .open;
        } else if (std.mem.eql(u8, name, "shell-gated")) {
            cli.shell = .gated;
        } else if (std.mem.eql(u8, name, "acp-allow-escalation")) {
            cli.acp_allow_escalation = true;
        } else if (std.mem.eql(u8, name, "allow-unmatched")) {
            cli.allow_unmatched = true;
        } else if (std.mem.eql(u8, name, "cwd")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "cwd") };
                ival = argv[i];
            }
            cli.cwd = ival.?;
        } else if (std.mem.eql(u8, name, "resume")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "resume") };
                ival = argv[i];
            }
            cli.resume_id = ival.?;
        } else if (std.mem.eql(u8, name, "prompt-file")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "prompt-file") };
                ival = argv[i];
            }
            cli.prompt_file = ival.?;
        } else if (std.mem.eql(u8, name, "checks-out")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "checks-out") };
                ival = argv[i];
            }
            cli.checks_out = ival.?;
        } else if (std.mem.eql(u8, name, "report-out")) {
            if (ival == null) {
                i += 1;
                if (i >= argv.len) return .{ .err = try opt_needs(a, "report-out") };
                ival = argv[i];
            }
            cli.report_out = ival.?;
        } else if (std.mem.eql(u8, name, "session-header")) {
            cli.session_header = true;
        } else if (std.mem.eql(u8, name, "no-session-header")) {
            cli.session_header = false;
        } else if (std.mem.eql(u8, name, "help") or std.mem.eql(u8, name, "h")) {
            return .{ .help = .{} };
        } else blk: {
            var found = false;
            for (TUNING_FLAGS) |tf| {
                if (std.mem.eql(u8, tf.cli_name, name)) {
                    found = true;
                    switch (tf.kind) {
                        .num => {
                            if (ival == null) {
                                i += 1;
                                if (i >= argv.len) return .{ .err = try opt_needs(a, name) };
                                ival = argv[i];
                            }
                            const v = parseU64(ival.?) orelse return .{ .err = try a.print("invalid value '{s}' for '--{s}'", .{ ival.?, name }) };
                            setTunedNum(&cli, tf.tuning_key, v);
                        },
                        .text => {
                            if (ival == null) {
                                i += 1;
                                if (i >= argv.len) return .{ .err = try opt_needs(a, name) };
                                ival = argv[i];
                            }
                            setTunedText(&cli, tf.tuning_key, ival.?);
                        },
                        .list => {
                            if (ival == null) {
                                i += 1;
                                if (i >= argv.len) return .{ .err = try opt_needs(a, name) };
                                ival = argv[i];
                            }
                            if (std.mem.eql(u8, tf.tuning_key, "shell_env_passthrough")) {
                                try sep_list.append(a, ival.?);
                                cli.shell_env_passthrough = sep_list.items;
                            } else if (std.mem.eql(u8, tf.tuning_key, "verify_exempt")) {
                                try exempt_list.append(a, ival.?);
                                cli.verify_exempt = exempt_list.items;
                            } else {
                                try skip_list.append(a, ival.?);
                                cli.grep_skip_dirs = skip_list.items;
                            }
                        },
                        .flag => {},
                    }
                    break :blk;
                }
            }
            if (!found) return .{ .err = try help_text.unexpectedIn(a, arg, if (sub_seen) sub_name else null, seen_frags.items) };
            _ = &found;
        }
        // usage-fragment tracking for context-aware error renderings
        {
            var known_flag = false;
            for (help_text.FLAGS) |f| {
                if (std.mem.eql(u8, f.name, name)) known_flag = true;
            }
            const SUB_ONLY = [_][]const u8{ "yolo", "shell-open", "shell-gated", "cwd", "allow-unmatched", "prompt-file", "report-out", "checks-out", "resume" };
            for (SUB_ONLY) |so| {
                if (std.mem.eql(u8, so, name) and sub_seen and sub_name != null and help_text.subFlagOk(sub_name.?, name)) known_flag = true;
            }
            if (known_flag and sub_seen) try seen_frags.append(a, try help_text.fragment(a, name));
        }
        // occ drives both dup validation and exec's seen-flag usage rendering
        var occ_known = false;
        for (help_text.FLAGS) |f0| {
            if (std.mem.eql(u8, f0.name, name)) occ_known = true;
        }
        const SUB_ONLY3 = [_][]const u8{ "yolo", "shell-open", "shell-gated", "cwd", "allow-unmatched", "prompt-file", "report-out", "checks-out", "resume" };
        for (SUB_ONLY3) |so3| {
            if (std.mem.eql(u8, so3, name)) occ_known = true;
        }
        if (occ_known) try occ_list.append(a, name);
    }
    // validation pass: the first flag used twice (by occurrence order)
    // errors AFTER the whole command parsed — parse errors win first.
    {
        var counts = std.StringHashMap(u8).init(a);
        for (occ_list.items) |nm| {
            if (!help_text.dupTracked(nm)) continue; // tool/skill/mcp repeatable
            const gop = try counts.getOrPut(nm);
            if (!gop.found_existing) {
                gop.value_ptr.* = 1; // getOrPut leaves the slot uninitialized
            } else {
                gop.value_ptr.* += 1;
                if (gop.value_ptr.* == 2) return .{ .err = try help_text.dupArgError(a, nm, sub_name) };
            }
        }
    }
    // exec's arg relations: PROMPT required unless
    // prompt-file; --prompt-file conflicts with [PROMPT]; --allow-unmatched
    // requires --yolo. Order: conflicts first, then required. The action
    // flags (--print-config/--how-to) short-circuit: they fire without
    // the required-arg validation (kabli --how-to shell must run).
    if (cli.mode == .exec and !cli.print_config and sub_seen) {
        var seen_exec: std.ArrayList([]const u8) = .empty;
        var seen_once: std.ArrayList([]const u8) = .empty;
        for (occ_list.items) |nm| {
            var duped = false;
            for (seen_once.items) |so4| {
                if (std.mem.eql(u8, so4, nm)) duped = true;
            }
            if (duped) continue;
            seen_once.append(a, nm) catch {};
            if (help_text.subFlagOk("exec", nm)) {
                seen_exec.append(a, try help_text.fragment(a, nm)) catch {};
            } else if (std.mem.eql(u8, nm, "yolo")) {
                seen_exec.append(a, "--yolo") catch {};
            } else if (execGlobalFlag(nm) or std.mem.eql(u8, nm, "how-to")) {
                seen_exec.append(a, try help_text.fragment(a, nm)) catch {};
            }
        }
        if (cli.prompt != null and cli.prompt_file != null) {
            var chain2: std.ArrayList([]const u8) = .empty;
            if (cli.allow_unmatched) try chain2.append(a, "--yolo");
            for (seen_exec.items) |f| {
                if (cli.allow_unmatched and std.mem.eql(u8, f, "--yolo")) continue;
                chain2.append(a, f) catch {};
            }
            return .{ .err = try help_text.conflictArg(a, "exec", "--prompt-file <PROMPT_FILE>", chain2.items) };
        }
        if (cli.allow_unmatched and !cli.yolo) {
            const prompt_missing = cli.prompt == null and cli.prompt_file == null;
            _ = prompt_missing;
            // yolo (the required chain) + seen flags, then <PROMPT>; when
            // prompt is also missing both lines list together
            var missing: std.ArrayList([]const u8) = .empty;
            try missing.append(a, "--yolo");
            if (cli.prompt == null and cli.prompt_file == null) try missing.append(a, "<PROMPT>");
            var chain: std.ArrayList([]const u8) = .empty;
            try chain.append(a, "--yolo");
            var skip_first = true; // the required --yolo is not duplicated
            for (seen_exec.items) |f| {
                if (skip_first and std.mem.eql(u8, f, "--yolo")) {
                    skip_first = false;
                    continue;
                }
                chain.append(a, f) catch {};
            }
            return .{ .err = try help_text.requiredArgs(a, "exec", missing.items, chain.items, cli.prompt_file != null) };
        }
        if (cli.prompt == null and cli.prompt_file == null) {
            return .{ .err = try help_text.requiredArgs(a, "exec", &.{"<PROMPT>"}, seen_exec.items, false) };
        }
    }
    cli.has_cmd = sub_seen;
    cli.tool = tool_list.items;
    cli.skill = skill_list.items;
    cli.mcp = mcp_list.items;
    cli.check_file = check_list.items;
    return .{ .ok = cli };
}

fn opt_needs(a: Allocator, name: []const u8) Allocator.Error![]const u8 {
    for (help_text.FLAGS) |f| {
        if (std.mem.eql(u8, f.name, name)) return help_text.missingValue(a, f);
    }
    const upper = std.ascii.allocUpperString(a, name) catch return "";
    const dash_name = a.print("-{s}", .{name}) catch return "";
    return help_text.missingValue(a, .{ .name = name, .usage = dash_name, .meta = upper });
}

/// apply_flag_overrides — the flag layer. Absent flags are
/// skipped (a written None would relabel a file value as `flag`).
pub fn applyFlagOverrides(a: Allocator, cfg: *config.Config, cli: Cli) Allocator.Error!void {
    const set = struct {
        fn s(arena: Allocator, c: *config.Config, key: []const u8, v: []const u8) !void {
            if (std.mem.eql(u8, key, "model")) c.model = v else if (std.mem.eql(u8, key, "base_url")) c.base_url = v else if (std.mem.eql(u8, key, "api_key_env")) c.api_key_env = v else if (std.mem.eql(u8, key, "api_key_file")) c.api_key_file = v else if (std.mem.eql(u8, key, "session_dir")) c.session_dir = v else if (std.mem.eql(u8, key, "instructions")) c.instructions = v else if (std.mem.eql(u8, key, "report_schema")) c.report_schema = v;
            try c.sources.setFlag(arena, key);
        }
    }.s;
    if (cli.model) |v| try set(a, cfg, "model", v);
    if (cli.base_url) |v| try set(a, cfg, "base_url", v);
    if (cli.api_key_env) |v| try set(a, cfg, "api_key_env", v);
    if (cli.api_key_file) |v| try set(a, cfg, "api_key_file", v);
    if (cli.temperature) |v| {
        cfg.temperature = v;
        try cfg.sources.setFlag(a, "temperature");
    }
    const nums = [_]struct { key: []const u8, v: ?u64 }{
        .{ .key = "context_window", .v = cli.context_window },
        .{ .key = "max_tokens", .v = cli.max_tokens },
        .{ .key = "max_continuations", .v = cli.max_continuations },
        .{ .key = "max_steps", .v = cli.max_steps },
        .{ .key = "max_run_seconds", .v = cli.max_run_seconds },
    };
    for (nums) |n| {
        if (n.v) |v| {
            if (std.mem.eql(u8, n.key, "context_window")) cfg.context_window = v else if (std.mem.eql(u8, n.key, "max_tokens")) cfg.max_tokens = v else if (std.mem.eql(u8, n.key, "max_continuations")) cfg.max_continuations = v else if (std.mem.eql(u8, n.key, "max_steps")) cfg.max_steps = v else if (std.mem.eql(u8, n.key, "max_run_seconds")) cfg.max_run_seconds = v;
            try cfg.sources.setFlag(a, n.key);
        }
    }
    if (cli.session_dir) |v| try set(a, cfg, "session_dir", v);
    if (cli.instructions) |v| try set(a, cfg, "instructions", v);
    if (cli.report_schema) |v| try set(a, cfg, "report_schema", v);
    // Capability knobs UNION (naming a skill on the flag line adds, never
    // discards the file's list); --tools NARROWS (replace, split on comma).
    cfg.tool_paths = try concat(a, cfg.tool_paths, cli.tool);
    cfg.skill_paths = try concat(a, cfg.skill_paths, cli.skill);
    cfg.mcp_servers = try concat(a, cfg.mcp_servers, cli.mcp);
    if (cli.tools) |s| {
        var list: std.ArrayList([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, s, ',');
        while (it.next()) |t| {
            const trimmed = std.mem.trim(u8, t, " \t");
            if (trimmed.len != 0) try list.append(a, trimmed);
        }
        cfg.tools = try list.toOwnedSlice(a);
        try cfg.sources.setFlag(a, "tools");
    }
    if (cli.shell) |sh| {
        cfg.shell = sh;
        try cfg.sources.setFlag(a, "shell");
    }
    // yolo is per-subcommand: merged via yolo_from at the mode, not here.
    try applyTuningFlags(a, cfg, cli);
}

fn concat(a: Allocator, x: []const []const u8, y: []const []const u8) Allocator.Error![]const []const u8 {
    if (y.len == 0) return x;
    if (x.len == 0) return y;
    const out = try a.alloc([]const u8, x.len + y.len);
    @memcpy(out[0..x.len], x);
    @memcpy(out[x.len..], y);
    return out;
}

/// apply_tuning_flags — every [tuning] key from the flag layer;
/// a flag REPLACES (never unions). Absent flags leave lower provenance intact.
fn applyTuningFlags(a: Allocator, cfg: *config.Config, cli: Cli) Allocator.Error!void {
    for (TUNING_FLAGS) |tf| {
        if (std.mem.eql(u8, tf.cli_name, "no-session-header")) continue; // folded into the tri-state below
        switch (tf.kind) {
            .num => if (getCliNum(cli, tf.tuning_key)) |v| {
                config.setTuningNum(&cfg.tuning, tf.tuning_key, v);
                try cfg.sources.setTuningFlag(a, tf.tuning_key);
            },
            .text => if (getCliText(cli, tf.tuning_key)) |v| {
                config.setTuningStr(&cfg.tuning, tf.tuning_key, v);
                try cfg.sources.setTuningFlag(a, tf.tuning_key);
            },
            .list => {
                const l = getCliList(cli, tf.tuning_key);
                if (l.len != 0) {
                    config.setTuningList(&cfg.tuning, tf.tuning_key, l);
                    try cfg.sources.setTuningFlag(a, tf.tuning_key);
                }
            },
            .flag => {
                // tri-state resolved by the parser into cli.session_header
                if (std.mem.eql(u8, tf.cli_name, "session-header")) {
                    if (cli.session_header) |b| {
                        config.setTuningBool(&cfg.tuning, "session_header", b);
                        try cfg.sources.setTuningFlag(a, "session_header");
                    }
                }
            },
        }
    }
}

fn getCliNum(cli: Cli, key: []const u8) ?u64 {
    if (std.mem.eql(u8, key, "shell_default_timeout_s")) return cli.shell_default_timeout_s;
    if (std.mem.eql(u8, key, "shell_max_timeout_s")) return cli.shell_max_timeout_s;
    if (std.mem.eql(u8, key, "read_max_lines")) return cli.read_max_lines;
    if (std.mem.eql(u8, key, "grep_max_matches")) return cli.grep_max_matches;
    if (std.mem.eql(u8, key, "grep_max_line_chars")) return cli.grep_max_line_chars;
    if (std.mem.eql(u8, key, "grep_max_dirs")) return cli.grep_max_dirs;
    if (std.mem.eql(u8, key, "grep_max_files")) return cli.grep_max_files;
    if (std.mem.eql(u8, key, "skill_max_chars")) return cli.skill_max_chars;
    if (std.mem.eql(u8, key, "result_max_chars")) return cli.result_max_chars;
    if (std.mem.eql(u8, key, "read_max_bytes")) return cli.read_max_bytes;
    if (std.mem.eql(u8, key, "read_max_file_bytes")) return cli.read_max_file_bytes;
    if (std.mem.eql(u8, key, "shell_inflight_chars")) return cli.shell_inflight_chars;
    if (std.mem.eql(u8, key, "shell_inflight_keep")) return cli.shell_inflight_keep;
    if (std.mem.eql(u8, key, "acp_max_frame_bytes")) return cli.acp_max_frame_bytes;
    if (std.mem.eql(u8, key, "acp_replay_max_chars")) return cli.acp_replay_max_chars;
    if (std.mem.eql(u8, key, "post_timeout_s")) return cli.post_timeout_s;
    if (std.mem.eql(u8, key, "stall_timeout_s")) return cli.stall_timeout_s;
    if (std.mem.eql(u8, key, "post_json_timeout_s")) return cli.post_json_timeout_s;
    if (std.mem.eql(u8, key, "chat_retries")) return cli.chat_retries;
    if (std.mem.eql(u8, key, "chat_retry_budget_s")) return cli.chat_retry_budget_s;
    if (std.mem.eql(u8, key, "retry_backoff_s")) return cli.retry_backoff_s;
    if (std.mem.eql(u8, key, "retry_max_wait_s")) return cli.retry_max_wait_s;
    if (std.mem.eql(u8, key, "compact_pct")) return cli.compact_pct;
    if (std.mem.eql(u8, key, "compact_headroom")) return cli.compact_headroom;
    if (std.mem.eql(u8, key, "compact_floor")) return cli.compact_floor;
    if (std.mem.eql(u8, key, "compact_keep_pct")) return cli.compact_keep_pct;
    if (std.mem.eql(u8, key, "compact_replay_max_bytes")) return cli.compact_replay_max_bytes;
    if (std.mem.eql(u8, key, "compact_soft_pct")) return cli.compact_soft_pct;
    if (std.mem.eql(u8, key, "compact_min_fold_pct")) return cli.compact_min_fold_pct;
    if (std.mem.eql(u8, key, "compact_summary_budget_pct")) return cli.compact_summary_budget_pct;
    if (std.mem.eql(u8, key, "spill_max_bytes")) return cli.spill_max_bytes;
    if (std.mem.eql(u8, key, "prompt_budget_bytes")) return cli.prompt_budget_bytes;
    if (std.mem.eql(u8, key, "repeat_call_limit")) return cli.repeat_call_limit;
    if (std.mem.eql(u8, key, "repeat_stop_after")) return cli.repeat_stop_after;
    if (std.mem.eql(u8, key, "no_progress_warn_steps")) return cli.no_progress_warn_steps;
    if (std.mem.eql(u8, key, "shell_repeat_limit")) return cli.shell_repeat_limit;
    if (std.mem.eql(u8, key, "repeat_exec_limit")) return cli.repeat_exec_limit;
    if (std.mem.eql(u8, key, "verify_fail_warn")) return cli.verify_fail_warn;
    if (std.mem.eql(u8, key, "verify_fail_stop")) return cli.verify_fail_stop;
    if (std.mem.eql(u8, key, "repeat_run_limit")) return cli.repeat_run_limit;
    if (std.mem.eql(u8, key, "stream_loop_run_strikes")) return cli.stream_loop_run_strikes;
    if (std.mem.eql(u8, key, "repeat_error_stop")) return cli.repeat_error_stop;
    if (std.mem.eql(u8, key, "parallel_max")) return cli.parallel_max;
    if (std.mem.eql(u8, key, "parallel_jooksupoiss_max")) return cli.parallel_jooksupoiss_max;
    return null;
}

fn getCliText(cli: Cli, key: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, key, "shell_bin")) return cli.shell_bin;
    if (std.mem.eql(u8, key, "session_header_name")) return cli.session_header_name;
    return null;
}

fn getCliList(cli: Cli, key: []const u8) []const []const u8 {
    if (std.mem.eql(u8, key, "shell_env_passthrough")) return cli.shell_env_passthrough;
    if (std.mem.eql(u8, key, "grep_skip_dirs")) return cli.grep_skip_dirs;
    if (std.mem.eql(u8, key, "verify_exempt")) return cli.verify_exempt;
    return &.{};
}

// M-B tests (mod tests subset) ----

test "every tuning key has a flag" {
    // the oracle of: if a knob gained a field
    // without a CLI spelling, this fails.
    for (config.TUNING_KEYS) |key| {
        var found = false;
        for (TUNING_FLAGS) |tf| {
            if (std.mem.eql(u8, tf.tuning_key, key)) found = true;
        }
        try testing.expect(found);
    }
}

test "every tuning flag is a known flag" {
    // the reverse oracle: a CLI spelling that parse accepts but the
    // meta tables don't know loses dup detection, suggestions and
    // context-aware error rendering (the penalty flags did).
    for (TUNING_FLAGS) |tf| {
        var found = false;
        for (help_text.FLAGS) |f| {
            if (std.mem.eql(u8, f.name, tf.cli_name)) found = true;
        }
        try testing.expect(found);
    }
}

fn argvOf(comptime items: []const []const u8) []const []const u8 {
    return items;
}

test "parse: subcommand, flags, inline values, repeatables" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try parseArgs(a, &.{ "kabli", "exec", "--max-steps=5", "--tool", "a.txt", "--tool", "b.txt", "--tools", "read_file,,shell", "hello world" });
    const cli = r.ok;
    try testing.expectEqual(Mode.exec, cli.mode);
    try testing.expectEqual(@as(?u64, 5), cli.max_steps);
    try testing.expectEqual(@as(usize, 2), cli.tool.len);
    try testing.expectEqualStrings("a.txt", cli.tool[0]);
    try testing.expectEqualStrings("hello world", cli.prompt.?);
}

test "parse: unknown argument names it and prints usage" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try parseArgs(a, &.{ "kabli", "--frobnicate" });
    switch (r) {
        .err => |m| {
            try testing.expect(std.mem.indexOf(u8, m, "unexpected argument '--frobnicate'") != null);
            try testing.expect(std.mem.indexOf(u8, m, "Usage:") != null);
            try testing.expect(std.mem.indexOf(u8, m, "For more information") != null);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parse: flag without value fails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try parseArgs(a, &.{ "kabli", "--model" });
    switch (r) {
        .err => |m| try testing.expect(std.mem.indexOf(u8, m, "a value is required for") != null),
        else => return error.TestUnexpectedResult,
    }
}

test "parse: session header tri-state" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the header flags are top-level only (probe matrix: every subcommand
    // rejects them, including exec)
    const off = (try parseArgs(a, &.{ "kabli", "--no-session-header", "exec", "x" })).ok;
    try testing.expectEqual(@as(?bool, false), off.session_header);
    const on = (try parseArgs(a, &.{ "kabli", "--session-header", "exec", "x" })).ok;
    try testing.expectEqual(@as(?bool, true), on.session_header);
    const rej = try parseArgs(a, &.{ "kabli", "exec", "--no-session-header", "x" });
    try testing.expect(rej == .err); // tagged union: err arm only
}

test "flag layer wins and records provenance; unions vs replaces" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    cfg.model = "file-model";
    cfg.skill_paths = &.{"file_skill/SKILL.md"};
    const cli = (try parseArgs(a, &.{ "kabli", "--no-session-header", "exec", "--model", "flag-model", "--skill", "flag_skill/SKILL.md", "x" })).ok;
    try applyFlagOverrides(a, &cfg, cli);
    try testing.expectEqualStrings("flag-model", cfg.model.?);
    try testing.expectEqual(config.Source.flag, cfg.sources.lookup("model").?);
    try testing.expectEqual(@as(usize, 2), cfg.skill_paths.len); // union, not replace
    try testing.expect(!cfg.tuning.session_header);
    try testing.expectEqual(config.Source.flag, cfg.sources.lookup("session_header").?);
}

test "api-key-file flag parses and beats file via the flag layer" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{ .api_key_file = "file.toml-path" };
    const cli = (try parseArgs(a, &.{ "kabli", "exec", "--api-key-file", "/run/secrets/k", "x" })).ok;
    try applyFlagOverrides(a, &cfg, cli);
    try testing.expectEqualStrings("/run/secrets/k", cfg.api_key_file.?);
    try testing.expectEqual(config.Source.flag, cfg.sources.lookup("api_key_file").?);
}

test "the key var names never enter the shell passthrough" {
    for (config.defaults.shell_env_passthrough) |n| {
        try testing.expect(!std.mem.eql(u8, n, "KABLI_API_KEY"));
        try testing.expect(!std.mem.eql(u8, n, "KABLI_API_KEY_FILE"));
    }
}

test "help documents api-key-file and the conflict rule" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const help = try helpText(arena.allocator());
    try testing.expect(std.mem.indexOf(u8, help, "--api-key-file") != null);
    try testing.expect(std.mem.indexOf(u8, help, "KABLI_API_KEY_FILE") != null);
}

test "tools flag narrows and splits on commas (trimming empties)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    const cli = (try parseArgs(a, &.{ "kabli", "exec", "--tools", " read_file, shell,,", "x" })).ok;
    try applyFlagOverrides(a, &cfg, cli);
    try testing.expectEqual(@as(usize, 2), cfg.tools.?.len);
    try testing.expectEqualStrings("read_file", cfg.tools.?[0]);
    try testing.expectEqualStrings("shell", cfg.tools.?[1]);
    try testing.expectEqual(config.Source.flag, cfg.sources.lookup("tools").?);
}

// P1: help subsystem (ENV_HELP + rendered long help + run_help). The wording below is contract: the tests assert the exact strings. ----

/// ENV_HELP — the after-help block, reproduced whole.
pub const ENV_HELP: []const u8 = (
    \\Endpoint (env beats the config file; there is no built-in
    \\default, so an unconfigured endpoint is a loud startup error):
    \\ KABLI_BASE_URL OpenAI-compatible base URL, e.g. https://host/v1
    \\ KABLI_MODEL model id sent to that endpoint
    \\ KABLI_API_KEY the API key. NEVER put a key in the config file —
    \\ the config only NAMES the variable to read
    \\ (api_key_env = "KABLI_API_KEY"), so the same config
    \\ works across environments without editing it.
    \\ KABLI_API_KEY_FILE a path to a file holding the key, read once at
    \\ startup and never exported to the agent's shell. setting this and
    \\ the api_key_env variable together is a startup error that names both.
    \\ KABLI_TUNE_SESSION_HEADER / KABLI_TUNE_SESSION_HEADER_NAME
    \\ extra header, for relays that need tenant routing
    \\
    \\Tuning overrides (each also settable under [tuning] in the config file):
    \\ KABLI_TUNE_<KEY> uppercased key of any [tuning] entry, e.g.
    \\ KABLI_TUNE_READ_MAX_LINES=4000. Same precedence as
    \\ the endpoint above: env wins, the config file fills
    \\ only the keys env leaves out — an env value set even
    \\ to the same value the file spells still wins, and
    \\ --print-config shows what was overridden. Run
    \\ --print-config for all 66 keys + values.
    \\
    \\Everywhere (each setting below is settable by flag AND config key,
    \\and --print-config reports which one won):
    \\ --model --base-url --temperature --context-window --max-tokens
    \\ --max-continuations --max-steps --api-key-env --api-key-file --session-dir
    \\ top-level scalars, also KABLI_<KEY> in the env
    \\ (KABLI_MAX_STEPS, KABLI_CONTEXT_WINDOW,...).
    \\ A flag beats env, env beats the file, the file beats
    \\ the default (--print-config marks the winner per key
    \\ and names what an env value overrode).
    \\ --tools the tool allow-list; config key tools. A server's
    \\ tools are named individually or all at once as
    \\ server/* (--mcp stub --tools 'shell,stub/*').
    \\ FLAG + FILE ONLY — replaces rather than merges, and has
    \\ NO KABLI_* env route.
    \\ --tool --skill --mcp paths and server names; the config key is
    \\ tool_paths / skill_paths / mcp_servers. These UNION
    \\ across surfaces rather than overriding: naming one
    \\ on the command line adds to the config, it never
    \\ discards it. No scanning, ever.
    \\ FLAG + FILE ONLY — these three, and --yolo below,
    \\ have NO KABLI_* env route; put
    \\ them in the config file instead.
    \\ --yolo skip approval prompts. Config key yolo; either
    \\ surface can turn it on, neither can turn it off.
    \\ --shell-open / --shell-gated the shell gate mode. Config key shell
    \\ (`gated`, the default, or `open`). `open` lifts
    \\ unmatched commands, redirect-to-file and command
    \\ substitution; explicit deny rules, the api-key-file
    \\ check, the file-tool gate and MCP still bind. An
    \\ ask rule still asks where a human is attached
    \\ (repl, acp); exec turns it into allow, like yolo.
    \\ Set at startup only: no runtime raise, no ACP control,
    \\ and a jooksupoiss worker is always gated.
    \\ FLAG + FILE ONLY — no KABLI_* env route.
    \\
    \\All 66 [tuning] keys are flags too — see the Tuning keys section below.
    \\Their names are the config key with underscores turned into dashes, so
    \\read-max-lines is the flag for read_max_lines. The two list keys
    \\(--grep-skip-dir, --shell-env-passthrough) are repeatable. A tuning flag
    \\REPLACES the file and env values rather than merging with them.
    \\
) ++ strings.TIMEOUTS ++ (
    \\Repetition of the model's own words is a different failure than an
    \\unreachable server, and the loop that bounds the calls cannot see it: an
    \\answer that re-prints the previous answer burns turns without a single
    \\tool call. Knobs bound the model's text:
    \\ --text-repeat-limit 0 turns the stream repetition detector off
    \\ (default 3 arms it — a documented value, like
    \\ compact-soft-pct).
    \\ --stream-words-n window length N (default 96); one window
    \\ starts at each word position.
    \\ --stream-span-a Rule A span (default 288): three occurrences
    \\ of one window key within it fire.
    \\ --stream-span-b Rule B span and the cluster-reset distance
    \\ (default 864): three keys with nine
    \\ non-overlapping occurrences inside it fire.
    \\ --stream-capacity tracker window-key capacity (default 2048);
    \\ must exceed the larger span plus N, checked at
    \\ load. Exit 7, stop kind stream_loop, so a
    \\ harness sees degeneration, not a finish.
    \\ --stream-sep-run punctuation-or-symbol scalars per reserved
    \\ word (default 16): a punctuation collapse stays
    \\ visible.
    \\ --stream-reply-strictness-pct percent the reply domain's spans scale
    \\ by (default 150): the text the operator reads
    \\ needs stricter spans than the thinking text.
    \\ --step-repeat-limit 0 keeps the step-level repetition detector
    \\ off (default 0: section 14 ships disabled —
    \\ enable it when the incident logs support it).
    \\--print-config shows which surface supplied every value.
    \\
    \\NOT everywhere, on purpose:
    \\ --config / KABLI_CONFIG bootstrap — a file cannot name its own path.
    \\ --print-config -V -h actions, not settings. print_config = true
    \\ in a file would mean the tool only ever prints config.
    \\ --api-key deliberately absent: a key on a command line
    \\ is world-readable via ps. Env only, and the
    \\ config only NAMES the variable.
    \\
) ++ strings.KNOBS ++ (
    \\ LOCAL MODEL SERVERS Point
    \\ base_url at your server (or let a UI resolve it and
    \\ pass --config). Nothing is probed, ever: an
    \\ unconfigured endpoint is a loud error, never a
    \\ silent remote.
    \\
    \\ extra_body backend-specific request keys, merged verbatim into
    \\ the request body. kabli knows no vendor dialect, so
    \\ anything server-specific goes here:
    \\ extra_body = { chat_template_kwargs
    \\ = { enable_thinking = false } }
    \\ Merged last (an entry can override temperature or
    \\ max_tokens). Omit to send nothing extra.
);

fn app(a: Allocator, out: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) !void {
    const line = try a.print(fmt, args);
    try out.appendSlice(a, line);
}

/// The tuning-flag table rendered as help lines (kebab flag + config key).
pub fn tuningHelp(a: Allocator) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (TUNING_FLAGS) |tf| {
        if (std.mem.eql(u8, tf.cli_name, "no-session-header")) continue;
        try app(a, &out, " --{s} [tuning] {s}\n", .{ tf.cli_name, tf.tuning_key });
    }
    return out.toOwnedSlice(a);
}

/// The general long help (assembled from the same
/// strings). The after-help block carries ENV_HELP, so one render has every
/// sentence the ported help tests assert on.
pub fn longHelp(a: Allocator) Allocator.Error![]const u8 {
    const about = "minimal (terminal) agent: the boring, inspectable, crash-tolerant, budget-capped, doing one core job predictably. A car with breaks;)";
    var out: std.ArrayList(u8) = .empty;
    try app(a, &out, "kabli — version (dev)\n{s}\n\n", .{about});
    try out.appendSlice(a, "First time driving kabli from a script or harness? docs/FIRST-RUN.md (run shape, exit codes, extra_body, --dump-wire).\n--help below is the full reference; --how-to <probe> answers one policy question offline.\n\n");
    try out.appendSlice(a, "usage: " ++ USAGE ++ "\n\nsubcommands:\n");
    try out.appendSlice(a,
        \\ exec one-shot non-interactive task (approvals auto-deny; use --yolo to allow;
        \\ the file tools read_file, write_file, apply_patch, grep and read_skill
        \\ need matching [[policy.tool_rules]] or --yolo --allow-unmatched —
        \\ reading is gated as much as writing).
        \\ The task is the PROMPT argument, or --prompt-file (`-` reads stdin).
        \\ Exit status: 0 the model finished; 1 the run failed, or the config
        \\ file could not be loaded; 2 a --tool, --skill, --mcp, --tools,
        \\ --instructions or --prompt-file name or file is invalid, or the first
        \\ request cannot fit the context window; 3 the reply was cut by the
        \\ output limit; 4 stopped by a budget (steps, repeated calls, no
        \\ progress) before finishing, even if a report was delivered after the
        \\ stop; 5 ended without a valid report (only with --report-schema);
        \\ 6 a check (contract or gate) was broken when the run ended; 7 the
        \\ same answer kept repeating; 8 the work needs more context than the window holds;
        \\ 130 interrupted; 143 interrupted by SIGTERM.
        \\ repl interactive REPL (slash commands; --resume <id> continues a session)
        \\ sessions list past sessions
        \\ acp serve the Agent Client Protocol (ACP v1) over stdin/stdout
        \\ help print format docs (`tool`, `skill`) or a subcommand's help
        \\
        \\global options (also reachable from the config file and KABLI_* env — see below):
        \\ --config <path> config file (default ~/.kabli/config.toml)
        \\ --tools <list> comma-separated tool allowlist (default: every tool)
        \\ --tool <path> text-defined tool file, repeatable (kabli help tool)
        \\ --skill <path> skill file or SKILL.md dir, repeatable (kabli help skill)
        \\ --mcp <name> enable a server declared under [mcp.<name>], repeatable
        \\ --print-config print the fully-resolved config as TOML and exit
        \\ --how-to <probe> answer one policy question offline and exit
        \\ --instructions <path> standing instructions file (appended to the system message)
        \\ --report-schema <path> JSON Schema for the report tool (config key report_schema)
        \\ --check-file <path> [[check]] tables, repeatable (exec only)
        \\ --session-dir <path> session log directory (KABLI_SESSION_DIR)
        \\ --model <id> model id (KABLI_MODEL)
        \\ --base-url <url> endpoint (KABLI_BASE_URL)
        \\ --api-key-env <var> credential variable name (KABLI_API_KEY_ENV)
        \\ --api-key-file <path> read the key from a file once at startup (KABLI_API_KEY_FILE); setting it with the api_key_env variable is a startup error
        \\ --temperature <f> sampling temperature (KABLI_TEMPERATURE)
        \\ --context-window <n> compaction trigger (KABLI_CONTEXT_WINDOW)
        \\ --max-tokens <n> output budget (KABLI_MAX_TOKENS)
        \\ --max-continuations <n> auto-continue budget (KABLI_MAX_CONTINUATIONS)
        \\ --max-steps <n> tool-step budget (KABLI_MAX_STEPS)
        \\ --max-run-seconds <n> run time limit (KABLI_MAX_RUN_SECONDS; 0 = off)
        \\
        \\Tuning keys (a flag REPLACES lower layers; every key of [tuning], see --print-config for all 66 keys):
    );
    try out.appendSlice(a, try tuningHelp(a));
    try out.appendSlice(a, "\n");
    try out.appendSlice(a, ENV_HELP);
    try out.appendSlice(a, "\n");
    return out.toOwnedSlice(a);
}

/// run_help — the two file formats delegate to the parsers that
/// own them; any other topic prints its own help; a bad topic fails loud.
pub fn runHelp(a: Allocator, topic: ?[]const u8, cmd: bool) !?[]const u8 {
    _ = a;
    const t = topic orelse return if (cmd) help_text.HELP_BARE else help_text.HELP_LONG;
    if (std.mem.eql(u8, t, "tool")) return help_text.HELP_TOOL;
    if (std.mem.eql(u8, t, "skill")) return help_text.HELP_SKILL;
    if (std.mem.eql(u8, t, "exec")) return if (cmd) help_text.HELP_EXEC else help_text.XHELP_EXEC;
    if (std.mem.eql(u8, t, "repl")) return if (cmd) help_text.HELP_REPL else help_text.XHELP_REPL;
    if (std.mem.eql(u8, t, "sessions")) return if (cmd) help_text.HELP_SESSIONS else help_text.XHELP_SESSIONS;
    if (std.mem.eql(u8, t, "acp")) return if (cmd) help_text.HELP_ACP else help_text.XHELP_ACP;
    if (std.mem.eql(u8, t, "help")) return help_text.HELP_HELP;
    return error.UnknownTopic;
}

pub const EXEC_HELP: []const u8 =
    \\usage: kabli exec [OPTIONS] [PROMPT]
    \\
    \\One-shot non-interactive task (approvals auto-deny; use --yolo to allow;
    \\the file tools read_file, write_file, apply_patch, grep and read_skill
    \\need matching [[policy.tool_rules]] or --yolo --allow-unmatched — reading
    \\is gated as much as writing). The task is the PROMPT argument, or
    \\--prompt-file (`-` reads stdin). Exit status: 0 the model finished; 1 the
    \\run failed, or the config file could not be loaded; 2 a --tool, --skill,
    \\--mcp, --tools, --instructions or --prompt-file name or file is invalid,
    \\or the first request cannot fit the context window; 3 the reply was cut by
    \\the output limit; 4 stopped by a budget (steps, repeated calls, no
    \\progress) before finishing, even if a report was delivered after the stop;
    \\5 ended without a valid report (only with --report-schema); 6 a check
    \\(contract or gate) was broken when the run ended; 7 the same answer kept
    \\repeating; 8 the work needs more context than the window holds; 130
    \\interrupted; 143 interrupted by SIGTERM.
    \\
    \\Options:
    \\ --checks-out <path> write every check's final result, its output tail
    \\ and the contracts' baselines (JSON) to this file.
    \\ Needs checks.
    \\ --report-out <path> write the validated report (JSON, one line) to
    \\ this file. Needs --report-schema. Written for a
    \\ budget stop too, when the model still delivered one.
    \\ --prompt-file <path> read the task from a file; `-` is stdin. Exclusive
    \\ with PROMPT. The estimate of the first request
    \\ (bytes/4) is checked against --context-window: over
    \\ it, the run refuses to start; a prompt above the
    \\ compaction threshold only warns, because the opening
    \\ messages are never summarized.
    \\ --yolo run without approval prompts; rule-less commands are
    \\ still denied unless --allow-unmatched is also given.
    \\ --allow-unmatched with --yolo: also run commands that match no policy
    \\ rule.
    \\ --cwd <path> working directory for the run (default:.)
;

pub const SESSIONS_HELP: []const u8 =
    \\usage: kabli sessions
    \\
    \\List past sessions from the session log directory (id, first prompt,
    \\stop reason), newest first.
;

pub const ACP_HELP: []const u8 =
    \\usage: kabli acp [OPTIONS]
    \\
    \\Serve the Agent Client Protocol (ACP v1) over stdin/stdout, e.g. for Zed:
    \\{"agent_servers": {"kabli": {"command": "kabli", "args": ["acp"]}}}.
    \\Policy is repl-class: shell asks via the editor's permission UI (--yolo
    \\auto-allows); file tools gate by the repl triad — matched rules decide,
    \\unmatched ask unless --yolo. stdout is protocol-only.
    \\
    \\Options:
    \\ --yolo auto-allow shell prompts (editor still sees them)
    \\ --cwd <path> working directory (default:.)
;

// P1 tests (the long help render is asserted directly) ----

fn helpText(a: Allocator) ![]const u8 {
    return longHelp(a);
}

test "help quotes the real key count and the real precedence" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const help = try helpText(a);
    const n = config.TUNING_KEYS.len;
    try testing.expect(std.mem.indexOf(u8, help, try a.print("for all {d} keys", .{n})) != null);
    try testing.expect(std.mem.indexOf(u8, help, try a.print("All {d} [tuning] keys", .{n})) != null);
    // the new wait-window key is documented in the acp posture text
    try testing.expect(std.mem.indexOf(u8, help, "await_reply_s") != null);
    try testing.expect(std.mem.indexOf(u8, help, "A flag beats env, env beats the file") != null);
    try testing.expect(std.mem.indexOf(u8, help, "the file beats env") == null);
    try testing.expect(std.mem.indexOf(u8, help, "NOT active yet") == null);
}

test "help documents the exit contract, including context exhausted (code 8)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const help = try helpText(a);
    // The exec description lists the exit codes. Code 8 (context_exhausted)
    // must appear here, not only in the per-subcommand help copies; a stale
    // copy here once omitted it.
    try testing.expect(std.mem.indexOf(u8, help, "8 the") != null);
    try testing.expect(std.mem.indexOf(u8, help, "needs more context than the window holds") != null);
    try testing.expect(std.mem.indexOf(u8, help, "130 interrupted") != null);
}

test "help documents the timeout flags" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const help = try helpText(a);
    const lbuf = try a.alloc(u8, help.len);
    _ = std.ascii.lowerString(lbuf, help);
    for ([_][]const u8{ "--stall-timeout-s", "--post-timeout-s", "--post-json-timeout-s", "--chat-retries", "--retry-backoff-s", "--retry-max-wait-s" }) |flag| {
        try testing.expect(std.mem.indexOf(u8, lbuf, flag) != null);
    }
}

test "help documents max_steps" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const help = try helpText(arena.allocator());
    try testing.expect(std.mem.indexOf(u8, help, "max_steps") != null);
}

test "help never denies a route the cli provides" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const help = try helpText(a);
    for ([_][]const u8{ "no flag and no env route", "Config-file key only", "no env var", "no flag route" }) |claim| {
        try testing.expect(std.mem.indexOf(u8, help, claim) == null);
    }
    for ([_][]const u8{ "--max-steps", "KABLI_MAX_STEPS", "KABLI_TUNE_" }) |route| {
        try testing.expect(std.mem.indexOf(u8, help, route) != null);
    }
}

test "help does not promise an env route for flag and file only keys" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const help = try helpText(a);
    for ([_][]const u8{
        "FLAG + FILE ONLY — these three, and --yolo below",
        "FLAG + FILE ONLY — no KABLI_* env route",
        "FLAG + FILE ONLY — replaces rather than merges, and has",
    }) |marker| {
        try testing.expect(std.mem.indexOf(u8, help, marker) != null);
    }
    for ([_][]const u8{ "KABLI_YOLO", "KABLI_TOOLS", "KABLI_SKILL_PATHS" }) |var_name| {
        try testing.expect(std.mem.indexOf(u8, help, var_name) == null);
    }
    // the scalars paragraph must not list --tools among the KABLI_<KEY>-backed flags
    var it = std.mem.splitScalar(u8, help, '\n');
    var found_start = false;
    var scanned: usize = 0;
    while (it.next()) |l| {
        if (!found_start) {
            if (std.mem.indexOf(u8, l, "--model --base-url") != null) found_start = true;
            continue;
        }
        if (scanned >= 3) break;
        scanned += 1;
        try testing.expect(std.mem.indexOf(u8, l, "--tools") == null);
    }
    try testing.expect(found_start and scanned > 0);
}

test "env help still renders the knobs block" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const help = try helpText(arena.allocator());
    for ([_][]const u8{ "context_window", "max_tokens", "max_steps", "LOCAL MODEL SERVERS", "extra_body" }) |k| {
        try testing.expect(std.mem.indexOf(u8, help, k) != null);
    }
}

test "readme commands are the real ones (skipped without KABLI_REPO_ROOT)" {
    // skipped silently when the repo root is not supplied (CI runs the
    // suite outside a kabli checkout):
    const root = config.processEnv(null, "KABLI_REPO_ROOT") orelse return;
    const rpath = try std.testing.allocator.print("{s}/README.md", .{root});
    defer std.testing.allocator.free(rpath);
    const r = std.Io.Dir.cwd().readFileAlloc(std.testing.io, rpath, std.testing.allocator, .limited(1 << 20)) catch return;
    defer std.testing.allocator.free(r);
    for ([_][]const u8{ "container build -f Containerfile", "KABLI_BASE_URL", "KABLI_MODEL", "kabli help tool", "kabli help skill", "--print-config" }) |s_need| {
        try testing.expect(std.mem.indexOf(u8, r, s_need) != null);
    }
    try testing.expect(std.mem.indexOf(u8, r, "file wins over the environment") == null);
    try testing.expect(std.mem.indexOf(u8, r, "ADR-") == null);
    const lower = try std.testing.allocator.alloc(u8, r.len);
    defer std.testing.allocator.free(lower);
    _ = std.ascii.lowerString(lower, r);
    try testing.expect(std.mem.indexOf(u8, lower, "doc/") == null);
}

test "tuning key count is the contract (63)" {
    try testing.expectEqual(@as(usize, 66), config.TUNING_KEYS.len);
}

test "the assembled default fixed prompt is under the default budget" {
    // 3.6: the suite tests the assembled request against the budget — the
    // system message plus the builtin tool definitions, serialized as sent.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rf = try a.create(tools_fs.ReadFile);
    const wf = try a.create(tools_fs.WriteFile);
    const reg = [_]engine.Tool{
        tools_shell.ShellTool.tool(),
        rf.tool(),
        wf.tool(),
        tools_patch.ApplyPatch.tool(),
        tools.AskUserTool.tool(),
        grep.GrepTool.tool(),
        tools_skills.ListSkills.tool(),
        tools_skills.ReadSkill.tool(),
    };
    var names: std.ArrayList([]const u8) = .empty;
    for (reg) |t| try names.append(a, t.nameFn(t.ptr));
    const sys = try system_prompt.systemPrompt(a, "macos", names.items, &.{}, false);
    const sys_msg = wire.ChatMessage.system(sys);
    const tj = try engine.buildToolsJson(a, &reg);
    const fixed = try compact.fixedPromptBytes(a, sys_msg, tj);
    try testing.expect(fixed < config.defaults.prompt_budget_bytes);
}

test "run_help delegates the file formats and names the topics on a bad one" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings(help_text.HELP_TOOL, (try runHelp(a, "tool", true)).?);
    try testing.expectEqualStrings(help_text.HELP_SKILL, (try runHelp(a, "skill", true)).?);
    try testing.expectError(error.UnknownTopic, runHelp(a, "nonsense", true));
}

test "the printed help and the parser spec are one source" {
    // the operator-facing help (`kabli help tool|skill`) and the string the
    // parser tests slice their example from must be the same bytes; a grammar
    // change then cannot update one and leave the other stale.
    try testing.expectEqualStrings(tools_text.TOOL_FILE_HELP, help_text.HELP_TOOL);
    try testing.expectEqualStrings(skills.SKILL_FILE_HELP, help_text.HELP_SKILL);
}

test "the tool and skill help state their real contract" {
    // pin the claims a reader relies on, so a reword cannot quietly drop one.
    inline for (.{
        .{ help_text.HELP_TOOL, &[_][]const u8{
            "+++",     "--tool",     "DEFAULT_PATTERN", "^[A-Za-z0-9_.:+,/@=%-]+$",
            "{param}", "{env.NAME}", "startup",
        } },
        .{ help_text.HELP_SKILL, &[_][]const u8{
            "---",         "SKILL.md",   "--skill", "name:", "description:",
            "list_skills", "read_skill", "startup",
        } },
    }) |case| {
        for (case[1]) |needle| {
            try testing.expect(std.mem.indexOf(u8, case[0], needle) != null);
        }
    }
}

// P2: ConsoleUi + the exec pipeline. ----

const ConsoleState = struct {
    io: std.Io,
};

test "the style tables are the two ends of the console contract" {
    // every on-code is an ESC sequence; every off-code is byte-empty, so a
    // redirected run cannot leak a single 0x1b into its log
    const ti = @typeInfo(engine.StyleTable).@"struct";
    inline for (ti.field_names, ti.field_types) |name, _| {
        const on = @field(engine.style_on, name);
        const off = @field(engine.style_off, name);
        try testing.expect(on.len > 0 and on[0] == 0x1b);
        try testing.expectEqual(@as(usize, 0), off.len);
    }
}

test "g_style ships colored: the probe is the only thing that may empty it" {
    // main runs probeStdoutColor before any console write; a fresh
    // process therefore renders styled on a TTY
    try testing.expectEqualStrings(engine.style_on.dim, engine.g_style.dim);
    try testing.expectEqualStrings(engine.style_on.reset, engine.g_style.reset);
}

test "toolResultLines drops the phantom segment after a trailing newline" {
    // red state: splitScalar yields an empty final segment for content
    // ending in '\n' (the common case — tools print trailing newlines),
    // so total was inflated by one, elided counted the phantom, and the
    // tail rendered a blank line.
    const c9 = "l0\nl1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n";
    const r9 = toolResultLines(c9);
    try testing.expectEqual(@as(usize, 9), r9.total);
    try testing.expectEqual(@as(usize, 3), r9.elided);
    try testing.expectEqualStrings("l8", r9.last[2]);
    // short content: one real line, no phantom count
    const r1 = toolResultLines("a\n");
    try testing.expectEqual(@as(usize, 1), r1.total);
    // a genuinely blank line still counts (two newlines = 2 real lines)
    const r2 = toolResultLines("a\n\n");
    try testing.expectEqual(@as(usize, 2), r2.total);
}

test "short result render drops the phantom segment after a trailing newline" {
    // red state: the short path of uiToolFinish re-split content with its
    // own iterator and rendered every segment — a trailing newline (the
    // common case, tools print trailing newlines) yielded a blank tail
    // line even though the count side already dropped the phantom
    var buf: [6][]const u8 = undefined;
    const got = shortResultLines("a\nb\n", &buf);
    try testing.expectEqual(@as(usize, 2), got.len);
    try testing.expectEqualStrings("b", got[1]);
    // 6 real lines with a trailing newline still render whole: the buf
    // only fits because the phantom is dropped
    var buf6: [6][]const u8 = undefined;
    try testing.expectEqual(@as(usize, 6), shortResultLines("1\n2\n3\n4\n5\n6\n", &buf6).len);
    // empty content still renders its single mark line
    try testing.expectEqual(@as(usize, 1), shortResultLines("", &buf).len);
}

test "trimChars clamps a truncated UTF-8 tail instead of panicking" {
    // red state: the loop stepped j by the FULL sequence length of a lead
    // byte, so a truncated multi-byte tail (exactly what a byte-capped
    // result ends with) sent j past s.len and `s[0..j]` panicked on the
    // slice bounds check in the renderer — every tool-result line goes
    // through this. The clamp breaks instead of overshooting.
    try testing.expectEqualStrings("ab", trimChars("ab\xF0", 200));
    try testing.expectEqualStrings("\xe4\xb8\xadab", trimChars("\xe4\xb8\xadab\xe4", 200));
    // well-formed text is untouched
    try testing.expectEqualStrings("\xe4\xb8\xad", trimChars("\xe4\xb8\xad", 200));
    // the budget still cuts (3 chars budget on 5 ascii chars)
    try testing.expectEqualStrings("abc", trimChars("abcde", 3));
}

test "firstWords: a segment shorter than n returns the whole segment" {
    try testing.expectEqualStrings("alpha beta", firstWords("alpha beta", 3));
}

test "firstWords: a segment longer than n keeps the first n words" {
    try testing.expectEqualStrings("a b c", firstWords("a b c d e", 3));
}

test "every tuning flag appears in both help texts" {
    for (TUNING_FLAGS) |tf| {
        var buf: [128]u8 = undefined;
        const needle = try std.fmt.bufPrint(&buf, "--{s}", .{tf.cli_name});
        try testing.expect(std.mem.indexOf(u8, help_text.HELP_LONG, needle) != null);
        try testing.expect(std.mem.indexOf(u8, help_text.HELP_BARE, needle) != null);
    }
}

test "tool result lines: short renders whole, long splits head and tail" {
    // 4 lines: no elision, renderer prints everything as before
    const c4 = "one\ntwo\nthree\nfour";
    const r4 = toolResultLines(c4);
    try testing.expectEqual(@as(usize, 4), r4.total);
    try testing.expectEqual(@as(usize, 0), r4.elided);
    try testing.expectEqualStrings("one", r4.first[0]);
    // exactly 6: the boundary that renders whole
    const c6 = "a\nb\nc\nd\ne\nf";
    const r6 = toolResultLines(c6);
    try testing.expectEqual(@as(usize, 6), r6.total);
    try testing.expectEqual(@as(usize, 0), r6.elided);
    // 9 lines: first three, last three, three elided
    const c9 = "l0\nl1\nl2\nl3\nl4\nl5\nl6\nl7\nl8";
    const r9 = toolResultLines(c9);
    try testing.expectEqual(@as(usize, 9), r9.total);
    try testing.expectEqualStrings("l0", r9.first[0]);
    try testing.expectEqualStrings("l2", r9.first[2]);
    try testing.expectEqualStrings("l6", r9.last[0]);
    try testing.expectEqualStrings("l7", r9.last[1]);
    try testing.expectEqualStrings("l8", r9.last[2]);
    try testing.expectEqual(@as(usize, 3), r9.elided);
    // slices point into content: no allocation
    try testing.expect(r9.first[1].ptr == c9[3..5].ptr);
    // 7 lines: one elided
    const c7 = "p\nq\nr\ns\nt\nu\nv";
    const r7 = toolResultLines(c7);
    try testing.expectEqual(@as(usize, 7), r7.total);
    try testing.expectEqual(@as(usize, 1), r7.elided);
    try testing.expectEqualStrings("v", r7.last[2]);
}

test "an oversized console line truncates instead of vanishing" {
    // red state: bufPrint's all-or-nothing failure dropped the whole line
    // (`catch return`) — an arg past the 4096 buffer printed NOTHING.
    var buf: [64]u8 = undefined;
    var long: [100]u8 = undefined;
    @memset(&long, 'x');
    const r = renderOutLn(&buf, "step {d}: {s}", .{ 7, @as([]const u8, &long) });
    try testing.expect(r.truncated);
    try testing.expect(r.s.len <= buf.len);
    try testing.expect(std.mem.startsWith(u8, r.s, "step 7: xxx"));
    // the clamp never ends mid-codepoint: the tail is pure ascii here
    var buf2: [8]u8 = undefined;
    const cjk = "中中中中中中中中中中中中中中中中中中中中";
    const r2 = renderOutLn(&buf2, "{s}", .{cjk}); // 60 bytes of CJK into 8
    try testing.expect(r2.truncated);
    try testing.expect(std.unicode.utf8ValidateSlice(r2.s));
    // a fitting line is untouched
    const r3 = renderOutLn(&buf, "ok {d}", .{1});
    try testing.expect(!r3.truncated);
    try testing.expectEqualStrings("ok 1", r3.s);
}

test "clampUtf8 on a slice shorter than the peek window (round-5)" {
    // red state: `s.len - 4` panicked for s.len < 4 — the clamp walked a
    // window wider than the slice itself
    try testing.expectEqualStrings("ok", clampUtf8("ok"));
    try testing.expectEqualStrings("", clampUtf8(""));
    try testing.expectEqualStrings("中", clampUtf8("中"));
    // a boundary-cut tail keeps its complete codepoints (the old strip
    // rule destroyed the last complete one)
    try testing.expectEqualStrings("中中中中", clampUtf8("中中中中"));
    // a genuinely cut tail still loses only the partial codepoint
    try testing.expectEqualStrings("中中", clampUtf8("中中\xe4\xb8"));
    try testing.expectEqualStrings("中中", clampUtf8("中中\xe4"));
}

fn cs(ctx: ?*anyopaque) *const ConsoleState {
    return @ptrCast(@alignCast(ctx));
}

/// render one console line into `buf`. bufPrint's all-or-nothing
/// failure used to drop the WHOLE line silently; the fixed writer keeps
/// what fit, and the overflow is reported to the caller so outLn can
/// append a marker instead of losing the line.
fn renderOutLn(buf: []u8, comptime fmt: []const u8, args: anytype) struct { s: []const u8, truncated: bool } {
    var w = std.Io.Writer.fixed(buf);
    w.print(fmt, args) catch |e| switch (e) {
        error.WriteFailed => return .{ .s = clampUtf8(w.buffered()), .truncated = true },
    };
    return .{ .s = w.buffered(), .truncated = false };
}

/// The doctrine, applied to an oversized render: emit up to the start
/// of a cut multi-byte tail instead of a broken byte. round-5 rewrite:
/// the old shape walked back over continuation bytes and then stripped
/// ANY lead byte it stopped on — which also destroyed the last
/// COMPLETE codepoint whenever the fixed writer stopped at a boundary,
/// and panicked on `s.len - 4` when the slice was shorter than the
/// peek window. Decoding the last start byte's sequence length decides
/// cut vs complete exactly.
fn clampUtf8(s: []const u8) []const u8 {
    if (s.len == 0) return s;
    var start = s.len - 1;
    while (start > 0 and (s[start] & 0xC0) == 0x80) start -= 1;
    if ((s[start] & 0xC0) == 0x80) return s; // every byte a continuation: invalid utf8, leave it
    const len = std.unicode.utf8ByteSequenceLength(s[start]) catch return s;
    if (start + len <= s.len) return s; // the last codepoint is complete
    return s[0..start]; // cut mid-codepoint
}

fn outLn(st: *const ConsoleState, comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    const r = renderOutLn(&buf, fmt, args);
    var f = std.Io.File.stdout();
    var wb: [2048]u8 = undefined;
    var w = f.writerStreaming(st.io, &wb);
    w.interface.writeAll(r.s) catch {};
    if (r.truncated) w.interface.writeAll(" …[line truncated]") catch {};
    w.interface.writeAll("\n") catch {};
    w.interface.flush() catch {};
}

fn outRaw(st: *const ConsoleState, s: []const u8) void {
    var f = std.Io.File.stdout();
    var wb: [2048]u8 = undefined;
    var w = f.writerStreaming(st.io, &wb);
    w.interface.writeAll(s) catch {};
    w.interface.flush() catch {};
}

fn uiToken(ctx: ?*anyopaque, s: []const u8) void {
    outRaw(cs(ctx), s);
}
fn uiThink(ctx: ?*anyopaque, s: []const u8) void {
    outRaw(cs(ctx), engine.g_style.dim);
    outRaw(cs(ctx), s);
    outRaw(cs(ctx), engine.g_style.reset);
}
fn uiTextDone(ctx: ?*anyopaque, _: []const u8) void {
    outLn(cs(ctx), "", .{});
}
fn uiToolStart(ctx: ?*anyopaque, id: []const u8, name: []const u8, args: []const u8) void {
    _ = id;
    // hint: the first of command/path/question that is a non-empty
    // string, else the args JSON itself — a tool with none of those keys
    // (text tools) still shows its arguments. The hint is copied to the
    // stack BEFORE the parse tree is freed: a defer on the parse scope (and
    // the earlier no-free leak) both lost the bytes firstLineN read.
    var first_buf: [128]u8 = undefined;
    var flen: usize = 0;
    parsed: {
        var parsed = std.json.parseFromSlice(std.json.Value, std.heap.page_allocator, args, .{}) catch break :parsed;
        defer parsed.deinit();
        const v = parsed.value;
        var pick: []const u8 = "";
        if (v == .object) {
            for ([_][]const u8{ "command", "path", "question" }) |k| {
                if (v.object.get(k)) |kv| if (kv == .string and kv.string.len > 0) {
                    pick = kv.string;
                    break;
                };
            }
        }
        const hint = if (pick.len > 0) std.mem.trim(u8, pick, " \t\r\n") else args;
        const line = firstLineN(hint, 100);
        flen = @min(line.len, first_buf.len);
        @memcpy(first_buf[0..flen], line[0..flen]);
    }
    // Reference render: " \x1b[36m→ name\x1b[0m {hint}" — the trailing space stays
    // when hint is empty (println of the same format string); the codes come
    // from the style table so a redirected run renders the same line plain
    outLn(cs(ctx), " {s}→ {s}{s} {s}", .{ engine.g_style.cyan, name, engine.g_style.reset, first_buf[0..flen] });
}
fn firstLineN(s: []const u8, n: usize) []const u8 {
    const line = std.mem.trim(u8, std.mem.sliceTo(s, '\n'), " \t\r");
    const take = @min(n, line.len);
    // round-7: cut on a codepoint boundary — byte n can land mid-UTF-8
    // and garble the terminal (the sibling renderers walk the boundary,
    // agent.zig headBoundary)
    var end = take;
    while (end > 0 and end < line.len and (line[end] & 0xC0) == 0x80) end -= 1;
    return line[0..end];
}

test "firstLineN cuts on a codepoint boundary (round-7)" {
    // red state: byte n landed mid-UTF-8 and the tool-start hint garbled
    // the terminal (one replacement char per cut tail)
    const mid = "中中中中"; // 12 bytes, 4 codepoints
    try std.testing.expectEqualStrings("中中中", firstLineN(mid, 9)); // byte 9 is a boundary
    try std.testing.expectEqualStrings("中中中", firstLineN(mid, 10)); // byte 10 is mid-codepoint
    try std.testing.expectEqualStrings("中中中", firstLineN(mid, 11));
    try std.testing.expectEqualStrings("", firstLineN("", 5));
    try std.testing.expectEqualStrings("ok", firstLineN("ok\nmore", 100));
}
const ToolResultLines = struct {
    first: [3][]const u8, // lines 0-2
    last: [3][]const u8, // the final three, in order
    total: usize, // content segments — the phantom after a trailing \n
    // is dropped by the walker, not counted
    elided: usize, // total - 6 when total > 6, else 0
};

// one pass over the content; the ring collects the tail while `first`
// collects the head. no allocation: every slice points into `content`.
fn toolResultLines(content: []const u8) ToolResultLines {
    var r: ToolResultLines = .{
        .first = .{ "", "", "" },
        .last = .{ "", "", "" },
        .total = 0,
        .elided = 0,
    };
    var it = std.mem.splitScalar(u8, content, '\n');
    var idx: usize = 0;
    while (it.next()) |l| : (idx += 1) {
        // the segment AFTER a trailing newline is empty and phantom —
        // tools print trailing newlines, so counting it inflated total,
        // the elision count, and rendered a blank tail line. A genuinely
        // blank line still counts (it has a non-empty segment before it
        // and is not the final empty one).
        if (l.len == 0 and it.peek() == null and idx > 0) break;
        if (idx < 3) r.first[idx] = l;
        r.last[idx % 3] = l;
    }
    r.total = idx;
    if (r.total > 6) {
        r.elided = r.total - 6;
        // ring read-back in order: the oldest of the last three sits at
        // slot total % 3 (after the full pass, slot (idx-1)%3 holds the
        // newest line, so (idx+k)%3 walks oldest→newest)
        var ordered: [3][]const u8 = .{ "", "", "" };
        for (0..3) |k| ordered[k] = r.last[(r.total + k) % 3];
        r.last = ordered;
    }
    return r;
}

/// the short path's render source: every segment of `content` as the
/// short branch of uiToolFinish would print it. slices into `content`.
fn shortResultLines(content: []const u8, buf: *[6][]const u8) []const []const u8 {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |l| {
        // the same phantom break as toolResultLines — the
        // segment AFTER a trailing newline is empty and must not render
        // as a blank tail line. A genuinely blank line still counts.
        if (l.len == 0 and it.peek() == null and n > 0) break;
        buf[n] = l;
        n += 1;
    }
    return buf[0..n];
}

fn uiToolFinish(ctx: ?*anyopaque, id: []const u8, name: []const u8, ok: bool, content: []const u8) void {
    _ = id;
    _ = name;
    const mark = if (ok)
        try2print("{s}✓{s}", .{ engine.g_style.green, engine.g_style.reset })
    else
        try2print("{s}✗{s}", .{ engine.g_style.red, engine.g_style.reset });
    const r = toolResultLines(content);
    const mark0 = try2print("{s} {s}", .{ mark, r.first[0] });
    // the marks are page_allocator scratch — every tool result used
    // to leak them into the process. The empty string means the alloc
    // failed (a static literal, never freed).
    defer if (mark.len > 0) std.heap.page_allocator.free(mark);
    defer if (mark0.len > 0) std.heap.page_allocator.free(mark0);
    if (r.total <= 6) {
        // short results render whole, exactly as before — the render
        // source drops the phantom trailing segment like the count does
        var buf: [6][]const u8 = undefined;
        for (shortResultLines(content, &buf), 0..) |l, i| {
            const shown = if (i == 0) mark0 else l;
            outLn(cs(ctx), " {s}{s}{s}", .{ engine.g_style.dim, trimChars(shown, 200), engine.g_style.reset });
        }
    } else {
        // long results render head + elision + tail so a panic or an
        // [exit=…] line at the end is never cut off
        for (r.first, 0..) |l, fi| {
            // round-9: the head line is found by INDEX, not pointer
            // identity — content can legitimately repeat a segment
            // address pattern once callers pass slices around; the
            // first line of the head is first[0] by construction
            const shown = if (fi == 0) mark0 else l;
            outLn(cs(ctx), " {s}{s}{s}", .{ engine.g_style.dim, trimChars(shown, 200), engine.g_style.reset });
        }
        outLn(cs(ctx), " {s}[…{d} more lines…]{s}", .{ engine.g_style.dim, r.elided, engine.g_style.reset });
        for (r.last) |l| outLn(cs(ctx), " {s}{s}{s}", .{ engine.g_style.dim, trimChars(l, 200), engine.g_style.reset });
    }
}
fn try2print(comptime fmt: []const u8, args: anytype) []const u8 {
    return std.heap.page_allocator.print(fmt, args) catch "";
}
fn trimChars(s: []const u8, n: usize) []const u8 {
    var i: usize = 0;
    var j: usize = 0;
    while (j < s.len) {
        if (i >= n) break;
        const step = std.unicode.utf8ByteSequenceLength(s[j]) catch 1;
        // clamp: a truncated multi-byte tail — what a byte-capped
        // result ends with — would otherwise step j past s.len and the
        // s[0..j] below would panic the renderer; dropping the partial
        // tail beats emitting a broken byte
        if (j + step > s.len) break;
        j += step;
        i += 1;
    }
    return s[0..j];
}
fn uiTruncated(ctx: ?*anyopaque, id: []const u8, name: []const u8) void {
    _ = id;
    outLn(cs(ctx), " {s}→ {s} truncated{s}", .{ engine.g_style.yellow, name, engine.g_style.reset });
}
fn uiCapped(ctx: ?*anyopaque, id: []const u8, name: []const u8, ok: bool, raw_len: usize, cap: usize, source: []const u8) void {
    _ = id;
    _ = ok;
    outLn(cs(ctx), " {s}→ {s} result was {d} bytes, over the {d} cap ([tuning] result_max_chars = {d}, from {s}) — raise it in the config, KABLI_TUNE_RESULT_MAX_CHARS, or --result-max-chars{s}", .{ engine.g_style.yellow, name, raw_len, cap, cap, source, engine.g_style.reset });
}
/// These globals are legal on the exec subcommand (the probe matrix:
/// context/max/temperature/session-dir/model/base-url/api-key-env + the
/// collection flags); compact-* and header flags are top-only.
fn execGlobalFlag(name: []const u8) bool {
    const ok = [_][]const u8{
        "model",        "base-url",        "api-key-env", "api-key-file",
        "temperature",  "context-window",  "max-tokens",  "max-continuations",
        "max-steps",    "max-run-seconds", "session-dir", "tools",
        "tool",         "skill",           "mcp",         "check-file",
        "instructions", "report-schema",   "stacktrace",
    };
    for (ok) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

/// errno text for the common file-open classes
fn ioErrText(e: anyerror) []const u8 {
    return switch (e) {
        error.FileNotFound => "No such file or directory (os error 2)",
        error.AccessDenied => "Permission denied (os error 13)",
        error.IsDir => "Is a directory (os error 21)",
        else => @errorName(e),
    };
}

/// resolveKeyMsg — render the resolveApiKey failure as the one line a run
/// prints. A conflict names both sources; a file failure names the file; a
/// bare missing key falls back to the env-var text.
fn resolveKeyMsg(a: Allocator, cfg: *const config.Config, e: anyerror) Allocator.Error![]const u8 {
    const var_name = cfg.api_key_env orelse config.Config.DEFAULT_API_KEY_ENV;
    return switch (e) {
        error.ApiKeyConflict => config.apiKeyConflictMsg(a, cfg.api_key_file orelse "", var_name),
        error.ApiKeyFileUnreadable, error.ApiKeyFileEmpty, error.ApiKeyFileTooBig => config.apiKeyFileMsg(a, e, cfg.api_key_file orelse ""),
        else => config.apiKeyMissingMsg(a, var_name),
    };
}

fn uiNote(ctx: ?*anyopaque, s: []const u8) void {
    outLn(cs(ctx), " {s}{s}{s}", .{ engine.g_style.dim, s, engine.g_style.reset });
}
fn uiApprove(ctx: ?*anyopaque, _: ?[]const u8, cmd: []const u8) engine.Approval {
    // exec mode auto-denies before reaching the ui; repl wires a real prompt
    // (P3). Fail closed per instructions.md if we ever get here un-wired:
    _ = ctx;
    _ = cmd;
    return .no;
}
fn uiAsk(ctx: ?*anyopaque, _: []const u8) ?[]const u8 {
    _ = ctx;
    return null; // silence = denial (tools.zig ask path)
}

fn consoleUi(st: *ConsoleState) engine.Ui {
    return .{
        .self = st,
        .onToken = uiToken,
        .onThinking = uiThink,
        .onTextDone = uiTextDone,
        .onToolStart = uiToolStart,
        .onToolResult = uiToolFinish,
        .onToolTruncated = uiTruncated,
        .onResultCapped = uiCapped,
        .onNote = uiNote,
        .onApproveCall = uiApprove,
        .onAsk = uiAsk,
    };
}

fn printText(st: *const ConsoleState, x: []const u8) void {
    outRaw(st, x);
    if (x.len == 0 or x[x.len - 1] != '\n') outRaw(st, "\n");
}

fn outErr(st: *const ConsoleState, s: []const u8) void {
    var f = std.Io.File.stderr();
    var wb: [2048]u8 = undefined;
    var w = f.writerStreaming(st.io, &wb);
    w.interface.writeAll(s) catch {};
    w.interface.flush() catch {};
}

/// stderr twin of outLn (doctrine, round-5): bufPrint's
/// all-or-nothing failure used to drop the WHOLE line silently; keep
/// what fit and mark the cut instead.
fn eprint(comptime fmt: []const u8, args: anytype) void {
    var buf: [2048]u8 = undefined;
    const line = renderOutLn(&buf, fmt, args);
    var f = std.Io.File.stderr();
    var wb: [2048]u8 = undefined;
    var w = f.writerStreaming(g_io_for_print, &wb);
    w.interface.writeAll(line.s) catch {};
    if (line.truncated) w.interface.writeAll(" …[line truncated]") catch {};
    w.interface.flush() catch {};
}

/// When `--stacktrace` is on, print the error-return trace behind a failed
/// run so `Error: exec failed: <name>` also shows the `try` chain that
/// produced it. Silent otherwise (terse default). Uses lockStderr like the
/// panic handler so the trace goes through the same terminal.
fn eprintErrorTrace() void {
    if (!g_full_stack) return;
    const t = @errorReturnTrace() orelse return;
    if (t.index == 0) return;
    const stderr = std.debug.lockStderr(&.{}).terminal();
    defer std.debug.unlockStderr();
    const w = stderr.writer;
    w.writeAll("error return context:\n") catch return;
    std.debug.writeErrorReturnTrace(t, stderr) catch return;
    w.writeAll("\n") catch return;
}
var g_io_for_print: std.Io = undefined; // set once in main before any print
// run-start wall clock (ns). Captured at the top of runExec so the footer
// can print elapsed time and the tokens-per-minute efficiency ratios.
var g_run_start_ns: i128 = 0;

/// the elapsed milliseconds since g_run_start_ns, or 0 when no run started
fn runElapsedMs(io: std.Io) u64 {
    if (g_run_start_ns == 0) return 0;
    const now = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    const d = now - g_run_start_ns;
    if (d <= 0) return 0;
    return @intCast(@divTrunc(d, std.time.ns_per_ms));
}

/// " · Xs wall · Y out/min · Z ans/min" — or "" when no time has passed
/// (a run that read a cache and never streamed). The ratio counts what the
/// operator waits for: all output, and the answer-only rate that the
/// efficiency story is about when the server reported a thinking split.
fn fmtRate(ms: u64, out: u64, reasoning: u64) []const u8 {
    if (ms == 0) return "";
    const secs = @divTrunc(ms, 1000);
    const out_per_min = @divTrunc(out * 60_000, ms);
    if (reasoning > 0) {
        const ans = out -| reasoning;
        const ans_per_min = @divTrunc(ans * 60_000, ms);
        return std.heap.page_allocator.print(" · {d}s wall · {d} out/min · {d} ans/min", .{ secs, out_per_min, ans_per_min }) catch "";
    }
    return std.heap.page_allocator.print(" · {d}s wall · {d} out/min", .{ secs, out_per_min }) catch "";
}

fn fmtRunRate(io: std.Io, out: u64, reasoning: u64) []const u8 {
    return fmtRate(runElapsedMs(io), out, reasoning);
}

fn printTotals(eng: *engine.Engine, http: *client.HttpClientPost) void {
    const t = eng.totals.*;
    // round-5: these two prints used to leak — same shape fixed in
    // uiToolFinish; the strings are consumed by eprint below, then freed
    const sav = if (t.tool_raw_bytes > 0)
        std.heap.page_allocator.print(" · {d} raw-cut → {d} shown bytes", .{ t.tool_raw_bytes, t.tool_shown_bytes }) catch ""
    else
        "";
    defer if (sav.len > 0) std.heap.page_allocator.free(sav);
    const est = if (t.estimated_calls > 0)
        std.heap.page_allocator.print(" · {d} estimated", .{t.estimated_calls}) catch ""
    else
        "";
    defer if (est.len > 0) std.heap.page_allocator.free(est);
    const think = if (t.reasoning_out > 0)
        std.heap.page_allocator.print(" ({d} thinking)", .{t.reasoning_out}) catch ""
    else
        "";
    defer if (think.len > 0) std.heap.page_allocator.free(think);
    const rate = fmtRunRate(g_io_for_print, t.out, t.reasoning_out);
    defer if (rate.len > 0) std.heap.page_allocator.free(rate);
    eprint("this run: {d} calls · {d} requests sent · {d} uncached-in + {d} cached-in · {d} out{s} · {d} total{s}{s}{s}\n", .{
        t.calls,
        http.requestsSent(),
        t.uncached_in,
        t.cached_in,
        t.out,
        think,
        t.total_tokens,
        rate,
        sav,
        est,
    });
}

/// Builtins, in registry order — the request prefix caches on this order.
const BUILTIN_NAMES = [_][]const u8{ "shell", "read_file", "write_file", "apply_patch", "ask_user", "grep", "list_skills", "read_skill" };

fn containsStr(hay: []const []const u8, n: []const u8) bool {
    for (hay) |x| if (std.mem.eql(u8, x, n)) return true;
    return false;
}

// the process-wide cancel flag (signal handler flips it; turn checks) ----

/// set once in main for Debug builds; the run arena sits on the
/// tracker and is torn down at exit, so the leak report names only
/// allocations that escaped the arena. SafeAllocator (0.17) replaces
/// the DebugAllocator spelling.
var g_debug_alloc: ?std.heap.SafeAllocator = null;
var g_debug_arena: ?std.heap.ArenaAllocator = null;

var g_cancel = std.atomic.Value(bool).init(false);
var g_signals_seen = std.atomic.Value(u32).init(0);
/// first SIGTERM: the flushed-143 exit request; the exec run arm
/// consumes it when it writes the end row
var g_term_seen = std.atomic.Value(bool).init(false);

fn onSigint(_: std.c.SIG) callconv(.c) void {
    if (g_signals_seen.fetchAdd(1, .monotonic) >= 1) {
        // an operator who hits Ctrl-C twice means it: leave at once
        std.process.exit(130);
    }
    g_cancel.store(true, .monotonic);
}

fn onSigterm(_: std.c.SIG) callconv(.c) void {
    if (g_signals_seen.fetchAdd(1, .monotonic) >= 1) {
        // the operator insists: leave at once, code matching the signal
        std.process.exit(143);
    }
    // one TERM: cancel the turn; the run arm writes the end row and
    // exits 143
    g_term_seen.store(true, .monotonic);
    g_cancel.store(true, .monotonic);
}

fn installSignalHandlers() void {
    var sa_i = std.mem.zeroes(std.c.Sigaction);
    sa_i.handler = .{ .handler = &onSigint };
    sa_i.flags = 0;
    _ = std.c.sigaction(std.c.SIG.INT, &sa_i, null);
    var sa_t = std.mem.zeroes(std.c.Sigaction);
    sa_t.handler = .{ .handler = &onSigterm };
    sa_t.flags = 0;
    _ = std.c.sigaction(std.c.SIG.TERM, &sa_t, null);
}

/// The two ToolRule arrays in the shapes policy wants (config cannot import
/// policy — cycle — so main converts the loaded declarations).
fn policyCfgFromDecls(a: Allocator, decls: ?*const config.PolicyDecls) !policy.PolicyCfg {
    if (decls) |d| {
        var trs: std.ArrayList(policy.ToolRule) = .empty;
        for (d.tool_rules) |t| try trs.append(a, .{ .tool = t.tool, .path = t.path, .decision = t.decision });
        var rs: std.ArrayList(policy.Rule) = .empty;
        for (d.rules) |r| try rs.append(a, .{ .pattern = r.pattern, .decision = r.decision });
        return .{ .rules = try rs.toOwnedSlice(a), .tool_rules = try trs.toOwnedSlice(a) };
    }
    return .{};
}

/// config [[check]] entries → the richer checks.zig shape.
fn toChecksCfgs(a: Allocator, list: []const config.CheckCfg) ![]checks.CheckCfg {
    var out: std.ArrayList(checks.CheckCfg) = .empty;
    for (list) |c| {
        const kind = checks.CheckKind.parse(c.kind) orelse return error.BadKind;
        try out.append(a, .{ .name = c.name, .kind = kind, .command = c.command, .timeout_s = c.timeout_s });
    }
    return out.toOwnedSlice(a);
}

// how-to render closure (text-tool body for probes shaped `name {json}`) ----

var g_text_tools_howto: []const tools_text.TextTool = &.{};

fn howToRenderStatic(name: []const u8, args: *const std.json.Value, err: *[]const u8) ?[]const u8 {
    for (g_text_tools_howto) |*t| {
        if (std.mem.eql(u8, t.name, name)) {
            // the render buffer is page_allocator scratch — the old
            // failure paths dropped `out` unfreed (process-lifetime leak)
            var out: std.ArrayList(u8) = .empty;
            const av: ?std.json.Value = args.*;
            tools_text.render(t, std.heap.page_allocator, av, null, tools_text.textAskEnv, &out) catch {
                out.deinit(std.heap.page_allocator);
                err.* = "render failed";
                return null;
            };
            return out.toOwnedSlice(std.heap.page_allocator) catch {
                out.deinit(std.heap.page_allocator);
                return null;
            };
        }
    }
    return null;
}

// runExec (Commands::Exec arm + the shared startup tail) ----

pub const RunError = error{ Exit, Usage };

fn run(
    a: Allocator,
    io: std.Io,
    cli: Cli,
    cwd0: []const u8,
    parent_env: *const std.process.Environ.Map,
) !u8 {
    // config file (explicit path wins: file + flag override); env layer in
    const explicit = if (cli.config_file) |p| p else null;
    const load = try config.loadWith(a, io, explicit, config.processEnv, null, checks_validate);
    var cfg: config.Config = switch (load) {
        .ok => |c| c,
        .err => |msg| {
            // config::load failures print `Error: {message}` and exit 1, not usage-2
            eprint("Error: {s}\n", .{msg});
            return 1;
        },
    };
    try applyFlagOverrides(a, &cfg, cli);
    if (try config.validateAfterFlags(a, cfg, checks_validate)) |msg| {
        eprint("Error: {s}\n", .{msg});
        return 1;
    }

    // resolve enabled MCP servers BEFORE print: --print-config --mcp bogus
    // must fail 2 like every other unknown-server path
    const enabled = try resolveMcpServers(a, &cfg, cli);

    // text tool files: load, dupes, builtin collisions — before the print
    var text_list: std.ArrayList(tools_text.TextTool) = .empty;
    {
        var seen: std.ArrayList([]const u8) = .empty;
        for (cfg.tool_paths) |p| {
            var em: std.ArrayList(u8) = .empty;
            const tt = tools_text.loadTextTool(a, io, p, &cfg.tuning, &em) catch {
                eprint("error: --tool: {s}\n", .{em.items});
                return 2;
            };
            for (seen.items) |n| {
                if (std.mem.eql(u8, n, tt.name)) {
                    eprint("error: --tool: duplicate tool name `{s}`\n", .{tt.name});
                    return 2;
                }
            }
            for (BUILTIN_NAMES) |b| {
                if (std.mem.eql(u8, b, tt.name)) {
                    eprint("error: --tool: `{s}` collides with a builtin tool\n", .{tt.name});
                    return 2;
                }
            }
            try seen.append(a, tt.name);
            try text_list.append(a, tt);
        }
    }
    // a body that splits into several chain segments needs one [[policy.rules]]
    // entry EACH — say so while the author is still reading startup output.
    // `segments` drops the empty tail: counting it
    // would warn on 100% of tools.
    for (text_list.items) |*t| {
        const segs = policy.segments(a, t.body()) catch continue;
        defer a.free(segs);
        if (segs.len > 1) {
            var preview: std.ArrayList(u8) = .empty;
            for (segs, 0..) |sg, i| {
                if (i > 0) try preview.appendSlice(a, " | ");
                const first3 = firstWords(sg, 3);
                try preview.appendSlice(a, if (std.mem.trim(u8, sg, " \t").len > first3.len)
                    try a.print("{s}...", .{first3})
                else
                    first3);
            }
            eprint("warning: --tool `{s}` needs {d} [[policy.rules]] entries: its body splits into {d} segments, and exec requires EVERY one to match — {s}\n", .{ t.name, segs.len, segs.len, preview.items });
        }
    }
    g_text_tools_howto = text_list.items;

    // instructions + report schema (loads are startup errors, exit 2)
    const instructions = switch (try config.loadInstructions(a, io, cfg)) {
        .none => null,
        .ok => |t| t,
        .value => unreachable, // instructions never parses as JSON
        .err => |msg| {
            eprint("error: --instructions: {s}\n", .{msg});
            return 2;
        },
    };
    const report_schema: ?std.json.Value = switch (try config.loadReportSchema(a, io, cfg)) {
        .none => null,
        .value => |v| v,
        .ok => |msg| {
            eprint("error: --report-schema: {s}\n", .{msg});
            return 2;
        },
        .err => |msg| {
            eprint("error: --report-schema: {s}\n", .{msg});
            return 2;
        },
    };

    // check-file tables join the config file's (bad file → 2)
    for (cli.check_file) |f| {
        const added = checks.loadFile(a, f) catch {
            eprint("error: --check-file: cannot parse {s}\n", .{f});
            return 2;
        };
        var conv: std.ArrayList(config.CheckCfg) = .empty;
        for (added) |c| try conv.append(a, .{ .name = c.name, .kind = c.kind.asStr(), .command = c.command, .timeout_s = c.timeout_s });
        cfg.checks = try concatAny(a, config.CheckCfg, cfg.checks, conv.items);
    }
    if (checks.validate(try toChecksCfgs(a, cfg.checks))) |msg| {
        eprint("error: check: {s}\n", .{msg});
        return 2;
    }
    if (report_schema != null) {
        for (text_list.items) |t| {
            if (std.mem.eql(u8, t.name, tools.report_name)) {
                eprint("error: --tool: `{s}` is reserved for the report tool\n", .{tools.report_name});
                return 2;
            }
        }
    }

    if (cli.print_config) {
        var names: std.ArrayList([]const u8) = .empty;
        for (BUILTIN_NAMES) |b| try names.append(a, b);
        if (cfg.jooksupoiss) try names.append(a, jooksupoiss.tool_name);
        for (text_list.items) |t| try names.append(a, t.name);
        for (cfg.mcp_servers) |n| {
            if (containsStr(names.items, n)) continue; // enabled-but-not-fetching: print the server, not a dial
            try names.append(a, try a.print("<tools of MCP server `{s}`>", .{n}));
        }
        // resolve the key so a file+env conflict surfaces here too (the dump
        // is the config-truth surface; fail closed on a conflict).
        var pc_cfg = cfg;
        if (cfg.configuredBaseWith(a, config.processEnv, null)) |b| {
            if (b) |bb| {
                pc_cfg.resolveApiKey(a, io, bb.value, config.processEnv, null) catch |e| switch (e) {
                    error.ApiKeyMissing => {},
                    else => {
                        eprint("Error: {s}\n", .{try resolveKeyMsg(a, &pc_cfg, e)});
                        return 1;
                    },
                };
                if (config.api_key_file_warn(a, &pc_cfg, io)) |w| eprint("{s}\n", .{w});
            }
        } else |_| {}
        const dump = try config.resolvedToml(a, pc_cfg, config.processEnv, null, cwd0, names.items);
        printText(&.{ .io = io }, dump);
        // the one thing the dump cannot show: whether the key goes cleartext
        if (cfg.configuredBaseWith(a, config.processEnv, null)) |b| {
            if (b) |bb| {
                if (pc_cfg.apiKeyForWith(bb.value, config.processEnv, null)) |key| {
                    if (config.cleartextKeyWarning(bb.value, key)) |w| eprint("{s}\n", .{w});
                } else |_| {}
            }
        } else |_| {}
        return 0;
    }

    if (cli.how_to) |probe| {
        const pcfg = try policyCfgFromDecls(a, cfg.policy);
        const dir = try config.sessionDirOf(a, cfg, cwd0, config.processEnv, null);
        var pol = try policy.Policy.init(a, pcfg, false);
        _ = pol.forExec(false);
        pol.setShellOpen(shellOpenFrom(cfg));
        _ = pol.withSessionDir(dir);
        _ = pol.withRootCanon(cwd0);
        if (try config.keyFilePath(a, cfg, cwd0)) |kp| {
            _ = pol.withKeyPath(kp);
            if (config.keyFileNlink(kp, io)) |nl| _ = pol.withKeyNlink(nl);
        }
        const ans = policy.howTo(&pol, a, probe, cwd0, howToRenderStatic) catch |e| switch (e) {
            error.EmptyProbe => {
                eprint("error: --how-to: empty probe\n", .{});
                return 2;
            },
            error.NotValidJson => {
                eprint("error: --how-to: not valid JSON\n", .{});
                return 2;
            },
            error.UnclosedJson => {
                eprint("error: --how-to: the JSON after the tool name is not closed\n", .{});
                return 2;
            },
            error.RenderFailed => {
                eprint("error: --how-to: {s}\n", .{policy.last_howto_render_err});
                return 2;
            },
            else => {
                eprint("error: --how-to: cannot answer probe\n", .{});
                return 2;
            },
        };
        var cst2 = ConsoleState{ .io = io };
        _ = &cst2;
        const rendered = try ans.render(a);
        outLn(&cst2, "{s}", .{rendered});
        return 0;
    }

    if (!cli.has_cmd) {
        eprint("Error: no subcommand: try exec, repl, sessions, acp, help, or --print-config\n", .{});
        return 1;
    }
    switch (cli.mode) {
        // F20: every explicit `return 1` below prints its reason first, but
        // an UNHANDLED error escaping these calls exits 1 through the
        // runtime's wrapMain print — a print that was observed missing once
        // (ZQ campaign q-t1: silent exit=1 mid-run, nothing captured).
        // kabli owns the diagnostic: catch here, name the error, exit 1.
        .exec => return runExec(a, io, cli, cfg, enabled, text_list.items, instructions, report_schema, parent_env, cwd0) catch |e| {
            eprint("Error: exec failed: {s}\n", .{@errorName(e)});
            eprintErrorTrace();
            return 1;
        },
        .repl => return runRepl(a, io, cli, cfg, enabled, text_list.items, instructions, report_schema, parent_env, cwd0) catch |e| {
            eprint("Error: repl failed: {s}\n", .{@errorName(e)});
            eprintErrorTrace();
            return 1;
        },
        .sessions => return printSessions(a, io, cfg, cwd0, true),
        .acp => return runAcp(a, io, cli, cfg, enabled, text_list.items, parent_env, cwd0) catch |e| {
            eprint("Error: acp failed: {s}\n", .{@errorName(e)});
            eprintErrorTrace();
            return 1;
        },
        .help => {
            const topic = try runHelp(a, cli.topic, true);
            if (topic) |t| outRaw(&.{ .io = io }, t);
            return 0;
        },
    }
}

fn concatAny(a: Allocator, comptime T: type, x: []const T, y: []const T) ![]T {
    if (y.len == 0) return @constCast(x);
    if (x.len == 0) return @constCast(y);
    return try std.mem.concat(a, T, &.{ x, y });
}

fn checks_validate(list: []const config.CheckCfg) ?[]const u8 {
    const a = std.heap.page_allocator;
    const conv = toChecksCfgs(a, list) catch return "bad check kind";
    return checks.validate(conv);
}

fn firstWords(s: []const u8, n: usize) []const u8 {
    var it = std.mem.tokenizeScalar(u8, s, ' ');
    var count: usize = 0;
    var last_end: usize = 0;
    while (it.next()) |w| : (count += 1) {
        last_end = @intFromPtr(w.ptr) + w.len - @intFromPtr(s.ptr);
        if (count + 1 >= n) break;
    }
    if (count == 0) return s;
    return s[0..@min(last_end, s.len)];
}

fn resolveMcpServers(a: Allocator, cfg: *config.Config, cli: Cli) ![]config.McpDecl {
    _ = cli; // --mcp unioned into cfg.mcp_servers by applyFlagOverrides
    var out: std.ArrayList(config.McpDecl) = .empty;
    for (cfg.mcp_servers) |name| {
        var found: ?config.McpDecl = null;
        for (cfg.mcp) |d| {
            if (std.mem.eql(u8, d.name, name)) found = d;
        }
        if (found) |d| {
            try out.append(a, d);
        } else {
            var decls: std.ArrayList([]const u8) = .empty;
            for (cfg.mcp) |d| decls.append(a, d.name) catch {};
            std.mem.sort([]const u8, decls.items, {}, struct {
                fn lt(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.lt);
            if (cfg.mcp.len == 0) {
                eprint("error: --mcp: no server named `{s}` in the config file (none are declared; add [mcp.<name>])\n", .{name});
            } else {
                eprint("error: --mcp: no server named `{s}` in the config file (declared: ", .{name});
                for (decls.items, 0..) |d, i| {
                    if (i > 0) eprint(", ", .{});
                    eprint("{s}", .{d});
                }
                eprint(")\n", .{});
            }
            return error.Usage; // main maps Usage → exit 2
        }
    }
    return out.toOwnedSlice(a);
}
fn runExec(
    a: Allocator,
    io: std.Io,
    cli: Cli,
    cfg: config.Config,
    enabled_mcp: []config.McpDecl,
    text_tools: []tools_text.TextTool,
    instructions: ?[]const u8,
    report_schema: ?std.json.Value,
    parent_env: *const std.process.Environ.Map,
    cwd0: []const u8,
) !u8 {
    _ = cwd0;
    g_run_start_ns = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    // flags that need companions fail at once (exec help documents these)
    if (cli.report_out != null and report_schema == null) {
        eprint("error: --report-out needs --report-schema\n", .{});
        return 2;
    }
    if (cli.checks_out != null and cfg.checks.len == 0) {
        eprint("error: --checks-out needs checks (--check-file or [[check]])\n", .{});
        return 2;
    }
    // The report file exists only if THIS run delivered a report: a file
    // left by an earlier run would be read as this run's answer.
    if (cli.report_out) |p| {
        if (std.Io.Dir.cwd().statFile(io, p, .{}) catch null) |_| {
            std.Io.Dir.cwd().deleteFile(io, p) catch |e| {
                eprint("error: --report-out {s}: {s}\n", .{ p, @errorName(e) });
                return 2;
            };
        }
    }
    const prompt: []const u8 = blk: {
        if (cli.prompt) |pp| break :blk pp;
        if (cli.prompt_file) |f| {
            if (std.mem.eql(u8, f, "-")) {
                var fin = std.Io.File.stdin();
                break :blk stdin_blk: {
                    var acc: std.ArrayList(u8) = .empty;
                    var chunk: [8192]u8 = undefined;
                    while (true) {
                        const n = fin.readStreaming(io, &.{&chunk}) catch |e| {
                            eprint("error: --prompt-file -: {s}\n", .{@errorName(e)});
                            return 2;
                        };
                        if (n == 0) break;
                        try acc.appendSlice(a, chunk[0..n]);
                    }
                    break :stdin_blk acc.items;
                };
            }
            break :blk std.Io.Dir.cwd().readFileAlloc(io, f, a, .limited(16 << 20)) catch |e| {
                eprint("error: --prompt-file {s}: {s}\n", .{ f, ioErrText(e) });
                return 2;
            };
        }
        return error.MissingPrompt; // unreachable: parseArgs validates earlier
    };
    if (std.mem.trim(u8, prompt, " \t\r\n").len == 0) {
        eprint("error: the prompt is empty\n", .{});
        return 2;
    }
    const yolo = yoloFrom(cli.yolo, cfg);
    const cwd = try resolveCwd(io, a, cli.cwd);
    // explicit skill files: bad files and duplicate names fail at startup
    const skills_res = try skills.loadSkills(a, cfg.skill_paths);
    const skill_list = switch (skills_res) {
        .ok => |l| l,
        .err => |msg| {
            eprint("error: --skill: {s}\n", .{msg});
            return 2;
        },
    };
    const sdir = try config.sessionDirOf(a, cfg, cwd, config.processEnv, null);

    // endpoint: loud when unconfigured, never a silent remote
    const ep_opt = try cfg.requireEndpoint(a, config.processEnv, null);
    if (ep_opt == null) {
        const has_base = (try cfg.configuredBaseWith(a, config.processEnv, null)) != null;
        const why = if (has_base) try config.noModelMsg(a) else try config.noEndpointMsg(a);
        eprint("Error: {s}\n", .{why});
        return 1;
    }
    const ep = ep_opt.?;

    const sh = try a.create(tools_shell.Shell);
    sh.* = .{ .parent_environ = parent_env };
    const reg = buildRegistry(a, io, cfg, text_tools, enabled_mcp, report_schema, parent_env) catch |e| switch (e) {
        error.Usage => return 2,
        else => return e,
    };
    const has_mcp = reg.has_mcp;

    var sess = try agent.Session.withInstructionsMode(a, cwd, reg.tool_names, skill_list, instructions, has_mcp, shellOpenFrom(cfg));
    defer sess.deinit(a);

    // a first request that cannot fit is a startup error; a prompt above the
    // threshold only warns (the opening messages are never summarized)
    var exec_cfg = cfg;
    exec_cfg.base_url = ep.base;
    exec_cfg.model = ep.model;
    const tj = try engine.buildToolsJson(a, reg.items);
    switch (try compact.checkPromptFit(a, exec_cfg, sess.messages.items, prompt, tj)) {
        .fits => {},
        .never_compacts => |nc| eprint(
            "warning: the prompt is ~{d} tokens, above the compaction threshold of {d}. The opening messages are never summarized, so compaction cannot bring the history back under it. Pass paths and let the model read them with read_file. (Estimate: bytes/4; set --context-window to the model's real window.)\n",
            .{ nc.prompt, nc.threshold },
        ),
        .too_big => |tb| {
            eprint(
                "error: the first request is estimated at ~{d} tokens (system message, instructions, prompt, tool schemas and max_tokens), above context_window {d}. Shorten the prompt, or pass paths and let the model read them with read_file. (Estimate: bytes/4; set --context-window to the model's real window.)\n",
                .{ tb.request, tb.window },
            );
            return 2;
        },
    }

    // the prompt budget: the fixed prompt (system message + tool
    // definitions) must stay under the declared byte budget, measured on the
    // serialized request as sent.
    switch (try compact.checkPromptBudget(a, sess.messages.items[0], tj, cfg.tuning.prompt_budget_bytes)) {
        .fits => {},
        .over => |ob| {
            const src: []const u8 = if (cfg.sources.lookup("prompt_budget_bytes")) |s2| s2.as_str() else "default";
            eprint(
                "error: the fixed prompt (system message + tool definitions) is {d} bytes serialized, over the declared prompt budget {d} ([tuning] key prompt_budget_bytes, from {s}). A tool description is paid on every request; trim the descriptions or the instructions.\n",
                .{ ob.fixed, ob.budget, src },
            );
            return 2;
        },
    }

    // the session log: header row before anything else is written or sent
    if (contextWindowWarning(cfg)) |w| eprint("{s}", .{w});
    std.Io.Dir.cwd().createDirPath(io, sdir) catch {};
    const log_dir = std.Io.Dir.cwd().openDir(io, sdir, .{}) catch |e| {
        eprint("Error: session dir {s}: {s}\n", .{ sdir, @errorName(e) });
        return 1;
    };
    // the dir handle dies with the run — Rollout.start keeps only the
    // log FILE, so the dir closed right after (the old shape leaked one fd
    // per exec run)
    defer log_dir.close(io);
    var meta_map = try std.json.ObjectMap.init(a, &.{}, &.{});
    try meta_map.put(a, "model", .{ .string = ep.model });
    try meta_map.put(a, "base_url", .{ .string = ep.base });
    try meta_map.put(a, "mode", .{ .string = "exec" });
    try meta_map.put(a, "shell", .{ .string = cfg.shell.asStr() });
    try meta_map.put(a, "cwd", .{ .string = cwd });
    var roll = rollout.Rollout.start(a, io, log_dir, .{ .object = meta_map }) catch |e| {
        eprint("Error: cannot start the session log: {s}\n", .{@errorName(e)});
        return 1;
    };
    // the exec log's fd dies with the run
    defer roll.deinit(io);
    for (sess.messages.items) |m| roll.logMsg(io, m);

    // policy + run context
    const pcfg = try policyCfgFromDecls(a, cfg.policy);
    const pol = try a.create(policy.Policy);
    pol.* = try policy.Policy.init(a, pcfg, yolo);
    pol.setShellOpen(shellOpenFrom(cfg));
    _ = pol.forExec(cli.allow_unmatched);
    _ = pol.withSessionDir(sdir);
    _ = pol.withRootCanon(cwd);
    if (try config.keyFilePath(a, cfg, cwd)) |kp| {
        _ = pol.withKeyPath(kp);
        if (config.keyFileNlink(kp, io)) |nl| _ = pol.withKeyNlink(nl);
    }

    var ctx = engine.Engine.Ctx{
        .cwd = cwd,
        .tuning = cfg.tuning,
        .sources = cfg.sources,
        .mcp_tool_names = reg.mcp_names,
        .policy = pol,
        .skills = skill_list,
        .report = report_schema,
        .mcp_servers = enabled_mcp,
        .parent_env = parent_env,
    };
    if (cfg.checks.len > 0) {
        const st = try a.create(checks.ChecksState);
        st.* = .{ .specs = try toChecksCfgs(a, cfg.checks) };
        ctx.checks = st;
    }

    // fs gate bridging: engine.gateTool with the concrete ctx this run holds
    const GateBridge = struct {
        const Self = @This();
        eng: ?*engine.Engine = null,
        fn call(self: ?*anyopaque, al: Allocator, tool: []const u8, label: []const u8, path: []const u8) Allocator.Error!?engine.ToolResult {
            const g: *Self = @ptrCast(@alignCast(self));
            const e = g.eng orelse return null;
            return e.gateTool(al, tool, label, &.{path});
        }
    };

    // the credential rules (never a silent remote; loopback may have no key):
    // resolve the key ONCE (file or env); a file+env conflict is a startup
    // error that names both. apiKeyForWith below then reads the resolved key.
    var key_cfg = cfg;
    key_cfg.resolveApiKey(a, io, ep.base, config.processEnv, null) catch |e| {
        const msg = try resolveKeyMsg(a, &key_cfg, e);
        eprint("Error: {s}\n", .{msg});
        return 1;
    };
    const exec_key = key_cfg.apiKeyForWith(ep.base, config.processEnv, null) catch {
        const msg = try config.apiKeyMissingMsg(a, cfg.api_key_env orelse config.Config.DEFAULT_API_KEY_ENV);
        eprint("Error: {s}\n", .{msg});
        return 1;
    };
    if (config.api_key_file_warn(a, &key_cfg, io)) |w| eprint("{s}\n", .{w});
    if (config.cleartextKeyWarning(ep.base, exec_key)) |w| eprint("{s}\n", .{w});
    // the key has been read: clear the dumpable flag so a same-user shell
    // child cannot read it back out of /proc/<ppid>/environ (Linux).
    _ = hardenOnce();
    // the engine masks secrets from its cfg; carry the resolved key so a
    // file-sourced (or env) key is masked the same as before.
    exec_cfg.api_key_resolved = key_cfg.api_key_resolved;

    const eng = try a.create(engine.Engine);
    const gb = try a.create(GateBridge);
    const fctx = try a.create(tools_fs.FsCtx);
    fctx.* = .{ .cwd = cwd, .tuning = cfg.tuning, .io = io, .gate = GateBridge.call, .gate_ctx = gb };
    gb.* = .{ .eng = eng };
    const cst = try a.create(ConsoleState);
    cst.* = .{ .io = io };
    const ui = try a.create(engine.Ui);
    ui.* = consoleUi(cst);
    const http = try a.create(client.HttpClientPost);
    http.* = client.HttpClientPost.init(a, io, exec_key, cfg.tuning);
    armDump(a, sdir, exec_key);
    _ = http.withSessionId(client.newSessionId(a) catch "fixed-session");
    const iface = try a.create(client.StreamPost);
    iface.* = http.streamPostIface();

    // per-run accounting storage, bound into the engine
    const run_totals = try a.create(wire.Totals);
    run_totals.* = .{};
    const run_usage = try a.create(?wire.Usage);
    run_usage.* = null;

    eng.* = .{
        .alloc = a,
        .totals = run_totals,
        .usage = run_usage,
        .cfg = &exec_cfg,
        .model = ep.model,
        .base_url = ep.base,
        .post = iface,
        .io = io,
        .rollout_ref = &roll,
        .mode = .exec,
        .ui = ui,
        .cancel = &g_cancel,
        .show_thinking = true,
        .session_dir = sdir,
        .budget = .{
            .max_steps = cfg.maxStepsOrDefault(),
            .max_cont = cfg.maxContinuationsOrDefault(),
            .max_tokens = cfg.maxTokensOrDefault(),
        },
        .ctx = ctx,
        .shell_ctx = sh,
        .fs_ctx = fctx,
        .skills_ctx = null, // skills arrive by value in ctx.skills
        .mcp_ctx = reg.sessions,
    };

    eprint("{s}", .{try execSummary(a, yolo, cli.allow_unmatched, pcfg.tool_rules.len, report_schema != null)});
    if (shellOpenFrom(cfg)) {
        const w = shellOpenWarning(openNeedsKeyCaveat(exec_key.len > 0));
        eprint("{s}", .{w});
        roll.noteShellMode(io, w);
    }

    installSignalHandlers();
    const stop = agent.runTurn(a, eng, &sess, reg.items, prompt) catch |e| {
        // ordering: note_end → (writes skipped: nothing was
        // delivered) → totals → then the Debug-style tail (`Error: {:#}`)
        // the cancelled arm below writes its own end row — never two
        // NOT dead: the flag-set path turns a mid-stream cancel into a
        // `.cancelled` Stop inside turn, but a transport-layer
        // `error.Cancelled` (e.g. the timeout bailout) can reach here with
        // the flag clear, and must still emit the cancelled end row below.
        if (e != error.Cancelled) roll.noteEnd(io, "error", 1, reportPresence(eng));
        printTotals(eng, http);
        if (http.last_transport_chain_block) |ch| {
            eprint("Error: {s}\n", .{ch});
        } else if (e == error.Cancelled) {
            eprint("\n [interrupted — shell reset]\n", .{});
            sh.reset(io);
            // a TERM-driven abort exits 143, a Ctrl-C 130 — one end
            // row either way
            roll.noteEnd(io, "cancelled", if (g_term_seen.load(.monotonic)) 143 else 130, reportPresence(eng));
            printTotals(eng, http);
            eprint("[session {s}]\n", .{roll.id});
            return @intCast(execOutcome(.cancelled, g_term_seen.load(.monotonic)).code);
        } else {
            // dump the failed request for ANY error class, not just a
            // rejected POST: a stall/transport cut is exactly what a
            // diagnostic needs, and it used to leave nothing.
            dumpWireFailure(io, sdir, roll.id, ep.base, http.last_request_body, http.lastHttpError(), exec_key);
            eprint("{s}", .{try postErrorLine(a, ep.base, e, http.lastHttpError())});
        }
        return 1;
    };

    const code = execOutcome(stop, g_term_seen.load(.monotonic));
    if (stop == .cancelled) {
        // Err(()): the interrupted exec prints the reset note
        // INSTEAD of the generic not-finished line
        eprint("\n [interrupted — shell reset]\n", .{});
        sh.reset(io);
    } else if (code.code != 0) eprint("exec: not finished — {s} (exit {d})\n", .{ code.label, code.code });
    roll.noteEnd(io, stop.name(), code.code, reportPresence(eng));
    printTotals(eng, http);
    eprint("[session {s}]\n", .{roll.id});

    if (cli.report_out) |p| {
        if (eng.ctx.reported) |rep| {
            var buf: std.ArrayList(u8) = .empty;
            var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
            defer aw.deinit();
            var str = std.json.Stringify{ .writer = &aw.writer };
            // keys sort: the file's keys sort at every
            // level, insertion order does not survive it
            str.write(try rollout.deepSort(a, rep)) catch {};
            try aw.writer.flush();
            const line = try a.print("{s}\n", .{aw.written()});
            std.Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = line }) catch |e| {
                eprint("error: --report-out {s}: {s}\n", .{ p, @errorName(e) });
                return 1;
            };
        }
    }
    if (cli.checks_out) |p| {
        if (eng.ctx.checks) |st| {
            const detail = try st.detailJson(a, cfg.tuning.shell_inflight_chars);
            // keys sort: the file's keys are sorted at
            // every level, insertion order does not survive it
            var buf: std.ArrayList(u8) = .empty;
            var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
            defer aw.deinit();
            var str = std.json.Stringify{ .writer = &aw.writer };
            str.write(try rollout.deepSort(a, detail)) catch {};
            try aw.writer.flush();
            const line = try a.print("{s}\n", .{aw.written()});
            std.Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = line }) catch |e| {
                eprint("error: --checks-out {s}: {s}\n", .{ p, @errorName(e) });
                return 1;
            };
        }
    }
    return @intCast(code.code);
}

// The process entry. ----

// P3 — repl (plain-stdin Prompter: no line editing, no history load; these are the two documented rustyline losses. Everything else is 1:1). ----

fn outErr2(io: std.Io, m: []const u8) void {
    var st = ConsoleState{ .io = io };
    outErr(&st, m);
}

fn stripHome(path: []const u8) []const u8 {
    const home = config.processEnv(null, "HOME") orelse return path;
    if (std.mem.startsWith(u8, path, home)) {
        const rest = path[home.len..];
        if (rest.len == 0) return "~";
        if (rest[0] == '/') return rest[1..];
    }
    return path;
}

fn consoleUiRepl(io: std.Io) engine.Ui {
    if (g_console_state == null) {
        g_console_state = std.heap.page_allocator.create(ConsoleState) catch unreachable;
    }
    g_console_state.?.* = .{ .io = io };
    return .{
        .self = @ptrCast(g_console_state.?),
        .onToken = uiToken,
        .onThinking = uiThink,
        .onTextDone = uiTextDone,
        .onToolStart = uiToolStart,
        .onToolResult = uiToolFinish,
        .onToolTruncated = uiTruncated,
        .onResultCapped = uiCapped,
        .onNote = uiNote,
        .onApproveCall = uiApproveRepl,
        .onAsk = uiAskRepl,
    };
}
var g_console_state: ?*ConsoleState = null;

const Slash = enum { quit, cont, compact, resume_turn };

fn handleSlash(
    a: Allocator,
    io: std.Io,
    cmdline: []const u8,
    cfg: config.Config,
    ep: struct { base: []const u8, model: []const u8, source: config.EndpointSource },
    eng: *engine.Engine,
    sess: *agent.Session,
    pol: *policy.Policy,
    roll: *rollout.Rollout,
    http: *client.HttpClientPost,
) !Slash {
    var it = std.mem.tokenizeScalar(u8, std.mem.trim(u8, cmdline, " "), ' ');
    const cmd = it.next() orelse "";
    if (std.mem.eql(u8, cmd, "quit") or std.mem.eql(u8, cmd, "q") or std.mem.eql(u8, cmd, "exit")) return .quit;
    if (std.mem.eql(u8, cmd, "continue")) return .resume_turn;
    if (std.mem.eql(u8, cmd, "compact")) return .compact;
    if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "h")) {
        outLn2(io, "/cd <dir> /sessions /yolo /status /compact /continue /quit — anything else goes to the agent\n");
        return .cont;
    }
    if (std.mem.eql(u8, cmd, "cd")) {
        if (it.next()) |d| {
            const joined = if (std.fs.path.isAbsolute(d))
                try a.dupe(u8, d)
            else
                try std.fs.path.join(a, &.{ eng.ctx.cwd, d });
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            if (std.Io.Dir.cwd().realPathFile(io, joined, &buf)) |n| {
                // the arena owns the new cwd (eng.ctx.cwd outlives this frame)
                const abs = try a.dupe(u8, buf[0..n]);
                eng.ctx.cwd = abs;
                if (eng.fs_ctx) |fc| {
                    const f: *tools_fs.FsCtx = @ptrCast(@alignCast(fc));
                    f.cwd = abs;
                }
                const note_txt = try a.print("[cwd is now {s}]", .{abs});
                const note = wire.ChatMessage.user(note_txt);
                try sess.messages.append(a, note);
                roll.logMsg(io, note);
                outLn2(io, try a.print("cwd → {s}\n", .{abs}));
            } else |_| {
                outLn2(io, try a.print("bad dir: FileNotFound\n", .{}));
            }
        } else {
            outLn2(io, try a.print("cwd is {s}\n", .{eng.ctx.cwd}));
        }
        return .cont;
    }
    if (std.mem.eql(u8, cmd, "yolo")) {
        pol.setYolo(!pol.yolo);
        outLn2(io, if (pol.yolo)
            "yolo ON (commands auto-allowed)\n"
        else
            "yolo off (ask again)\n");
        return .cont;
    }
    if (std.mem.eql(u8, cmd, "status")) {
        const est = compact.estTokens(sess.messages.items);
        const src_txt = switch (ep.source) {
            .file => "config file",
            .env => "environment",
        };
        const cw = cfg.contextWindowOrDefault();
        outLn2(io, try a.print(
            "model {s} @ {s} ({s}) · cwd {s} · ~{d} tok · {d}% of {d} · {d} messages\n",
            .{ ep.model, ep.base, src_txt, eng.ctx.cwd, est, est * 100 / @max(cw, 1), cw, sess.messages.items.len },
        ));
        if (eng.usage.*) |u| {
            const think = if (u.reasoning() > 0) try a.print(" ({d} thinking)", .{u.reasoning()}) else "";
            outLn2(io, try a.print(
                "last call: {d} uncached-in + {d} cached-in · {d} out{s}{s}\n",
                .{ u.uncachedInput(), u.cached(), u.completion_tokens, think, if (u.estimated) " (estimate)" else "" },
            ));
        } else {
            outLn2(io, "last call: (no usage reported yet)\n");
        }
        outLn2(io, try a.print("shell gate: {s}\n", .{if (pol.shell_open) "open (deny rules, key check and file-tool gate still bind)" else "gated"}));
        if (eng.totals.*.calls > 0) {
            const sav = if (eng.totals.tool_raw_bytes > 0)
                try a.print(" · {d} raw-cut → {d} shown bytes", .{ eng.totals.*.tool_raw_bytes, eng.totals.*.tool_shown_bytes })
            else
                "";
            const think = if (eng.totals.*.reasoning_out > 0)
                try a.print(" ({d} thinking)", .{eng.totals.*.reasoning_out})
            else
                "";
            outLn2(io, try a.print(
                "this run: {d} calls · {d} requests sent · {d} uncached-in + {d} cached-in · {d} out{s} · {d} total{s}\n",
                .{ eng.totals.*.calls, http.requestsSent(), eng.totals.*.uncached_in, eng.totals.*.cached_in, eng.totals.*.out, think, eng.totals.*.total_tokens, sav },
            ));
        }
        return .cont;
    }
    if (std.mem.eql(u8, cmd, "sessions")) {
        const dir = try config.sessionDirOf(a, cfg, eng.ctx.cwd, config.processEnv, null);
        const list = rollout.listSessions(a, io, dir) catch &.{};
        for (list[0..@min(15, list.len)]) |ss| {
            outLn2(io, try a.print("{s:<24} {d:>4} turns {s}\n", .{ ss.id, ss.turns, ss.first_user }));
        }
        return .cont;
    }
    outLn2(io, try a.print("unknown {s} — /help\n", .{cmd}));
    return .cont;
}

fn runAcp(
    a: Allocator,
    io: std.Io,
    cli: Cli,
    cfg: config.Config,
    enabled_mcp: []config.McpDecl,
    text_tools: []tools_text.TextTool,
    parent_env: *const std.process.Environ.Map,
    cwd0: []const u8,
) !u8 {
    _ = cwd0;
    warnExecOnly(cfg);
    const yolo = yoloFrom(cli.yolo, cfg);
    const cwd = try resolveCwd(io, a, cli.cwd);
    // report schema & instructions load INSIDE serve, and failures
    // propagate as `Error: …` + exit 1 there, not the startup-exit-2
    const report_schema: ?std.json.Value = switch (try config.loadReportSchema(a, io, cfg)) {
        .none => null,
        .value => |v| v,
        .ok => |x| {
            _ = x;
            eprint("Error: --report-schema: (ok not expected here)\n", .{});
            return 1;
        },
        .err => |m| {
            eprint("Error: --report-schema: {s}\n", .{m});
            return 1;
        },
    };
    const instructions: ?[]const u8 = switch (try config.loadInstructions(a, io, cfg)) {
        .none => null,
        .ok => |t| t,
        .value => |x| {
            _ = x;
            eprint("Error: --instructions: unexpected json\n", .{});
            return 1;
        },
        .err => |m| {
            eprint("Error: --instructions: {s}\n", .{m});
            return 1;
        },
    };
    const ep_opt = try cfg.requireEndpoint(a, config.processEnv, null);
    if (ep_opt == null) {
        const has_base = (try cfg.configuredBaseWith(a, config.processEnv, null)) != null;
        const why = if (has_base) try config.noModelMsg(a) else try config.noEndpointMsg(a);
        eprint("Error: {s}\n", .{why});
        return 1;
    }
    const ep = ep_opt.?;
    // resolve the key once; the ACP server reads api_key_resolved per prompt.
    // A file+env conflict fails startup, naming both.
    var key_cfg = cfg;
    key_cfg.resolveApiKey(a, io, ep.base, config.processEnv, null) catch |e| {
        const msg = try resolveKeyMsg(a, &key_cfg, e);
        eprint("Error: {s}\n", .{msg});
        return 1;
    };
    if (config.api_key_file_warn(a, &key_cfg, io)) |w| eprint("{s}\n", .{w});
    _ = hardenOnce();
    if (shellOpenFrom(cfg)) eprint("{s}", .{shellOpenWarning(openNeedsKeyCaveat(key_cfg.api_key_resolved != null))});
    const skills_res = skills.loadSkills(a, cfg.skill_paths) catch |e| {
        eprint("Error: --skill: {s}\n", .{@errorName(e)});
        return 1;
    };
    const skill_list = switch (skills_res) {
        .ok => |l| l,
        .err => |m| {
            eprint("Error: --skill: {s}\n", .{m});
            return 1;
        },
    };
    const reg = try buildRegistry(a, io, cfg, text_tools, enabled_mcp, report_schema, parent_env);

    const c = try a.create(acp.Conn);
    c.* = acp.Conn.init(a);
    const inbox = try a.create(acp.Inbox);
    inbox.* = .{};
    const smu = try a.create(acp.Spin);
    smu.* = .{};
    const reof = try a.create(std.atomic.Value(bool));
    reof.* = .init(false);

    const srv = try a.create(acp.Srv);
    const acp_sdir = try config.sessionDirOf(a, cfg, cwd, config.processEnv, null);
    armDump(a, acp_sdir, key_cfg.api_key_resolved orelse "");
    srv.* = .{
        .a = a,
        .io = io,
        .cfg = key_cfg,
        .reg = reg.items,
        .tool_names = reg.tool_names,
        .conn = c,
        .inbox = inbox,
        .smu = smu,
        .yolo_default = yolo,
        .shell_open_warning = if (shellOpenFrom(cfg)) shellOpenWarning(openNeedsKeyCaveat(key_cfg.api_key_resolved != null)) else "",
        .allow_escalation = cli.acp_allow_escalation,
        .base_cwd = cwd,
        .base_url = ep.base,
        .model = ep.model,
        .mcp_servers = enabled_mcp,
        .mcp_tool_names = reg.mcp_names,
        .has_mcp = reg.has_mcp,
        .skills = skill_list,
        .instructions = instructions,
        .report_schema = report_schema,
        .parent_env = parent_env,
        .reader_eof = reof,
        .sdir = acp_sdir,
        .max_frame_bytes = cfg.tuning.acp_max_frame_bytes,
    };
    tools_shell.spawnOrphanReaper();
    try acp.serve(srv);
    return 0;
}

fn runRepl(
    a: Allocator,
    io: std.Io,
    cli: Cli,
    cfg_in: config.Config,
    enabled_mcp: []config.McpDecl,
    text_tools: []tools_text.TextTool,
    instructions: ?[]const u8,
    report_schema: ?std.json.Value,
    parent_env: *const std.process.Environ.Map,
    cwd0: []const u8,
) !u8 {
    _ = cwd0;
    var cfg = cfg_in;
    warnExecOnly(cfg);
    const cwd_in = try resolveCwd(io, a, cli.cwd);
    const ep_opt = try cfg.resolveEndpoint(a, config.processEnv, null);
    if (ep_opt == null) {
        const has_base = (try cfg.configuredBaseWith(a, config.processEnv, null)) != null;
        const why = if (has_base) try config.noModelMsg(a) else try config.noEndpointMsg(a);
        outErr2(io, "==============================================================\n");
        outErr2(io, "NO MODEL ENDPOINT: ");
        outErr2(io, why);
        outErr2(io, "\n==============================================================\n");
        return 1;
    }
    const ep = ep_opt.?;
    cfg.resolveApiKey(a, io, ep.base, config.processEnv, null) catch |e| {
        outErr2(io, try a.print("Error: {s}\n", .{try resolveKeyMsg(a, &cfg, e)}));
        return 1;
    };
    if (config.api_key_file_warn(a, &cfg, io)) |w| outErr2(io, try a.print("{s}\n", .{w}));
    const exec_key = cfg.apiKeyForWith(ep.base, config.processEnv, null) catch {
        outErr2(io, try a.print("Error: {s}\n", .{try config.apiKeyMissingMsg(a, cfg.api_key_env orelse config.Config.DEFAULT_API_KEY_ENV)}));
        return 1;
    };
    if (config.cleartextKeyWarning(ep.base, exec_key)) |w| outErr2(io, try a.print("{s}\n", .{w}));
    _ = hardenOnce();
    if (shellOpenFrom(cfg)) outErr2(io, shellOpenWarning(openNeedsKeyCaveat(cfg.api_key_resolved != null)));

    const http = try a.create(client.HttpClientPost);
    http.* = client.HttpClientPost.init(a, io, exec_key, cfg.tuning);
    _ = http.withSessionId(client.newSessionId(a) catch "fixed-session");
    const iface = try a.create(client.StreamPost);
    iface.* = http.streamPostIface();

    const skills_res = try skills.loadSkills(a, cfg.skill_paths);
    const skill_list = switch (skills_res) {
        .ok => |l| l,
        .err => |msg| {
            eprint("error: --skill: {s}\n", .{msg});
            return 2;
        },
    };

    const reg = buildRegistry(a, io, cfg, text_tools, enabled_mcp, report_schema, parent_env) catch |e| switch (e) {
        error.Usage => return 2,
        else => return e,
    };

    var messages: std.ArrayList(wire.ChatMessage) = .empty;
    var resumed_from: ?[]const u8 = null;
    var cwd = cwd_in;
    if (cli.resume_id) |rid| {
        const sd = try config.sessionDirOf(a, cfg, cwd, config.processEnv, null);
        std.Io.Dir.cwd().createDirPath(io, sd) catch {};
        const ld = std.Io.Dir.cwd().openDir(io, sd, .{}) catch {
            outErr2(io, "Error: cannot open the sessions directory\n");
            return 1;
        };
        // the replay needs the dir only for the open; close it here
        // (the old shape leaked the fd on every resume)
        defer ld.close(io);
        rollout.Rollout.resumeRollout(a, io, ld, rid, &messages, null) catch |e| {
            // the two failures say different things: a bad charset is an
            // "invalid session id", a missing file is "no such session".
            // Collapsing both hid the typo diagnosis from the operator.
            if (e == error.BadId) {
                outErr2(io, try a.print("Error: invalid session id: \"{s}\" (letters, digits, '-' or '_' only)\n", .{rid}));
            } else {
                outErr2(io, try a.print("Error: no such session: {s} (see `kabli sessions`)\n", .{rid}));
            }
            return 1;
        };
        resumed_from = rid;
        if (instructions) |ins| {
            if (agent.resumedInstructionsDiffer(messages.items, ins)) {
                eprint("warning: --instructions {s} differs from the instructions this session was started with; it keeps the system message from its log\n", .{cfg.instructions orelse ""});
            }
        }
        if (rollout.restoreCwd(messages.items)) |c| cwd = c;
    } else {
        const pre = try agent.Session.withInstructionsMode(a, cwd, reg.tool_names, skill_list, instructions, reg.has_mcp, shellOpenFrom(cfg));
        for (pre.messages.items) |m| try messages.append(a, m);
    }

    // the prompt budget at repl startup too: same check, same exit
    {
        const tj = try engine.buildToolsJson(a, reg.items);
        switch (try compact.checkPromptBudget(a, messages.items[0], tj, cfg.tuning.prompt_budget_bytes)) {
            .fits => {},
            .over => |ob| {
                const src: []const u8 = if (cfg.sources.lookup("prompt_budget_bytes")) |s2| s2.as_str() else "default";
                outErr2(io, try a.print("error: the fixed prompt (system message + tool definitions) is {d} bytes serialized, over the declared prompt budget {d} ([tuning] key prompt_budget_bytes, from {s}). A tool description is paid on every request; trim the descriptions or the instructions.\n", .{ ob.fixed, ob.budget, src }));
                return 2;
            },
        }
    }

    const sdir = try config.sessionDirOf(a, cfg, cwd, config.processEnv, null);
    armDump(a, sdir, exec_key);
    if (contextWindowWarning(cfg)) |w| eprint("{s}", .{w});
    std.Io.Dir.cwd().createDirPath(io, sdir) catch {};
    const log_dir = std.Io.Dir.cwd().openDir(io, sdir, .{}) catch |e| {
        outErr2(io, try a.print("Error: session dir {s}: {s}\n", .{ sdir, @errorName(e) }));
        return 1;
    };
    // the dir handle dies here — the Rollout keeps only the log FILE
    // (the old shape leaked one fd per repl session)
    defer log_dir.close(io);
    var meta_map = try std.json.ObjectMap.init(a, &.{}, &.{});
    try meta_map.put(a, "model", .{ .string = ep.model });
    try meta_map.put(a, "base_url", .{ .string = ep.base });
    try meta_map.put(a, "mode", .{ .string = "repl" });
    try meta_map.put(a, "shell", .{ .string = cfg.shell.asStr() });
    try meta_map.put(a, "resumed_from", if (resumed_from) |rf| .{ .string = rf } else .null);
    try meta_map.put(a, "cwd", .{ .string = cwd });
    var roll = rollout.Rollout.start(a, io, log_dir, .{ .object = meta_map }) catch |e| {
        outErr2(io, try a.print("Error: cannot start the session log: {s}\n", .{@errorName(e)}));
        return 1;
    };
    // the repl log's fd dies with the session
    defer roll.deinit(io);
    if (shellOpenFrom(cfg)) roll.noteShellMode(io, shellOpenWarning(openNeedsKeyCaveat(cfg.api_key_resolved != null)));
    // the replayed rows go to the NEW file through the mask — the
    // committed form is the masked form, so a later resume never needs to
    // un-mask anything. Live turns re-install their own mask per turn.
    if (resumed_from != null) {
        const secrets = try agent.secretsForWith(a, &cfg, ep.base, reg.items, config.processEnv, null);
        try agent.installLogMask(a, &roll, secrets);
    }
    for (messages.items) |m| roll.logMsg(io, m);
    roll.arg_mask = null;

    var sess = agent.Session{ .messages = messages };
    var ctx = engine.Engine.Ctx{
        .cwd = cwd,
        .tuning = cfg.tuning,
        .sources = cfg.sources,
        .mcp_tool_names = reg.mcp_names,
        .skills = skill_list,
        .report = report_schema,
        .mcp_servers = enabled_mcp,
        .parent_env = parent_env,
    };
    const pcfg = try policyCfgFromDecls(a, cfg.policy);
    const pol = try a.create(policy.Policy);
    pol.* = try policy.Policy.init(a, pcfg, yoloFrom(cli.yolo, cfg));
    pol.setShellOpen(shellOpenFrom(cfg));
    _ = pol.withSessionDir(sdir);
    _ = pol.withRootCanon(cwd);
    if (try config.keyFilePath(a, cfg, cwd)) |kp| {
        _ = pol.withKeyPath(kp);
        if (config.keyFileNlink(kp, io)) |nl| _ = pol.withKeyNlink(nl);
    }
    ctx.policy = pol;

    tools_shell.spawnOrphanReaper();

    outLn2(io, try a.print("kabli {s} — model {s} @ {s}\n", .{ help_text.version, ep.model, ep.base }));
    printEndpointBanner(ep.source, ep.base, ep.model);
    outLn2(io, try a.print("cwd {s} · session {s} · /help for commands\n", .{ cwd, roll.id }));

    const sh = try a.create(tools_shell.Shell);
    sh.* = .{ .parent_environ = parent_env };
    const GateBridge = struct {
        const Self = @This();
        eng: ?*engine.Engine = null,
        fn call(self: ?*anyopaque, al: Allocator, tool: []const u8, label: []const u8, path: []const u8) Allocator.Error!?engine.ToolResult {
            const g: *Self = @ptrCast(@alignCast(self));
            const e = g.eng orelse return null;
            return e.gateTool(al, tool, label, &.{path});
        }
    };
    const gb = try a.create(GateBridge);
    const fctx = try a.create(tools_fs.FsCtx);
    fctx.* = .{ .cwd = cwd, .tuning = cfg.tuning, .io = io, .gate = GateBridge.call, .gate_ctx = gb };
    if (cfg.checks.len > 0) {
        const cst = try a.create(checks.ChecksState);
        cst.* = .{ .specs = try toChecksCfgs(a, cfg.checks) };
        ctx.checks = cst;
    }
    const rui = try a.create(ReplUi);
    rui.* = .{ .io = io, .a = a };
    g_repl_ui = rui;
    const eng = try a.create(engine.Engine);
    gb.* = .{ .eng = eng };
    // per-run accounting storage, bound into the engine
    const run_totals = try a.create(wire.Totals);
    run_totals.* = .{};
    const run_usage = try a.create(?wire.Usage);
    run_usage.* = null;

    eng.* = .{
        .alloc = a,
        .totals = run_totals,
        .usage = run_usage,
        .cfg = &cfg,
        .model = ep.model,
        .base_url = ep.base,
        .post = iface,
        .io = io,
        .rollout_ref = &roll,
        .mode = .repl,
        .ui = blk: {
            const uu = try a.create(engine.Ui);
            uu.* = consoleUiRepl(io);
            break :blk uu;
        },
        .cancel = &g_cancel,
        .show_thinking = true,
        .session_dir = sdir,
        .budget = .{
            .max_steps = cfg.maxStepsOrDefault(),
            .max_cont = cfg.maxContinuationsOrDefault(),
            .max_tokens = cfg.maxTokensOrDefault(),
        },
        .ctx = ctx,
        .shell_ctx = sh,
        .fs_ctx = fctx,
        .mcp_ctx = reg.sessions,
    };
    installSignalHandlers();

    var pending: ?[]u8 = null;
    repl_loop: while (true) {
        const disp = stripHome(eng.ctx.cwd);
        const pr = if (pending != null)
            try a.print("{s}…{s} ", .{ engine.g_style.dim, engine.g_style.reset })
        else
            try a.print("{s}›{s} {s}{s}{s} {s}›{s} ", .{ engine.g_style.bold, engine.g_style.reset, engine.g_style.dim, disp, engine.g_style.reset, engine.g_style.bold, engine.g_style.reset });
        outRaw2(io, pr);
        const maybe_line = readStdinLine(io, a) catch null;
        const raw = maybe_line orelse {
            outRaw2(io, "bye\n");
            break :repl_loop;
        };
        if (std.mem.endsWith(u8, raw, "\\")) {
            const stem = raw[0 .. raw.len - 1];
            const joined = if (pending) |p| try a.print("{s}\n{s}", .{ p, stem }) else try a.dupe(u8, stem);
            pending = joined;
            continue :repl_loop;
        }
        var text: []const u8 = raw;
        if (pending) |p| {
            text = if (p.len == 0) raw else try a.print("{s}\n{s}", .{ p, raw });
            pending = null;
        }
        text = std.mem.trim(u8, text, " \t\r\n");
        if (text.len == 0) continue :repl_loop;

        if (std.mem.startsWith(u8, text, "/")) {
            const slash = handleSlash(a, io, text[1..], cfg, .{ .base = ep.base, .model = ep.model, .source = ep.source }, eng, &sess, pol, &roll, http) catch {
                outLn2(io, "bad slash\n");
                continue :repl_loop;
            };
            switch (slash) {
                .quit => break :repl_loop,
                .resume_turn => {
                    text = agent.CONTINUE;
                    eng.operator_continuation = true;
                },
                .cont => continue :repl_loop,
                .compact => {
                    // user-triggered fold, no model turn, the
                    // RAW outcome on stdout (no latch, no ui dim note)
                    agent.compactNow(a, eng, &sess);
                    continue :repl_loop;
                },
            }
        }

        g_signals_seen.store(0, .monotonic);
        g_term_seen.store(false, .monotonic);
        const stop_or_err = agent.runTurn(a, eng, &sess, reg.items, text);
        if (g_cancel.load(.monotonic)) {
            outLn2(io, try a.print("\n {s}[turn interrupted — shell reset]{s}\n", .{ engine.g_style.yellow, engine.g_style.reset }));
            sh.reset(io);
            g_cancel.store(false, .monotonic);
            continue :repl_loop;
        }
        if (stop_or_err) |_| {
            if (eng.ctx.reported) |rep| {
                var buf: std.ArrayList(u8) = .empty;
                var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
                defer aw.deinit();
                var str = std.json.Stringify{ .writer = &aw.writer };
                str.write(rep) catch {};
                try aw.writer.flush();
                outLn2(io, try a.print("report: {s}\n", .{aw.written()}));
            }
        } else |e| {
            const msg = if (http.last_transport_chain) |ch| ch else @errorName(e);
            outLn2(io, try a.print(" {s}error: {s}{s}\n", .{ engine.g_style.red, msg, engine.g_style.reset }));
        }
    }
    // note_end is the exec/acp path only — a repl turn
    // ends without an event row.
    return 0;
}

pub fn main(init: std.process.Init) !u8 {
    // Set the stack-trace switch from the environment before parsing: a panic
    // during parseArgs must still honor KABLI_STACKTRACE. `--stacktrace`
    // refines this after the parse (below).
    g_full_stack = envTruthy(getenvSpan("KABLI_STACKTRACE"));
    g_dump_wire = envTruthy(getenvSpan("KABLI_DUMP_WIRE"));
    g_io_for_print = init.io;
    probeStdoutColor(init.io);
    const io = init.io;
    policy.proc_io = io;
    var it = std.process.Args.Iterator.init(init.minimal.args);
    var argv: std.ArrayList([]const u8) = .empty;
    while (it.next()) |arg_z| {
        try argv.append(init.arena.allocator(), arg_z);
    }
    // a Debug binary runs its arena on a leak-reporting allocator;
    // the arena is torn down at exit, so the report names only
    // allocations that escaped the run arena. ReleaseSafe keeps the
    // runtime arena as-is.
    const gpa = blk: {
        if (builtin.optimize == .debug) {
            g_debug_alloc = std.heap.SafeAllocator.init(init.arena.allocator(), .{});
            g_debug_arena = std.heap.ArenaAllocator.init(g_debug_alloc.?.allocator());
            break :blk g_debug_arena.?.allocator();
        }
        break :blk init.arena.allocator();
    };
    defer if (builtin.optimize == .debug) {
        if (g_debug_arena) |*ar| ar.deinit();
        // SafeAllocator.deinit logs the leak report itself; its usize
        // return is the leak count and needs no follow-up note here.
        if (g_debug_alloc) |*d| _ = d.deinit();
    };
    const parsed = try parseArgs(gpa, argv.items);
    // `--stacktrace` and `--dump-wire` refine the environment switches set at
    // entry.
    switch (parsed) {
        .ok => |cli| {
            g_full_stack = g_full_stack or cli.stacktrace;
            g_dump_wire = g_dump_wire or cli.dump_wire;
        },
        else => {},
    }
    // Test-only panic hook, fired AFTER the switch is known: the gate asserts
    // the stderr shape (terse by default, full trace with --stacktrace or
    // KABLI_STACKTRACE) without a natural crash. Never fires unless the env
    // var is set.
    if (envTruthy(getenvSpan("KABLI_TEST_PANIC"))) @panic("kabli test panic (KABLI_TEST_PANIC set)");
    switch (parsed) {
        .version => {
            printText(&.{ .io = io }, help_text.VERSION);
            return 0;
        },
        .help => |h| {
            const txt = try runHelp(gpa, h.topic, h.cmd);
            if (txt) |x| printText(&.{ .io = io }, x);
            return 0;
        },
        .err => |msg| {
            // main renders its own trailing newline; msg is complete
            var st = ConsoleState{ .io = io };
            _ = &st;
            outErr(&st, msg);
            return 2;
        },
        .ok => |cli| {
            if (cli.mode == .help) {
                // answered before the config is touched (run_help)
                const txt = runHelp(gpa, cli.topic, true) catch |e| switch (e) {
                    error.UnknownTopic => {
                        const st = ConsoleState{ .io = io };
                        outErr(
                            &st,
                            try gpa.print("Error: unknown help topic `{s}` — try: tool, skill, exec, repl, sessions, acp\n", .{cli.topic orelse "?"}),
                        );
                        return 1;
                    },
                };
                if (txt) |x| printText(&.{ .io = io }, x);
                return 0;
            }
            const cwd0 = blk: {
                var buf: [std.fs.max_path_bytes]u8 = undefined;
                if (std.Io.Dir.cwd().realPath(io, &buf)) |n| {
                    break :blk buf[0..n];
                } else |_| break :blk ".";
            };
            return run(gpa, io, cli, cwd0, init.environ_map) catch |e| switch (e) {
                error.Usage => 2,
                else => 1,
            };
        },
    }
}

// P3: sessions + the plain-stdin repl (rustyline is deliberately NOT ported; the prompt prints without its invisible-marker escapes and there is no line editing — every other behavior is 1:1 with). ----

const StdinBuf = struct {
    buf: [4096]u8 = undefined,
    pos: usize = 0,
    len: usize = 0,
    eof: bool = false,
};
var g_stdin = StdinBuf{};

/// One line from stdin (no trailing \n/\r), or null on EOF — mirrors
/// read_line on a non-tty (plain read + trim_end).
fn readStdinLine(io: std.Io, a: Allocator) !?[]u8 {
    _ = io;
    const f = std.Io.File.stdin();
    var out: std.ArrayList(u8) = .empty;
    while (true) {
        if (g_stdin.pos >= g_stdin.len) {
            if (g_stdin.eof) break;
            const r = std.c.read(f.handle, &g_stdin.buf, g_stdin.buf.len);
            if (r <= 0) {
                g_stdin.eof = true;
                break;
            }
            const n: usize = @intCast(r);
            if (n == 0) {
                g_stdin.eof = true;
                break;
            }
            g_stdin.pos = 0;
            g_stdin.len = n;
        }
        const c = g_stdin.buf[g_stdin.pos];
        g_stdin.pos += 1;
        if (c == '\n') break;
        try out.append(a, c);
    }
    if (out.items.len == 0 and g_stdin.eof) return null;
    if (out.items.len == 0 and !g_stdin.eof) {
        // a lone empty line read before EOF cannot get here; guard anyway
    }
    // an EOF with no bytes at all is null; a line (even empty) is Some
    const res = std.mem.trimEnd(u8, out.items, "\r");
    if (g_stdin.eof and out.items.len == 0) return null;
    return try a.dupe(u8, res);
}

fn printSessions(a: Allocator, io: std.Io, cfg: config.Config, cwd: []const u8, with_model: bool) !u8 {
    const dir = try config.sessionDirOf(a, cfg, cwd, config.processEnv, null);
    const list = rollout.listSessions(a, io, dir) catch |e| {
        eprint("Error: {s}\n", .{@errorName(e)});
        return 1;
    };
    for (list) |s| {
        var model: []const u8 = "?";
        if (s.meta == .object) {
            if (s.meta.object.get("model")) |mv| {
                if (mv == .string) model = mv.string;
            }
        }
        if (with_model) {
            const line = try a.print("{s:<24} {d:>4} turns {s:<34} {s}\n", .{ s.id, s.turns, model, s.first_user });
            var st = ConsoleState{ .io = io };
            printText(&st, line);
        } else {
            const line = try a.print("{s:<24} {d:>4} turns {s}\n", .{ s.id, s.turns, s.first_user });
            var st = ConsoleState{ .io = io };
            printText(&st, line);
        }
    }
    return 0;
}

/// The interactive approval prompt (ConsoleUi::approve), wired for
/// real in the repl (exec never reaches it: auto-deny fires first).
const ReplUi = struct {
    io: std.Io,
    a: Allocator,

    fn approvePrompt(self: *ReplUi, cmd: []const u8) engine.Approval {
        var tries: usize = 0;
        while (tries < 3) : (tries += 1) {
            const pr = self.a.print(" {s}run this command?{s} {s}\n [y]es / [n]o / [a]llow all session > ", .{ engine.g_style.yellow, engine.g_style.reset, cmd }) catch return .no;
            outRaw2(self.io, pr);
            const ans = readStdinLine(self.io, self.a) catch return .no;
            const a2 = ans orelse return .no; // \x04 / EOF
            if (engine.parseApproval(a2)) |dec| return dec;
            outLn2(self.io, " answer y, n, or a\n");
        }
        return .no;
    }

    fn askPrompt(self: *ReplUi, q: []const u8) ?[]const u8 {
        const pr = self.a.print(" {s}question: {s}\n answer > {s}", .{ engine.g_style.magenta, q, engine.g_style.reset }) catch return null;
        outRaw2(self.io, pr);
        return readStdinLine(self.io, self.a) catch null;
    }
};

var g_repl_ui: ?*ReplUi = null;

fn uiApproveRepl(ctx: ?*anyopaque, call_id: ?[]const u8, cmd: []const u8) engine.Approval {
    _ = ctx;
    _ = call_id;
    if (g_repl_ui) |u| return u.approvePrompt(cmd);
    return .no;
}
fn uiAskRepl(ctx: ?*anyopaque, q: []const u8) ?[]const u8 {
    _ = ctx;
    if (g_repl_ui) |u| return u.askPrompt(q);
    return null;
}

fn outRaw2(io: std.Io, s: []const u8) void {
    var st = ConsoleState{ .io = io };
    outRaw(&st, s);
}
fn outLn2(io: std.Io, s: []const u8) void {
    var st = ConsoleState{ .io = io };
    outRaw(&st, s);
}

/// stdout not a terminal → swap in the empty style table: every console
/// write site renders the same lines plain instead of carrying raw ESC
/// sequences into logs, pipes, and containers (hit for real: every
/// campaign transcript captured with `> log 2>&1` was littered with
/// ^[[0m^[[2m). A terminal keeps the codes. (File.isTty, std lib
/// Io/File.isTty.)
fn probeStdoutColor(io: std.Io) void {
    const tty = std.Io.File.stdout().isTty(io) catch false;
    if (!tty) engine.g_style = engine.style_off;
}

pub const Registry = struct {
    items: []engine.Tool,
    tool_names: []const []const u8,
    mcp_names: []const []const u8,
    has_mcp: bool,
    sessions: ?*tools_mcp.Sessions,
};

pub const RegistryError = error{ Usage, OutOfMemory };

/// Shared registry assembly for exec/repl/acp:
/// builtins in order, operator text tools, fetched MCP tools, the
/// tools allowlist narrowing (with its drop-warnings), then report.
fn buildRegistry(
    a: Allocator,
    io: std.Io,
    cfg: config.Config,
    text_tools: []tools_text.TextTool,
    enabled_mcp: []config.McpDecl,
    report_schema: ?std.json.Value,
    parent_env: *const std.process.Environ.Map,
) RegistryError!Registry {
    // registry: builtins (order), text tools, fetched MCP ---
    var reg: std.ArrayList(engine.Tool) = .empty;
    try reg.append(a, tools_shell.ShellTool.tool());
    const rf = try a.create(tools_fs.ReadFile);
    try reg.append(a, rf.tool());
    const wf = try a.create(tools_fs.WriteFile);
    try reg.append(a, wf.tool());
    try reg.append(a, tools_patch.ApplyPatch.tool());
    try reg.append(a, tools.AskUserTool.tool());
    try reg.append(a, grep.GrepTool.tool());
    try reg.append(a, tools_skills.ListSkills.tool());
    try reg.append(a, tools_skills.ReadSkill.tool());
    if (cfg.jooksupoiss) {
        const gc = try a.create(jooksupoiss.Ctx);
        gc.* = .{
            .bin = cfg.jooksupoiss_bin,
            .api_key_env = cfg.api_key_env,
            .parent_env = parent_env,
        };
        try reg.append(a, jooksupoiss.JooksupoissTool.tool(gc));
    }
    for (text_tools) |*t| try reg.append(a, tools_text.engineTool(t));

    var mcp_defs: []tools_mcp.McpToolDef = &.{};
    var sess_mcp: ?*tools_mcp.Sessions = null;
    if (enabled_mcp.len > 0) {
        sess_mcp = try a.create(tools_mcp.Sessions);
        sess_mcp.?.* = .{ .a = a, .io = io, .parent_env = parent_env, .servers = enabled_mcp };
        var taken: std.ArrayList([]const u8) = .empty;
        for (BUILTIN_NAMES) |b| try taken.append(a, b);
        for (text_tools) |t| try taken.append(a, t.name);
        if (report_schema != null) try taken.append(a, tools.report_name);
        var ferr: std.ArrayList(u8) = .empty;
        mcp_defs = tools_mcp.fetchTools(a, sess_mcp.?, taken.items, &ferr) catch {
            eprint("error: --mcp: {s}\n", .{ferr.items});
            return error.Usage;
        };
        for (mcp_defs) |*d| {
            const mt = try a.create(tools_mcp.McpTool);
            mt.* = .{ .def = d };
            try reg.append(a, mt.tool());
        }
    }

    // mcp_by_server for `server/*` allowlist expansion
    var by_server: std.ArrayList(engine.McpServerTools) = .empty;
    for (enabled_mcp) |d| {
        var names: std.ArrayList([]const u8) = .empty;
        for (mcp_defs) |t| {
            if (std.mem.eql(u8, t.server, d.name)) try names.append(a, t.name);
        }
        try by_server.append(a, .{ .server = d.name, .tools = try names.toOwnedSlice(a) });
    }
    const combined_names = try engine.toolNames(a, reg.items);
    const allowed: ?[]const []const u8 = if (cfg.tools) |list| blk: {
        const joined = try std.mem.join(a, ",", list);
        const pr = engine.parseToolList(a, joined, combined_names, by_server.items) catch {
            eprint("error: tools: out of memory\n", .{});
            return error.Usage;
        };
        switch (pr) {
            .ok => |names2| break :blk names2,
            .err => |msg| {
                eprint("error: tools: {s}\n", .{msg});
                return error.Usage;
            },
        }
    } else null;
    if (allowed) |names| {
        if (names.len == 0) outLn(&.{ .io = io }, "note: --tools is empty — pure chatbot mode, no tools offered", .{});
        var customs: std.ArrayList([]const u8) = .empty;
        for (text_tools) |t| try customs.append(a, t.name);
        const dropped1 = engine.customToolsDropped(a, customs.items, allowed) catch &.{};
        for (dropped1) |d| eprint("warning: --tool `{s}` is dropped by --tools (not listed) — the model will never see it\n", .{d});
        var mcp_all: std.ArrayList([]const u8) = .empty;
        for (by_server.items) |bs| for (bs.tools) |t| try mcp_all.append(a, t);
        const dropped2 = engine.customToolsDropped(a, mcp_all.items, allowed) catch &.{};
        for (dropped2) |d| eprint("warning: MCP tool `{s}` is dropped by --tools (not listed, or no server/* covers it) — the model will never see it\n", .{d});
    }
    // narrow to the allowlist, registry order preserved; report joins AFTER
    var filtered: std.ArrayList(engine.Tool) = .empty;
    for (reg.items) |t| {
        if (allowed == null or containsStr(allowed.?, t.name())) try filtered.append(a, t);
    }
    reg = filtered;
    if (report_schema) |rep_sch| {
        const rt = try a.create(tools.ReportTool);
        rt.* = tools.ReportTool.init(rep_sch);
        const bridge = try a.create(tools.ReportToolBridge);
        bridge.* = .{ .rt = rt };
        try reg.append(a, bridge.tool());
    }

    const tool_names = try engine.toolNames(a, reg.items);
    var mcp_names: std.ArrayList([]const u8) = .empty;
    for (mcp_defs) |t| {
        if (containsStr(tool_names, t.name)) try mcp_names.append(a, t.name);
    }
    const has_mcp = mcp_names.items.len > 0;
    return .{
        .items = reg.items,
        .tool_names = tool_names,
        .mcp_names = mcp_names.items,
        .has_mcp = has_mcp,
        .sessions = sess_mcp,
    };
}

test "uni module compiles and segments" {
    var g = uni.Grouper.init(std.testing.allocator);
    defer g.deinit();
    try g.feed("\u{1F1EF}\u{1F1F5} you");
    try g.finish();
    try std.testing.expectEqual(@as(usize, 5), g.out.items.len);
}

test "fmtRate: no time is empty, thinking adds the answer rate" {
    // zero elapsed prints nothing (no div-by-zero, no "0 out/min" noise)
    try std.testing.expectEqualStrings("", fmtRate(0, 100, 0));
    // 60 s, 600 out -> 600 out/min, no answer split reported
    const plain = fmtRate(60_000, 600, 0);
    defer std.heap.page_allocator.free(plain);
    try std.testing.expectEqualStrings(" · 60s wall · 600 out/min", plain);
    // 120 s, 800 out of which 600 thinking -> 400 out/min, 100 ans/min
    const split = fmtRate(120_000, 800, 600);
    defer std.heap.page_allocator.free(split);
    try std.testing.expectEqualStrings(" · 120s wall · 400 out/min · 100 ans/min", split);
}

test "shell mode flags: parse, placement, overrides and warning" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const o = (try parseArgs(a, &.{ "kabli", "exec", "--shell-open", "x" })).ok;
    try testing.expectEqual(@as(?config.ShellMode, .open), o.shell);
    const g = (try parseArgs(a, &.{ "kabli", "exec", "--shell-gated", "x" })).ok;
    try testing.expectEqual(@as(?config.ShellMode, .gated), g.shell);
    // rejected on sessions/help like yolo
    const rej1 = try parseArgs(a, &.{ "kabli", "sessions", "--shell-open" });
    try testing.expect(rej1 == .err);
    const rej2 = try parseArgs(a, &.{ "kabli", "help", "--shell-open" });
    try testing.expect(rej2 == .err);
    // flag layer replaces the file value and records provenance
    var cfg = config.Config{ .shell = .open };
    try applyFlagOverrides(a, &cfg, g);
    try testing.expectEqual(config.ShellMode.gated, cfg.shell);
    try testing.expectEqual(config.Source.flag, cfg.sources.lookup("shell").?);
    try testing.expect(!shellOpenFrom(cfg));
    cfg.shell = .open;
    try testing.expect(shellOpenFrom(cfg));
    // warning: one line; the key sentence only when asked
    const plain = shellOpenWarning(false);
    try testing.expect(std.mem.indexOf(u8, plain, "shell gate OPEN") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "key is reachable") == null);
    const with_key = shellOpenWarning(true);
    try testing.expect(std.mem.indexOf(u8, with_key, "PR_SET_DUMPABLE") != null);
    try testing.expect(std.mem.indexOf(u8, with_key, "/proc/<ppid>/environ") != null);
    try testing.expect(openNeedsKeyCaveat(false) == false);
}

test "exec summary names a missing report schema, and only then" {
    const a = testing.allocator;
    const bare = try execSummary(a, false, false, 0, false);
    defer a.free(bare);
    try testing.expectEqualStrings("exec: yolo=off, unmatched-default=deny, tool-rules=0 (file tools policy-gated), no report schema: a budget stop (exit 4) is silent\n", bare);
    const with_schema = try execSummary(a, false, false, 0, true);
    defer a.free(with_schema);
    try testing.expectEqualStrings("exec: yolo=off, unmatched-default=deny, tool-rules=0 (file tools policy-gated)\n", with_schema);
    const yolo_open = try execSummary(a, true, true, 3, true);
    defer a.free(yolo_open);
    try testing.expectEqualStrings("exec: yolo=on, unmatched-default=allow, tool-rules=3 (file tools policy-gated)\n", yolo_open);
}
