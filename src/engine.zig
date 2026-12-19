//! blurb: The engine struct, budgets and the turn seams.
//! engine.zig —
//! ToolCall/ToolResult (shared with wire.zig), budget accounting,
//! dispatch-decision pure functions, the turn-loop state machine, spill/cut
//! callouts, the compaction seam, and the registry pure helpers
//! (parse_tool_list, filter, approval parse).

const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("wire.zig");
const config = @import("config.zig");
const client = @import("client.zig");
const checks = @import("checks.zig");
const rollout = @import("rollout.zig");
const policy = @import("policy.zig");

// Console style table, process-global (R6). Lives here because both this
// module's printStdout and main.zig's console fns emit codes, and engine
// must not import main. main.probeStdoutColor swaps in the empty table
// when stdout is not a terminal, so redirected runs (containers, `> log`)
// carry plain text instead of raw ESC sequences.
pub const StyleTable = struct {
    reset: []const u8,
    dim: []const u8,
    bold: []const u8,
    cyan: []const u8,
    green: []const u8,
    red: []const u8,
    yellow: []const u8,
    magenta: []const u8,
};
pub const style_on = StyleTable{
    .reset = "\x1b[0m",
    .dim = "\x1b[2m",
    .bold = "\x1b[1m",
    .cyan = "\x1b[36m",
    .green = "\x1b[32m",
    .red = "\x1b[31m",
    .yellow = "\x1b[33m",
    .magenta = "\x1b[35m",
};
pub const style_off = StyleTable{
    .reset = "",
    .dim = "",
    .bold = "",
    .cyan = "",
    .green = "",
    .red = "",
    .yellow = "",
    .magenta = "",
};
pub var g_style: StyleTable = style_on;

// Spill/cut callouts — (SPILL_MARK, spill_write, spill_note) ----

/// Marker a cut result carries when its full output was kept on disk.
/// compact.zig's machine ledger re-extracts paths by this marker; both sides
/// must spell it identically.
pub const SPILL_MARK = "[full output kept at ";

/// One spill callout: the model-facing note text, the spill file path, and
/// the raw byte count that was kept. (spill semantics)
pub const SpillNote = struct {
    note: []const u8,
    path: []const u8,
    bytes: usize,
};

/// Mask secrets exactly like history does: every occurrence of each secret
/// is replaced by the redaction token. GAP: `redact` also
/// handles partial-overlap ordering; here each secret is masked in turn.
pub fn redact(alloc: Allocator, raw: []const u8, secrets: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.appendSlice(alloc, raw);
    for (secrets) |s| {
        if (s.len == 0) continue;
        var i: usize = 0;
        while (std.mem.indexOf(u8, out.items[i..], s)) |at| {
            const start = i + at;
            try out.replaceRange(alloc, start, s.len, "[redacted]");
            i = start + "[redacted]".len;
        }
    }
    return out.toOwnedSlice(alloc);
}

/// Write one spill file: the FULL tool output, secrets masked, into `dir`.
/// Returns null when the output exceeds `max` (nothing kept, nothing
/// promised) — the caller leaves the cut note as-is.
pub fn spillWrite(
    alloc: Allocator,
    io: std.Io,
    dir: []const u8,
    n: u32,
    raw: []const u8,
    secrets: []const []const u8,
    max: usize,
) !?SpillNote {
    if (raw.len > max) return null;
    const path = try alloc.print("{s}/spill-{d}.txt", .{ dir, n });
    errdefer alloc.free(path);
    const safe = try redact(alloc, raw, secrets);
    defer alloc.free(safe);
    const f = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
    defer f.close(io);
    try f.writeStreamingAll(io, safe);
    const note = try spillNote(alloc, path, raw.len);
    return .{ .note = note, .path = path, .bytes = raw.len };
}

/// The model-facing note naming the spill file: one line, with SPILL_MARK and
/// the raw size — grep/read_file work on the path, so the model has a recall
/// route for what was cut.
pub fn spillNote(alloc: Allocator, path: []const u8, raw_len: usize) ![]u8 {
    return alloc.print(
        "\n" ++ SPILL_MARK ++ "{s} — {d} bytes; grep it for specifics]",
        .{ path, raw_len },
    );
}

// Compaction seam — a hook the turn loop may call. The seam exists on
// Engine; the turn loop actually compacts via agent.maybeCompact -> compact_fold
// directly, so the seam is currently exercised only by tests. ----

pub const CompactOutcome = enum {
    folded,
    merged,
    /// below the minimum fold, deferred
    too_small,
    would_not_fit,
};

pub const CompactionSeam = struct {
    ptr: *anyopaque,
    maybeCompactFn: *const fn (
        ptr: *anyopaque,
        eng: *Engine,
        msgs: []const []const u8,
        alloc: Allocator,
    ) anyerror!CompactOutcome,

    pub fn maybeCompact(
        self: CompactionSeam,
        eng: *Engine,
        msgs: []const []const u8,
        alloc: Allocator,
    ) !CompactOutcome {
        return self.maybeCompactFn(self.ptr, eng, msgs, alloc);
    }
};

fn noopCompact(
    _: *anyopaque,
    _: *Engine,
    _: []const []const u8,
    _: Allocator,
) anyerror!CompactOutcome {
    return .too_small;
}

/// Default seam: compaction disabled. A null seam must behave like a
/// deferred fold, never like an error — the turn continues either way.
pub const NOOP_COMPACTION = CompactionSeam{ .ptr = @ptrFromInt(@alignOf(usize)), .maybeCompactFn = noopCompact };

// ToolResult — ----

pub const ToolResult = struct {
    content: []const u8,
    ok: bool,
    /// The tool enforces its own output cap, so the dispatcher must not
    /// middle-splice this result. Only tools that cap their own output may
    /// set this.
    self_capped: bool = false,

    pub fn okResult(s: []const u8) ToolResult {
        return .{ .content = s, .ok = true };
    }
    pub fn errResult(s: []const u8) ToolResult {
        return .{ .content = s, .ok = false };
    }
    pub fn selfCappedOk(s: []const u8) ToolResult {
        return .{ .content = s, .ok = true, .self_capped = true };
    }
};

// Tool — a vtable of function pointers ----

pub const Tool = struct {
    ptr: *anyopaque,
    nameFn: *const fn (ptr: *anyopaque) []const u8,
    descriptionFn: *const fn (ptr: *anyopaque) []const u8,
    /// schema returns the JSON-schema TEXT (renders through string glue).
    schemaFn: *const fn (ptr: *anyopaque, alloc: Allocator) anyerror![]const u8,
    /// run is a plain synchronous call: the tool blocks its caller.
    runFn: *const fn (ptr: *anyopaque, args: []const u8, eng: *Engine, alloc: Allocator) anyerror!ToolResult,
    /// Environment variables whose VALUES are secrets this tool injects.
    secretEnvVarsFn: *const fn (ptr: *anyopaque, alloc: Allocator) anyerror![][]const u8 = defaultSecretEnvVars,
    /// Whether run may overlap a run of other parallel-safe calls in one
    /// turn. The default is false: a tool is a barrier unless it proves it
    /// reads only immutable engine state, never prompts the UI, never spills,
    /// and mutates nothing (the pure reads).
    parallelSafeFn: *const fn (ptr: *anyopaque) bool = defaultParallelSafe,

    pub fn name(self: Tool) []const u8 {
        return self.nameFn(self.ptr);
    }
    pub fn description(self: Tool) []const u8 {
        return self.descriptionFn(self.ptr);
    }
    pub fn schema(self: Tool, alloc: Allocator) ![]const u8 {
        return self.schemaFn(self.ptr, alloc);
    }
    pub fn run(self: Tool, args: []const u8, eng: *Engine, alloc: Allocator) !ToolResult {
        return self.runFn(self.ptr, args, eng, alloc);
    }
    pub fn secretEnvVars(self: Tool, alloc: Allocator) ![][]const u8 {
        return self.secretEnvVarsFn(self.ptr, alloc);
    }
    /// Whether this tool may run concurrently with other parallel-safe calls.
    pub fn parallelSafe(self: Tool) bool {
        return self.parallelSafeFn(self.ptr);
    }
    fn defaultSecretEnvVars(_: *anyopaque, _: Allocator) anyerror![][]const u8 {
        return &.{};
    }
    fn defaultParallelSafe(_: *anyopaque) bool {
        return false;
    }
};

/// TimeBudget — the run's optional wall-clock ceiling (max_run_seconds).
/// All-zero = off. Timestamps are `.awake` monotonic nanoseconds, so the
/// clock excludes host sleep: the limit measures active time. The reserve
/// for the final report is derived from the limit, not configured:
///   reserve = clamp(L/5, 1, 30)  seconds  (the report request's window)
///   work_deadline = start + (L - reserve)  — the loop stops here
///   warn          = start + min(L*0.8, L - 2*reserve)  — soft note, only
///                   if L >= 30; at least one reserve of work remains
///                   after the note
pub const TimeBudget = struct {
    deadline_ns: u64 = 0,
    work_deadline_ns: u64 = 0,
    warn_ns: u64 = 0,
    /// derived reserve in seconds (the report request's timeout)
    reserve_s: u64 = 0,
    /// the defined limit in seconds (for event rows and messages)
    limit_s: u64 = 0,

    pub fn isOn(self: TimeBudget) bool {
        return self.deadline_ns != 0;
    }

    /// Build a budget starting at `now_ns` with a limit of `limit_s` seconds.
    /// Zero limit -> an all-zero (off) budget.
    pub fn start(now_ns: u64, limit_s: u64) TimeBudget {
        if (limit_s == 0) return .{};
        const L_ns: u64 = limit_s *| std.time.ns_per_s;
        const reserve: u64 = std.math.clamp(limit_s / 5, 1, 30);
        return .{
            .deadline_ns = now_ns +| L_ns,
            .work_deadline_ns = now_ns +| (L_ns -| reserve * std.time.ns_per_s),
            .warn_ns = if (limit_s >= 30) blk: {
                // the note fires at 80% but never later than one reserve
                // before the work stop, so the model always has a reserve
                // of work time left after it (L <= 150: 80% == work stop)
                const warn_off = @min((L_ns / 5) * 4, L_ns -| 2 * reserve * std.time.ns_per_s);
                break :blk now_ns +| warn_off;
            } else 0,
            .reserve_s = reserve,
            .limit_s = limit_s,
        };
    }

    /// remaining time to a timestamp, clamped at 0
    pub fn leftNs(_: TimeBudget, target: u64, now_ns: u64) u64 {
        return if (target > now_ns) target - now_ns else 0;
    }

    /// seconds left until the total deadline (rounded up, at least 1 if any
    /// time remains; 0 when expired)
    pub fn leftSeconds(self: TimeBudget, now_ns: u64) u64 {
        const ns = self.leftNs(self.deadline_ns, now_ns);
        if (ns == 0) return 0;
        return @max(1, @divTrunc(ns + std.time.ns_per_s - 1, std.time.ns_per_s));
    }

    /// seconds left until the work deadline (rounded up; 0 when the work
    /// deadline has passed)
    pub fn workLeftSeconds(self: TimeBudget, now_ns: u64) u64 {
        const ns = self.leftNs(self.work_deadline_ns, now_ns);
        if (ns == 0) return 0;
        return @max(1, @divTrunc(ns + std.time.ns_per_s - 1, std.time.ns_per_s));
    }

    pub fn workExpired(self: TimeBudget, now_ns: u64) bool {
        return self.deadline_ns != 0 and now_ns >= self.work_deadline_ns;
    }

    pub fn hardExpired(self: TimeBudget, now_ns: u64) bool {
        return self.deadline_ns != 0 and now_ns >= self.deadline_ns;
    }

    /// true when the soft note should fire at `now_ns` (only if a warn point
    /// exists and it has passed)
    pub fn warnDue(self: TimeBudget, now_ns: u64) bool {
        return self.warn_ns != 0 and now_ns >= self.warn_ns;
    }
};

// Budget accounting — turn: conts/steps charged on every continue ("an uncharged continue is an unbounded billing loop",) ----

pub const Budget = struct {
    steps: u64 = 0,
    conts: u64 = 0,
    max_steps: u64,
    max_cont: u64,
    max_tokens: u64,

    pub const StepCharge = enum { ok, step_limit };

    /// Charge one step. Returns.step_limit when the NEXT step would exceed
    /// max_steps (: `steps += 1; if steps > max_steps { stop }`).
    pub fn chargeStep(self: *Budget) StepCharge {
        self.steps += 1;
        if (self.steps > self.max_steps) return .step_limit;
        return .ok;
    }

    pub const ContCharge = enum { ok, cont_exhausted };

    /// Charge one auto-continue; bounded per turn.
    pub fn chargeContinue(self: *Budget) ContCharge {
        if (self.conts >= self.max_cont) return .cont_exhausted;
        self.conts += 1;
        return .ok;
    }

    /// Token estimate for a byte payload: ~4 bytes per token (chars/4),
    /// used only for compaction thresholds, never for billing.
    pub fn estimateTokens(bytes: usize) u64 {
        return @intCast(bytes / 4);
    }

    /// Whether a history byte size fits under max_tokens at the estimate.
    pub fn fitsEstimate(self: Budget, history_bytes: usize) bool {
        return estimateTokens(history_bytes) <= self.max_tokens;
    }
};

// Dispatch decisions — (charge before dispatch; forced finalization withholds tools; repeat guard refuses without executing) ----

pub const DispatchDecision = enum {
    /// run the tool through its vtable
    execute,
    /// repeat guard or forced finalization: pair a refusal result, never run
    refuse,
};

/// Pure decision: should this call be executed?
/// `forced_finalization` disables all tools.
/// `charged` is the repeat ledger's verdict (true = under the repeat limit).
pub fn dispatchDecision(forced_finalization: bool, charged: bool) DispatchDecision {
    if (forced_finalization) return .refuse;
    if (charged) return .execute;
    return .refuse;
}

/// The pure-read tools: identical calls to these are deduplicated and
/// do not write, so they earn the tighter repeat limit, not the shell one.
pub const PURE_READ = [_][]const u8{ "read_file", "grep", "list_skills", "read_skill" };

pub fn isPureRead(name: []const u8) bool {
    for (PURE_READ) |p| if (std.mem.eql(u8, p, name)) return true;
    return false;
}

/// Repeat-limit selection: shell and non-pure-read tools get
/// the shell limit; pure reads get the tighter repeat limit.
pub fn repeatLimitFor(name: []const u8, repeat_limit: u32, shell_limit: u32) u32 {
    if (name.len == 4 and std.mem.eql(u8, name, "shell")) return shell_limit;
    if (!isPureRead(name)) return shell_limit;
    return repeat_limit;
}

// Turn-loop state machine — turn skeleton ----

/// The Mode (the run's interaction class; `sessions` in the CLI is
/// a listing subcommand, not an engine mode).
pub const Mode = enum { repl, exec, acp };

/// Stop — the turn's outcome (11 variants); the exit code mapping lives in
/// main.execOutcome. ask_user refuses in exec mode, keyed off Mode.
pub const Stop = enum {
    end_turn,
    max_tokens,
    cancelled,
    step_limit,
    repeat_loop,
    stream_loop,
    no_progress,
    reported,
    no_report,
    /// the model answered with nothing (no text, no reasoning, no calls)
    /// before doing any work this turn — a protocol hole, not a finished
    /// task, so exec reports it as a failure, not exit 0
    empty_reply,
    checks_failed,
    /// the work needs more context than the window holds; folding cannot
    /// rescue it, so the operator must split or narrow the task
    context_exhausted,
    /// the run hit its time limit (max_run_seconds). A clean stop: the loop
    /// ended on purpose, the session file is valid, and the report was
    /// requested in the reserve. Exit code 9 (main.execOutcome).
    timeout,

    /// stable name, as written in the session log's `end` event.
    pub fn name(self: Stop) []const u8 {
        return switch (self) {
            .end_turn => "end_turn",
            .max_tokens => "max_tokens",
            .cancelled => "cancelled",
            .step_limit => "step_limit",
            .repeat_loop => "repeat_loop",
            .stream_loop => "stream_loop",
            .no_progress => "no_progress",
            .reported => "reported",
            .no_report => "no_report",
            .empty_reply => "empty_reply",
            .checks_failed => "checks_failed",
            .context_exhausted => "context_exhausted",
            .timeout => "timeout",
        };
    }
};

pub const TurnPhase = enum {
    /// pre-flight compaction + build request
    preflight,
    /// model call in flight (client.zig carries the real call)
    model_call,
    /// dispatch tool calls of the assistant message
    dispatch,
    /// auto-continue after a cut stream
    auto_continue,
    /// turn ended
    done,
};

pub const TurnState = struct {
    phase: TurnPhase = .preflight,
    budget: Budget,
    stop: ?Stop = null,

    /// The turn-loop skeleton's budget-charged transitions. The REAL
    /// per-call loop (chat_stream, gates, redaction, truncation, report
    /// handling) lives in agent.zig; this state machine is the testable
    /// shape of one transition set.
    pub fn advance(self: *TurnState) void {
        switch (self.phase) {
            .preflight => self.phase = .model_call,
            .model_call => self.phase = .dispatch,
            .dispatch => {
                // a real dispatch would run announce, ledger.charge, gates,
                // dispatch, cap/spill, redact — agent.zig owns that loop.
                self.phase = .done;
                self.stop = .reported;
            },
            .auto_continue => {
                if (self.budget.chargeContinue() == .cont_exhausted) {
                    self.phase = .done;
                    self.stop = .no_progress;
                } else {
                    self.phase = .model_call;
                }
            },
            .done => {},
        }
    }
};

// Engine —, with agent-facing seams as vtable stubs ----

pub const Engine = struct {
    alloc: Allocator,
    /// resolved config (tuning + retry/temperature/extra_body for the
    /// request body; Engine.cfg)
    cfg: ?*const config.Config = null,
    model: []const u8 = "",
    base_url: []const u8 = "",
    /// Transport seam: a client.StreamPost vtable pointer; production and
    /// tests supply their own.
    post: ?*const client.StreamPost = null,
    /// io handle from the process Threaded (rollout writes, process spawns)
    io: ?std.Io = null,
    /// session log (rollout: &Rollout — immutable handle, writes
    /// take the io)
    rollout_ref: ?*rollout.Rollout = null,
    /// interaction class (mode)
    mode: Mode = .exec,
    /// UI seam (Ui trait: token/think/text_done/tool_start/
    /// tool_finish/tool_truncated/result_capped/note/approve/ask)
    ui: ?*const Ui = null,
    /// Compaction seam field; the turn loop compacts via compact_fold directly.
    compaction: CompactionSeam = NOOP_COMPACTION,
    /// shared cancel flag (set by main and ACP); flipped by session/cancel or a
    /// signal, the turn loop checks
    /// between model calls and tool dispatches
    cancel: ?*std.atomic.Value(bool) = null,
    /// direct flip for tests/handlers without a shared atomic
    cancelled: bool = false,
    /// the operator issued a continuation instruction this turn (/continue
    /// in the repl): arms the 14.4 Jaccard rule for this turn's steps
    operator_continuation: bool = false,
    /// display gate for streamed reasoning (ACP session knob)
    show_thinking: bool = false,
    budget: Budget = .{ .max_steps = 0, .max_cont = 0, .max_tokens = 0 },
    /// Run time budget, set by the caller (main/ACP) just before runTurn.
    /// All-zero = no limit. All three are `.awake` monotonic timestamps in
    /// nanoseconds: the clock pauses while the host sleeps, so the limit
    /// measures active time, not wall-clock.
    ///   deadline_ns    the total limit L (now + L*1e9)
    ///   work_deadline_ns  L - reserve: the loop stops here
    ///   warn_ns       min(L * 0.8, L - 2 * reserve): the soft note fires
    ///                 once here (only L >= 30s)
    time_budget: TimeBudget = .{},
    /// per-run tool context, one slot per tool family: the tool modules own
    /// the concrete type and cast (engine cannot import them: the import
    /// direction is tools → engine, cycle guard). main builds them per run.
    fs_ctx: ?*anyopaque = null,
    shell_ctx: ?*anyopaque = null,
    skills_ctx: ?*anyopaque = null,
    mcp_ctx: ?*anyopaque = null,
    text_ctx: ?*anyopaque = null,
    totals: *wire.Totals,
    /// last usage from the model (wire.zig Usage), shared like totals
    usage: *?wire.Usage,
    /// id of the tool call being dispatched right now
    current_call: ?[]const u8 = null,
    /// resolved session-log directory (main fills it; spill files live in
    /// <session_dir>/spill). Empty = spills disabled (no dir to write to).
    session_dir: []const u8 = "",
    /// Run context: the fields the turn loop and report path need.
    ctx: Ctx = .{},

    pub const Ctx = struct {
        /// installed skills (list_skills/read_skill see these; main loads them)
        skills: []const @import("skills.zig").SkillMeta = &.{},
        /// the run's report JSON schema, when the task expects one
        report: ?std.json.Value = null,
        /// the last accepted, redacted report value
        reported: ?std.json.Value = null,
        /// working directory the gate paths and deny messages resolve against
        cwd: []const u8 = ".",
        /// the resolved tuning — repeated by value (ctx.tuning:
        /// Tuning clone), so turn paths never chase cfg
        tuning: config.Tuning = .{},
        /// provenance for the result_capped callout (ctx.sources.lookup)
        sources: config.Sources = .{},
        /// enabled MCP server declarations (tools_mcp.McpTool checks emptiness)
        mcp_servers: []const config.McpDecl = &.{},
        /// names contributed by enabled MCP servers (remedy selection)
        mcp_tool_names: []const []const u8 = &.{},
        /// operator checks for this run; none before exec mode wires them
        checks: ?*checks.ChecksState = null,
        /// runner process env, so a check child can be built from a CLEARED
        /// map plus the passthrough names (checks never inherit the ambient
        /// environment). Null in tests that do not care.
        parent_env: ?*const std.process.Environ.Map = null,
        /// the policy object (built once by main, with yolo/exec flags baked in)
        policy: ?*policy.Policy = null,
        /// ctx.compact_warned: HashSet<CompactReason> — the latch
        /// is a 3-bit mask here (compact_fold.CompactReason is a 3-variant
        /// enum; bit index = @intFromEnum).
        compact_warned_bits: u8 = 0,
        /// consecutive-turn streak per compaction failure reason (index =
        /// @backingInt(CompactReason)). The latch dedups notes; this counts
        /// persistence, so a fold that keeps failing escalates to an honest
        /// stop instead of looping toward a full window. Reset on any
        /// successful fold. A plain array, not a pointer: Ctx is copied into
        /// the ACP pack.
        compact_fail_streak: [3]u8 = .{ 0, 0, 0 },
    };

    /// cancelled: the atomic or a direct flip.
    pub fn cancelledFlag(self: *const Engine) bool {
        if (self.cancel) |c| if (c.load(.acquire)) return true;
        return self.cancelled;
    }

    /// max_cont/max_tokens/max_steps — resolved per-turn budgets
    /// already live in `budget`; these read them.
    pub fn maxCont(self: *const Engine) u64 {
        return self.budget.max_cont;
    }
    pub fn maxTokens(self: *const Engine) u64 {
        return self.budget.max_tokens;
    }
    pub fn maxSteps(self: *const Engine) u64 {
        return self.budget.max_steps;
    }

    /// Seconds left until the run's WORK deadline (limit − reserve; `.awake`
    /// monotonic, host sleep excluded), or null when no time budget is
    /// armed. 0 when expired. A tool whose work could outlive the run clamps
    /// its own timeout to this. `now_ns` is the current `.awake` timestamp
    /// in ns.
    pub fn timeLeftSeconds(self: *const Engine, now_ns: u64) ?u64 {
        const tb = self.time_budget;
        if (!tb.isOn()) return null;
        // to the WORK deadline, not the hard limit: the reserve at the end
        // belongs to the final report and must not be spent on other work
        return tb.workLeftSeconds(now_ns);
    }

    /// Test-only shape: callers that run turns must bind their own storage
    /// for `totals` and `usage` first (binds pack-owned fields;
    /// binds per-run locals). A dangling stack pointer is a bug:
    /// always assign real storage after this init.
    pub fn init(alloc: Allocator, max_steps: u64, max_cont: u64, max_tokens: u64) Engine {
        return .{
            .alloc = alloc,
            .totals = undefined,
            .usage = undefined,
            .budget = .{
                .max_steps = max_steps,
                .max_cont = max_cont,
                .max_tokens = max_tokens,
            },
        };
    }

    /// Record usage from a completed model call.
    pub fn recordUsage(self: *Engine, u: wire.Usage) void {
        self.totals.*.add(u);
        self.usage.* = u;
    }

    /// Retained compaction seam. Defaults to NOOP_COMPACTION and is never
    /// wired to a real implementation: the live turn path calls the agent's
    /// own maybeCompact, not this hook. Kept for the seam shape and its test.
    pub fn maybeCompact(
        self: *Engine,
        msgs: []const []const u8,
        alloc: Allocator,
    ) !CompactOutcome {
        return self.compaction.maybeCompact(self, msgs, alloc);
    }

    /// ask_approval — returns the policy decision after a
    /// human prompt (exec mode never asks: the answer is a loud no).
    /// `grant_key` is what YesAll records for the shell key space.
    fn askApproval(
        self: *Engine,
        a: Allocator,
        prompt: []const u8,
        grant_key: []const u8,
    ) Allocator.Error!policy.Decision {
        if (self.mode == .exec) {
            try self.printStdout(a, " {s}[exec mode: auto-denied `{s}`]{s}\n", .{ g_style.dim, prompt, g_style.reset });
            return .deny;
        }
        const ui = self.ui.?;
        return switch (ui.onApproveCall(ui.self, self.current_call, prompt)) {
            .yes => .allow,
            .yes_all => {
                if (self.ctx.policy) |pol| try pol.allowShellForSession(grant_key);
                return .allow;
            },
            .no => .deny,
        };
    }

    /// ask_approval_tool — the file-tool prompt. YesAll is
    /// recorded against (tool, paths); path-less questions grant nothing.
    fn askApprovalTool(
        self: *Engine,
        a: Allocator,
        label: []const u8,
        tool: []const u8,
        paths: []const []const u8,
    ) Allocator.Error!policy.Decision {
        if (self.mode == .exec) {
            try self.printStdout(a, " {s}[exec mode: auto-denied `{s}`]{s}\n", .{ g_style.dim, tool, g_style.reset });
            return .deny;
        }
        const ui = self.ui.?;
        return switch (ui.onApproveCall(ui.self, self.current_call, label)) {
            .yes => .allow,
            .yes_all => {
                if (paths.len > 0) if (self.ctx.policy) |pol| try pol.allowToolForSession(tool, paths);
                return .allow;
            },
            .no => .deny,
        };
    }

    fn printStdout(self: *Engine, a: Allocator, comptime fmt: []const u8, args: anytype) !void {
        const io = self.io orelse return;
        const line = a.print(fmt, args) catch return;
        var f = std.Io.File.stdout();
        var buf: [512]u8 = undefined;
        var w = f.writerStreaming(io, &buf);
        w.interface.writeAll(line) catch {};
        w.interface.flush() catch {};
    }

    /// The parallel-dispatch eligibility check: like gateTool but it never
    /// prompts. A call that policy allows outright (or that is already
    /// allowed for this session) is `.allow`; a deny, an ask that is not
    /// session-allowed, or any case that would need the operator is
    /// `.blocked`. A blocked call stays on the serial path (where the real
    /// gate and its prompt run). No policy means no gate: `.allow`.
    pub fn resolveGating(self: *Engine, tool: []const u8, paths: []const []const u8) enum { allow, blocked } {
        const pol = self.ctx.policy orelse return .allow;
        const verdict = pol.checkToolVerdict(tool, self.ctx.cwd, paths);
        return switch (verdict.decision) {
            .allow => .allow,
            .deny => .blocked,
            .ask => if (pol.isToolAllowedForSession(tool, paths)) .allow else .blocked,
        };
    }

    /// gate_tool — the file-side gate. Some(result) means the
    /// call is blocked and the result is what the model sees.
    pub fn gateTool(
        self: *Engine,
        a: Allocator,
        tool: []const u8,
        label: []const u8,
        paths: []const []const u8,
    ) Allocator.Error!?ToolResult {
        const pol = self.ctx.policy orelse return null;
        const verdict = pol.checkToolVerdict(tool, self.ctx.cwd, paths);
        switch (verdict.decision) {
            .allow => return null,
            .deny => {
                defer policy.freeToolDeny(pol, verdict.reason);
                return ToolResult.errResult(try denyMessage(a, tool, self.ctx.cwd, verdict.reason));
            },
            .ask => {
                if (pol.isToolAllowedForSession(tool, paths)) return null;
                switch (try self.askApprovalTool(a, label, tool, paths)) {
                    .allow => return null,
                    else => {
                        if (self.mode == .exec) return ToolResult.errResult(try a.print(
                            "{s}: no human to ask — exec mode denies ask-rules automatically.\n Add a [[policy.tool_rules]] entry with tool = \"{s}\", path = \"...\", decision = \"allow\", or run it from the repl.\n You cannot change policy: tell the user and stop.",
                            .{ tool, tool },
                        ));
                        return ToolResult.errResult(try a.print("{s}: rejected by user", .{tool}));
                    },
                }
            },
        }
    }

    /// gate_command — command-shaped tools (shell, text tools).
    pub fn gateCommand(
        self: *Engine,
        a: Allocator,
        cmd: []const u8,
        label: []const u8,
        ask_label: []const u8,
        visibility: policy.CmdVisibility,
    ) Allocator.Error!?ToolResult {
        const pol = self.ctx.policy orelse return null;
        const verdict = pol.decideVerdict(cmd);
        switch (verdict.decision) {
            .allow => return null,
            .deny => {
                defer policy.freeCmdDeny(pol, verdict.reason);
                return ToolResult.errResult(try policy.cmdDenyMessage(a, label, cmd, visibility, verdict.reason));
            },
            .ask => {
                switch (try self.askApproval(a, ask_label, cmd)) {
                    .allow => return null,
                    else => {
                        if (self.mode == .exec) return ToolResult.errResult(try a.print(
                            "{s}: no human to ask — exec mode denies ask-rules automatically.\n Add a [[policy.rules]] entry with decision = \"allow\" for this command, or run it from the repl.\n You cannot change policy: tell the user and stop.",
                            .{label},
                        ));
                        return ToolResult.errResult(try a.print("{s}: rejected by user", .{label}));
                    },
                }
            },
        }
    }

    /// gate_shell — the command is operator-visible, so denial
    /// text may quote it.
    pub fn gateShell(self: *Engine, a: Allocator, cmd: []const u8) Allocator.Error!?ToolResult {
        return self.gateCommand(a, cmd, "shell", cmd, .shown);
    }

    /// gate_text_tool — the rendered command carries secrets:
    /// never quoted back; the human sees the params-only ask_label. Deny text
    /// names the tool (label); the PROMPT names the call (ask_label).
    pub fn gateTextTool(
        self: *Engine,
        a: Allocator,
        rendered: []const u8,
        label: []const u8,
        ask_label: []const u8,
    ) Allocator.Error!?ToolResult {
        return self.gateCommand(a, rendered, label, ask_label, .withheld);
    }

    /// gate_mcp_tool — the MCP tool gate. Same rule matching, same ask
    /// machinery, but the gate text is tool DATA: the shell-shape
    /// classifiers (redirect, substitution) do not run, because a `>` or
    /// `$()` inside a model-supplied argument value is payload.
    pub fn gateMcpTool(
        self: *Engine,
        a: Allocator,
        rendered: []const u8,
        label: []const u8,
    ) Allocator.Error!?ToolResult {
        const pol = self.ctx.policy orelse return null;
        const verdict = pol.decideVerdictData(rendered);
        switch (verdict.decision) {
            .allow => return null,
            .deny => {
                defer policy.freeCmdDeny(pol, verdict.reason);
                return ToolResult.errResult(try policy.cmdDenyMessage(a, label, rendered, .withheld, verdict.reason));
            },
            .ask => {
                switch (try self.askApproval(a, label, rendered)) {
                    .allow => return null,
                    else => {
                        if (self.mode == .exec) return ToolResult.errResult(try a.print(
                            "{s}: no human to ask — exec mode denies ask-rules automatically.\n Add a [[policy.rules]] entry with decision = \"allow\" for this call, or run it from the repl.\n You cannot change policy: tell the user and stop.",
                            .{label},
                        ));
                        return ToolResult.errResult(try a.print("{s}: rejected by user", .{label}));
                    },
                }
            },
        }
    }
};

// Deny text and the request's tools array ----

/// deny_message — every cause names itself and the fix; a
/// model that sees only "blocked" burns turns retrying.
pub fn denyMessage(a: Allocator, tool: []const u8, cwd: []const u8, reason: ?policy.ToolDeny) Allocator.Error![]const u8 {
    // GAP: the operator-facing remedy lines ("Add a [[policy...]] entry",
    // "rerun with --yolo") name actions only the operator can take, yet the
    // model reads the same message — and a model that keeps retrying a call
    // it can never get through burns a full request per retry until a loop
    // guard kills the run. Denies whose only remedy is an operator action
    // therefore carry one model-addressed line; denies with a model-side
    // remedy (a different path, the on-disk spelling, a different command)
    // keep their own advice and stay as they were.
    const stop_line = "\n You cannot change policy: tell the user and stop.";
    const flat = "{s}: blocked by policy (exec needs matching tool_rules allow, or --yolo --allow-unmatched){s}";
    const r = reason orelse return try a.print(flat, .{ tool, stop_line });
    switch (r) {
        .symlink_trap => |t| return try a.print(
            "{s}: blocked — path spelling mismatch.\n given: {s}\n on disk: {s}\n Use the on-disk spelling, or a path under the working directory {s}.\n No policy rule and no flag lifts this gate.",
            .{ tool, t.given, t.on_disk, cwd },
        ),
        .protected_path => |p| return try a.print(
            "{s}: blocked — protected path.\n path: {s}\n VCS internals and the kabli home dir are never writable by file tools.\n Use a path outside them.",
            .{ tool, p },
        ),
        .key_file => |p| return try a.print(
            "{s}: blocked — this is the API key file.\n path: {s}\n kabli read this key at startup; its tools never read it back to the model.\n Use a different path. No flag lifts this gate.",
            .{ tool, p },
        ),
        .rule_deny => |t| {
            const shown = if (t.path) |g| try a.print("\"{s}\"", .{g}) else "\"*\" (any path)";
            return try a.print(
                "{s}: blocked by your policy rule.\n rule: tool = \"{s}\", path = {s}, decision = \"deny\"\n Pick another path, or ask the operator to change the rule.",
                .{ tool, t.tool, shown },
            );
        },
        .oom_deny => |what| return try a.print(
            "{s}: blocked — an allocation failed while {s}.\n The gate refuses rather than guess; retry the call, or free memory.",
            .{ tool, what },
        ),
        .permission_denied => |pp| return try a.print(
            "{s}: blocked — permission denied: a directory on the way to `{s}` is not readable or searchable by this process.\n The gate refuses rather than guess; tell the operator to fix the path permissions (or use a path outside it).",
            .{ tool, pp },
        ),
        .unmatched_in_exec => |p| return try a.print(
            "{s}: blocked — no policy rule matches this path, and exec mode denies by default.\n path: {s} (working directory: {s})\n Add a [[policy.tool_rules]] entry with tool = \"{s}\", path = \"...\", decision = \"allow\", or rerun with --yolo --allow-unmatched.\n You cannot change policy: tell the user and stop.",
            .{ tool, p, cwd, tool },
        ),
        .repeat_loop => |t| {
            // A loop guard, not a policy decision: never says "blocked by
            // policy", never says "rejected by user". The call is named by
            // its masked arguments; the message claims nothing beyond the
            // identity fact and names ONE remedy, split by the mechanical
            // facts. The identity fact splits too: the executions
            // bound fires with outputs that never repeated — claiming
            // "same digest each time" there would be a false statement.
            const named = if (t.args) |ah|
                try a.print("{s} {s}", .{ tool, ah })
            else
                tool;
            if (t.failed_loop) {
                // the failure-streak stop: the SAME command keeps FAILING
                // across edits. Its output text varies run to run, so the
                // digest guard never fired; this counts the failure class,
                // not the output. The work is NOT verified — say so plainly.
                return try a.print(
                    "{s}: stopped — this command has failed {d} times in a row while you kept editing, each run with different output, so it is a loop, not progress. Nothing was executed. No policy rule was involved. The work is NOT verified. Change the approach (read the error, fix the cause), run a different check, or state the current result and finish.",
                    .{ named, t.count },
                );
            }
            const wb = if (t.wrote_between)
                "one call that could change the workspace ran between them"
            else
                "no call between them could change the workspace";
            const base = try a.print(
                "{s}: skipped — this exact call with identical arguments already ran {d} time(s) this turn, {s}; {s}. Nothing was executed. No policy rule was involved.",
                .{ named, t.count, if (t.same_digest) "same digest each time" else "no write-capable call between them", wb },
            );
            if (!t.same_digest) {
                // the executions bound: the remedy is a change to the
                // workspace or to the command, never an output claim
                if (t.ok) return try a.print(
                    "{s}\n the verification is complete; finish the turn",
                    .{base},
                );
                if (std.mem.eql(u8, tool, "shell")) return try a.print(
                    "{s}\n If diagnosis is complete, apply the fix with apply_patch or write_file instead of running further diagnostics. Shell state does not persist between calls: every call starts in the recorded working directory.",
                    .{base},
                );
                return base;
            }
            if (t.ok) {
                if (!t.wrote_between) return try a.print(
                    "{s}\n the verification is complete; finish the turn",
                    .{base},
                );
                return try a.print(
                    "{s}\n the budget for identical outputs is used; vary the check output or finish",
                    .{base},
                );
            }
            const failing = try a.print(
                "{s}\n The same output came back {d} times, although your command changed. The change did not reach the output. Verify the working directory and the files under test.",
                .{ base, t.count },
            );
            if (std.mem.eql(u8, tool, "shell")) return try a.print(
                "{s}\n If diagnosis is complete, apply the fix with apply_patch or write_file instead of running further diagnostics. Shell state does not persist between calls: every call starts in the recorded working directory.",
                .{failing},
            );
            return failing;
        },
    }
}

/// build_tools_json — one entry per registry tool. Schemas are
/// rendered by the tools (json text) and re-parsed into the request tree.
pub fn buildToolsJson(a: Allocator, reg: []const Tool) !std.json.Value {
    var list = std.json.Array.init(a);
    for (reg) |*t| try list.append(try toolValue(a, t));
    return .{ .array = list };
}

// Registry pure fns — ----

/// One MCP server's contributed tool names (mcp_by_server entry).
pub const McpServerTools = struct {
    server: []const u8,
    tools: []const []const u8,
};

pub const ToolListParse = union(enum) {
    ok: [][]const u8,
    err: []const u8,
};

/// Parse a comma-separated --tool list: trim, dedupe, expand `server/*`
/// through the MCP map, reject unknown names.
pub fn parseToolList(
    alloc: Allocator,
    s: []const u8,
    known: []const []const u8,
    mcp_by_server: []const McpServerTools,
) !ToolListParse {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |raw_name| {
        const name = std.mem.trim(u8, raw_name, " \t\r\n");
        if (name.len == 0) continue;
        if (std.mem.endsWith(u8, name, "/*")) {
            const server = name[0 .. name.len - 2];
            var hits: std.ArrayList([]const u8) = .empty;
            defer hits.deinit(alloc);
            for (mcp_by_server) |m| {
                if (std.mem.eql(u8, m.server, server)) try hits.appendSlice(alloc, m.tools);
            }
            if (hits.items.len == 0) {
                out.deinit(alloc);
                return .{ .err = try alloc.print(
                    "no MCP server `{s}` contributed a tool (it may not be enabled, or it advertised none): `{s}`",
                    .{ server, name },
                ) };
            }
            for (hits.items) |h| {
                if (!contains(out.items, h)) try out.append(alloc, h);
            }
            continue;
        }
        if (!contains(known, name)) {
            out.deinit(alloc);
            const joined: ?[]u8 = std.mem.join(alloc, ",", known) catch null;
            defer if (joined) |j| alloc.free(j);
            return .{ .err = try alloc.print(
                "unknown tool `{s}` (known: {s})",
                .{ name, joined orelse "known tools" },
            ) };
        }
        if (!contains(out.items, name)) try out.append(alloc, name);
    }
    return .{ .ok = try out.toOwnedSlice(alloc) };
}

fn contains(hay: []const []const u8, needle: []const u8) bool {
    for (hay) |h| if (std.mem.eql(u8, h, needle)) return true;
    return false;
}

/// Order-preserving subset of a name list: restrictive-only, the result never
/// exceeds its input. (, on names — the Tool vtable form is the
/// caller's concern.)
pub fn filterToolNames(
    alloc: Allocator,
    reg: []const []const u8,
    allowed: ?[]const []const u8,
) ![][]const u8 {
    const names = allowed orelse return try alloc.dupe([]const u8, reg);
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    for (reg) |t| {
        if (contains(names, t)) try out.append(alloc, t);
    }
    return out.toOwnedSlice(alloc);
}

/// tool_names — names in registry order (the prompt and the
/// allowlist validation both key on this exact order).
pub fn toolNames(a: Allocator, reg: []const Tool) Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (reg) |t| try out.append(a, t.name());
    return out.toOwnedSlice(a);
}

/// Names of explicitly loaded custom tools an allowlist would silently drop;
/// callers warn at startup instead of shrinking with no trace.
pub fn customToolsDropped(
    alloc: Allocator,
    custom: []const []const u8,
    allowed: ?[]const []const u8,
) ![][]const u8 {
    const names = allowed orelse return try alloc.alloc([]const u8, 0);
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    for (custom) |c| {
        if (!contains(names, c)) try out.append(alloc, c);
    }
    return out.toOwnedSlice(alloc);
}

// Approval parse — (fail closed) ----

pub const Approval = enum { yes, no, yes_all };

pub fn parseApproval(s: []const u8) ?Approval {
    const t = std.mem.trim(u8, s, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(t, "y") or std.ascii.eqlIgnoreCase(t, "yes")) return .yes;
    if (t.len == 0 or std.ascii.eqlIgnoreCase(t, "n") or std.ascii.eqlIgnoreCase(t, "no")) return .no;
    if (std.ascii.eqlIgnoreCase(t, "a") or std.ascii.eqlIgnoreCase(t, "all")) return .yes_all;
    return null;
}

// Tests — ported pure tests (budget accounting, dispatch decisions) ----

const testing = std.testing;

test "TimeBudget: zero limit is off; the reserve is derived and never adds to the limit" {
    try testing.expect(!TimeBudget.start(1000, 0).isOn());
    const S = std.time.ns_per_s;
    // L=600: reserve = 600/5 = 120 -> clamped to 30; work deadline at 570 s
    const b600 = TimeBudget.start(1000 * S, 600);
    try testing.expect(b600.isOn());
    try testing.expectEqual(@as(u64, 30), b600.reserve_s);
    try testing.expectEqual(@as(u64, 1000 * S + 570 * S), b600.work_deadline_ns);
    try testing.expectEqual(@as(u64, 1000 * S + 600 * S), b600.deadline_ns);
    // warn at 80%: 480 s past start
    try testing.expectEqual(@as(u64, 1000 * S + 480 * S), b600.warn_ns);
    // L=60: reserve = 12; work stops at 48 s. 80% is 48 s (== work stop),
    // so the note fires one reserve earlier, at L - 2*reserve = 36 s:
    // 12 s of work remain after it.
    const b60 = TimeBudget.start(0, 60);
    try testing.expectEqual(@as(u64, 12), b60.reserve_s);
    try testing.expectEqual(@as(u64, 48 * S), b60.work_deadline_ns);
    try testing.expectEqual(@as(u64, 36 * S), b60.warn_ns);
    try testing.expect(b60.warn_ns < b60.work_deadline_ns);
    try testing.expectEqual(@as(u64, 12), b60.workLeftSeconds(b60.warn_ns));
    // L=30: reserve = 6; work stops at 24 s; the note fires at 18 s
    const b30 = TimeBudget.start(0, 30);
    try testing.expectEqual(@as(u64, 6), b30.reserve_s);
    try testing.expectEqual(@as(u64, 24 * S), b30.work_deadline_ns);
    try testing.expectEqual(@as(u64, 18 * S), b30.warn_ns);
    // L=150: reserve = 30; work stops at 120 s; the note fires at 90 s
    const b150 = TimeBudget.start(0, 150);
    try testing.expectEqual(@as(u64, 30), b150.reserve_s);
    try testing.expectEqual(@as(u64, 120 * S), b150.work_deadline_ns);
    try testing.expectEqual(@as(u64, 90 * S), b150.warn_ns);
    // L=300: reserve = 30 (clamped); work stops at 270 s; 80% is 240 s,
    // which already leaves a reserve of work: the warn point is 240 s.
    const b300 = TimeBudget.start(0, 300);
    try testing.expectEqual(@as(u64, 30), b300.reserve_s);
    try testing.expectEqual(@as(u64, 240 * S), b300.warn_ns);
    try testing.expectEqual(@as(u64, 30), b300.workLeftSeconds(b300.warn_ns));
    // L=10: reserve = min(2,30) = 2; no warn point under 30 s
    const b10 = TimeBudget.start(0, 10);
    try testing.expectEqual(@as(u64, 2), b10.reserve_s);
    try testing.expectEqual(@as(u64, 8 * S), b10.work_deadline_ns);
    try testing.expectEqual(@as(u64, 0), b10.warn_ns);
    // L=4: reserve = clamp(0,1,30) = 1
    const b4 = TimeBudget.start(0, 4);
    try testing.expectEqual(@as(u64, 1), b4.reserve_s);
    try testing.expectEqual(@as(u64, 3 * S), b4.work_deadline_ns);
    // expired states
    try testing.expect(!b10.workExpired(7 * S));
    try testing.expect(b10.workExpired(8 * S));
    try testing.expect(!b10.hardExpired(9 * S));
    try testing.expect(b10.hardExpired(10 * S));
    // seconds left round up; 0 when expired
    try testing.expectEqual(@as(u64, 2), b10.leftSeconds(8 * S + 1));
    try testing.expectEqual(@as(u64, 0), b10.leftSeconds(11 * S));
    try testing.expectEqual(@as(u64, 1), b10.workLeftSeconds(7 * S + 1));
    try testing.expectEqual(@as(u64, 0), b10.workLeftSeconds(8 * S));
}

test "budget charges steps and stops at the limit" {
    var b = Budget{ .max_steps = 3, .max_cont = 2, .max_tokens = 100 };
    try testing.expectEqual(Budget.StepCharge.ok, b.chargeStep());
    try testing.expectEqual(Budget.StepCharge.ok, b.chargeStep());
    try testing.expectEqual(Budget.StepCharge.ok, b.chargeStep());
    // steps > max_steps stops; the 4th charge is the stop
    try testing.expectEqual(Budget.StepCharge.step_limit, b.chargeStep());
    try testing.expectEqual(@as(u64, 4), b.steps);
}

test "budget bounds auto-continues per turn" {
    var b = Budget{ .max_steps = 10, .max_cont = 2, .max_tokens = 100 };
    try testing.expectEqual(Budget.ContCharge.ok, b.chargeContinue());
    try testing.expectEqual(Budget.ContCharge.ok, b.chargeContinue());
    try testing.expectEqual(Budget.ContCharge.cont_exhausted, b.chargeContinue());
    try testing.expectEqual(@as(u64, 2), b.conts);
}

test "zero max_cont means auto-continue off" {
    var b = Budget{ .max_steps = 10, .max_cont = 0, .max_tokens = 100 };
    try testing.expectEqual(Budget.ContCharge.cont_exhausted, b.chargeContinue());
}

test "token estimate is bytes/4 and gates the budget" {
    try testing.expectEqual(@as(u64, 25), Budget.estimateTokens(100));
    var b = Budget{ .max_steps = 1, .max_cont = 1, .max_tokens = 25 };
    try testing.expect(b.fitsEstimate(100));
    // 101/4 = 25 still fits; 104/4 = 26 does not
    try testing.expect(b.fitsEstimate(101));
    try testing.expect(!b.fitsEstimate(104));
}

test "dispatch decision: forced finalization refuses even a charged call" {
    try testing.expectEqual(DispatchDecision.refuse, dispatchDecision(true, true));
    try testing.expectEqual(DispatchDecision.execute, dispatchDecision(false, true));
    try testing.expectEqual(DispatchDecision.refuse, dispatchDecision(false, false));
}

test "repeat limit: shell and non-pure reads use the shell limit" {
    try testing.expect(isPureRead("read_file"));
    try testing.expect(!isPureRead("shell"));
    try testing.expectEqual(@as(u32, 8), repeatLimitFor("shell", 4, 8));
    try testing.expectEqual(@as(u32, 8), repeatLimitFor("write_file", 4, 8));
    try testing.expectEqual(@as(u32, 4), repeatLimitFor("read_file", 4, 8));
    try testing.expectEqual(@as(u32, 4), repeatLimitFor("grep", 4, 8));
}

test "tool result constructors" {
    const ok = ToolResult.okResult("fine");
    try testing.expect(ok.ok and !ok.self_capped);
    const err = ToolResult.errResult("bad");
    try testing.expect(!err.ok);
    const capped = ToolResult.selfCappedOk("capped");
    try testing.expect(capped.ok and capped.self_capped);
}

test "turn state charges a continue before returning to model_call" {
    var st = TurnState{ .budget = .{ .max_steps = 5, .max_cont = 1, .max_tokens = 10 } };
    st.phase = .auto_continue;
    st.advance();
    try testing.expectEqual(TurnPhase.model_call, st.phase);
    try testing.expectEqual(@as(u64, 1), st.budget.conts);
    st.advance(); // model_call -> dispatch
    st.advance(); // dispatch -> done
    try testing.expectEqual(TurnPhase.done, st.phase);
    try testing.expect(st.stop != null);
}

test "turn state exhausts conts into no_progress" {
    var st = TurnState{ .budget = .{ .max_steps = 5, .max_cont = 0, .max_tokens = 10 } };
    st.phase = .auto_continue;
    st.advance();
    try testing.expectEqual(TurnPhase.done, st.phase);
    try testing.expectEqual(Stop.no_progress, st.stop.?);
}

test "engine records usage into totals" {
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var eng = Engine.init(testing.allocator, 10, 2, 100);
    eng.totals = &totals;
    eng.usage = &usage;
    eng.recordUsage(.{ .prompt_tokens = 10, .completion_tokens = 5 });
    try testing.expectEqual(@as(u64, 1), eng.totals.*.calls);
    try testing.expectEqual(@as(u64, 5), eng.totals.*.out);
    try testing.expect(eng.usage.* != null);
}

test "usage and totals storage is shared by pointer across engine builds" {
    // binds pack.usage/pack.totals into every per-prompt Engine so a
    // conversation's accounting accumulates. The Zig engine holds pointers
    // to caller-owned storage; two builds over the same storage see one
    // state.
    var totals = wire.Totals{};
    var usage: ?wire.Usage = null;
    var e1 = Engine.init(testing.allocator, 10, 2, 100);
    e1.totals = &totals;
    e1.usage = &usage;
    e1.recordUsage(.{ .prompt_tokens = 3, .completion_tokens = 7 });
    var e2 = Engine.init(testing.allocator, 10, 2, 100);
    e2.totals = &totals;
    e2.usage = &usage;
    try testing.expectEqual(@as(u64, 1), e2.totals.calls);
    try testing.expectEqual(@as(u64, 7), e2.totals.out);
    try testing.expectEqual(@as(u64, 7), e2.usage.*.?.completion_tokens);
}

test "tool list parsing rejects unknown and normalizes" {
    // tool_list_parsing_rejects_unknown
    const known = [_][]const u8{ "shell", "read_file", "write_file", "apply_patch", "ask_user", "grep", "list_skills", "read_skill" };
    const none = [_]McpServerTools{};
    const ok = try parseToolList(testing.allocator, "shell,grep", &known, &none);
    try testing.expect(ok.ok.len == 2);
    testing.allocator.free(ok.ok);
    const bad = try parseToolList(testing.allocator, "shell,rm_rf", &known, &none);
    try testing.expect(std.mem.indexOf(u8, bad.err, "unknown tool `rm_rf`") != null);
    try testing.expect(std.mem.indexOf(u8, bad.err, "read_skill") != null);
    testing.allocator.free(bad.err);
    const empty = try parseToolList(testing.allocator, " ", &known, &none);
    try testing.expectEqual(@as(usize, 0), empty.ok.len);
    testing.allocator.free(empty.ok);
    const norm = try parseToolList(testing.allocator, " grep,grep,shell ", &known, &none);
    try testing.expectEqualStrings("grep", norm.ok[0]);
    try testing.expectEqualStrings("shell", norm.ok[1]);
    testing.allocator.free(norm.ok);
}

test "tool list wildcard expands an mcp server and rejects an empty one" {
    const known = [_][]const u8{"shell"};
    const mcp = [_]McpServerTools{.{ .server = "docs", .tools = &.{ "find_page", "read_page" } }};
    const ok = try parseToolList(testing.allocator, "shell,docs/*", &known, &mcp);
    try testing.expectEqual(@as(usize, 3), ok.ok.len);
    try testing.expectEqualStrings("find_page", ok.ok[1]);
    testing.allocator.free(ok.ok);
    const bad = try parseToolList(testing.allocator, "nope/*", &known, &mcp);
    try testing.expect(std.mem.indexOf(u8, bad.err, "no MCP server `nope`") != null);
    testing.allocator.free(bad.err);
}

test "filtered registry preserves order and never grows" {
    const full = [_][]const u8{ "shell", "read_file", "write_file", "grep" };
    const rev = [_][]const u8{ "grep", "write_file", "read_file", "shell" };
    const same = try filterToolNames(testing.allocator, &full, &rev);
    try testing.expectEqual(@as(usize, 4), same.len);
    try testing.expectEqualStrings("shell", same[0]);
    testing.allocator.free(same);
    const sub = try filterToolNames(testing.allocator, &full, &.{ "grep", "shell" });
    try testing.expectEqual(@as(usize, 2), sub.len);
    try testing.expectEqualStrings("shell", sub[0]);
    try testing.expectEqualStrings("grep", sub[1]);
    testing.allocator.free(sub);
    const none = try filterToolNames(testing.allocator, &full, &.{});
    try testing.expectEqual(@as(usize, 0), none.len);
    testing.allocator.free(none);
    const all = try filterToolNames(testing.allocator, &full, null);
    try testing.expectEqual(@as(usize, 4), all.len);
    testing.allocator.free(all);
}

test "custom tools dropped by allowlist are named" {
    const custom = [_][]const u8{ "threat_lookup", "other" };
    const none = try customToolsDropped(testing.allocator, &custom, null);
    try testing.expectEqual(@as(usize, 0), none.len);
    testing.allocator.free(none);
    const allow = [_][]const u8{ "shell", "threat_lookup" };
    const dropped = try customToolsDropped(testing.allocator, &custom, &allow);
    try testing.expectEqual(@as(usize, 1), dropped.len);
    try testing.expectEqualStrings("other", dropped[0]);
    testing.allocator.free(dropped);
    const empty_allow = try customToolsDropped(testing.allocator, &custom, &.{});
    try testing.expectEqual(@as(usize, 2), empty_allow.len);
    testing.allocator.free(empty_allow);
}

test "approval answers parse fail closed" {
    try testing.expectEqual(Approval.yes, parseApproval("y").?);
    try testing.expectEqual(Approval.yes, parseApproval("YES").?);
    try testing.expectEqual(Approval.no, parseApproval("n").?);
    try testing.expectEqual(Approval.no, parseApproval("").?);
    try testing.expectEqual(Approval.yes_all, parseApproval("a").?);
    try testing.expectEqual(Approval.yes_all, parseApproval("all").?);
    try testing.expect(parseApproval("/quit") == null);
    try testing.expect(parseApproval("maybe") == null);
    try testing.expect(parseApproval("\x04") == null);
}

test "a spill keeps the masked full output and names it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const raw = "token=sk-super-secret and plain text";
    const secrets = [_][]const u8{"sk-super-secret"};
    const note = (try spillWrite(testing.allocator, testing.io, dir, 7, raw, &secrets, 10_000)).?;
    defer testing.allocator.free(note.path);
    defer testing.allocator.free(note.note);
    try testing.expect(std.mem.endsWith(u8, note.path, "spill-7.txt"));
    try testing.expectEqual(raw.len, note.bytes);
    try testing.expect(std.mem.indexOf(u8, note.note, "spill-7.txt") != null);
    try testing.expect(std.mem.indexOf(u8, note.note, "36 bytes") != null);
    try testing.expect(std.mem.indexOf(u8, note.note, SPILL_MARK) != null);
    // the file on disk is masked like history
    const f = try std.Io.Dir.cwd().openFile(std.testing.io, note.path, .{});
    defer f.close(std.testing.io);
    var buf: [128]u8 = undefined;
    _ = try f.readPositionalAll(std.testing.io, &buf, 0);
    const kept = buf[0..@intCast(try f.length(std.testing.io))];
    try testing.expect(std.mem.indexOf(u8, kept, "sk-super-secret") == null);
    try testing.expect(std.mem.indexOf(u8, kept, "[redacted]") != null);
}

test "spill over the cap keeps nothing" {
    // over the spill cap — nothing kept, no note
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const raw = "0123456789";
    const none = try spillWrite(testing.allocator, testing.io, dir, 8, raw, &.{}, 5);
    try testing.expect(none == null);
}

test "redact masks every occurrence of every secret" {
    const out = try redact(testing.allocator, "a KEY b KEY c", &.{"KEY"});
    defer testing.allocator.free(out);
    try testing.expectEqualStrings("a [redacted] b [redacted] c", out);
}

test "default compaction seam defers without touching the turn" {
    var eng = Engine.init(testing.allocator, 10, 2, 100);
    const out = try eng.maybeCompact(&.{ "m1", "m2" }, testing.allocator);
    try testing.expectEqual(CompactOutcome.too_small, out);
}

test "file-tool denies tell the model it cannot change policy; matched denies do not" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const stop = "You cannot change policy";
    // flat exec block: the only remedy is an operator rule or a flag
    const m1 = try denyMessage(a, "read_file", "/w", null);
    try testing.expect(std.mem.indexOf(u8, m1, stop) != null);
    // unmatched in exec: same
    const m2 = try denyMessage(a, "read_file", "/w", .{ .unmatched_in_exec = "/w/f.txt" });
    try testing.expect(std.mem.indexOf(u8, m2, stop) != null);
    // a matched deny keeps its own advice: pick another path
    const m3 = try denyMessage(a, "read_file", "/w", .{ .rule_deny = .{ .tool = "read_file", .path = "/w/f.txt" } });
    try testing.expect(std.mem.indexOf(u8, m3, stop) == null);
}

/// One tool's wire descriptor: {"type":"function","function":{name,
/// description, parameters}}. The schema string renders through a parse
/// (schemaFn returns JSON text).
pub fn toolValue(a: Allocator, t: *const Tool) !std.json.Value {
    const schema_str = try t.schema(a);
    defer a.free(schema_str);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, schema_str, .{});
    const params = parsed.value;
    var function = try std.json.ObjectMap.init(a, &.{}, &.{});
    try function.put(a, "name", .{ .string = t.name() });
    try function.put(a, "description", .{ .string = t.description() });
    try function.put(a, "parameters", params);
    const fobj = std.json.Value{ .object = function };
    var outer = try std.json.ObjectMap.init(a, &.{}, &.{});
    try outer.put(a, "type", .{ .string = "function" });
    try outer.put(a, "function", fobj);
    return std.json.Value{ .object = outer };
}

// Ui seam (`trait Ui`) as a vtable ----

pub const Ui = struct {
    /// *anyopaque self pointer of the concrete implementation.
    self: *anyopaque,
    onToken: *const fn (self: *anyopaque, t: []const u8) void = noopToken,
    onThinking: *const fn (self: *anyopaque, t: []const u8) void = noopToken,
    onTextDone: *const fn (self: *anyopaque, text: []const u8) void = noopToken,
    onToolStart: *const fn (self: *anyopaque, id: []const u8, name: []const u8, args: []const u8) void = noopToolStart,
    onToolResult: *const fn (self: *anyopaque, id: []const u8, name: []const u8, ok: bool, content: []const u8) void = noopToolFinish,
    /// tool_truncated: an announced call that will never run
    /// (output-limit cut).
    onToolTruncated: *const fn (self: *anyopaque, id: []const u8, name: []const u8) void = noopIdName,
    /// result_capped — the operator's half of the splice notice.
    /// `source` is the provenance of result_max_chars ("default" | "file" |
    /// "env" | "flag"); an operator comparing two numbers sees which layer
    /// actually ran.
    onResultCapped: *const fn (self: *anyopaque, id: []const u8, name: []const u8, ok: bool, raw_len: usize, cap: usize, source: []const u8) void = noopCapped,
    onNote: *const fn (self: *anyopaque, s: []const u8) void = noopToken,
    /// approve/approve_call — the default DENIES (fail closed: an
    /// ask verdict is denied, and a UI that cannot prompt must say no).
    onApproveCall: *const fn (self: *anyopaque, call_id: ?[]const u8, cmd: []const u8) Approval = denyApproval,
    /// ask — a tool question for the human; None means silence,
    /// which the ask tool renders as a denial.
    onAsk: *const fn (self: *anyopaque, question: []const u8) ?[]const u8 = noAnswer,

    fn noopToken(_: *anyopaque, _: []const u8) void {}
    fn noopToolStart(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) void {}
    fn noopToolFinish(_: *anyopaque, _: []const u8, _: []const u8, _: bool, _: []const u8) void {}
    fn noopIdName(_: *anyopaque, _: []const u8, _: []const u8) void {}
    fn noopCapped(_: *anyopaque, _: []const u8, _: []const u8, _: bool, _: usize, _: usize, _: []const u8) void {}
    fn denyApproval(_: *anyopaque, _: ?[]const u8, _: []const u8) Approval {
        return .no;
    }
    fn noAnswer(_: *anyopaque, _: []const u8) ?[]const u8 {
        return null;
    }
};

/// NoopUi: the do-nothing implementation.
pub const NoopUi = struct {
    var noop_self: u8 = 0;

    pub fn vtable() *Ui {
        comptime var vt: ?*Ui = null;
        if (vt == null) {
            const s = struct {
                var stored: Ui = .{ .self = @ptrCast(&noop_self) };
            };
            vt = &s.stored;
        }
        return vt.?;
    }
};
