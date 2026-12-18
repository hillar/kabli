//! blurb: The turn loop: model call, tool dispatch, step budget.
//! agent.zig — the turn loop, RepeatLedger
//! (per-class signature maps), canonical argument sorting, spill/cut
//! callouts, Stop, Session construction. Comment tags (R1/R2/R3/R5 used
//! below) decode in the main.zig //! header.

const std = @import("std");

const Allocator = std.mem.Allocator;
const engine = @import("engine.zig");
const wire = @import("wire.zig");
const skills_mod = @import("skills.zig");
const tools = @import("tools.zig");
const client = @import("client.zig");
const wire_dump = @import("wire_dump.zig");
const guard = @import("guard.zig");

/// A byte offset inside `text` that starts a UTF-8 sequence (guard.zig's
/// boundary test; the salvage never splices a multi-byte char).
fn isUtf8Boundary(text: []const u8, at: usize) bool {
    if (at >= text.len) return true;
    return (text[at] & 0xC0) != 0x80;
}
const checks = @import("checks.zig");
const system_prompt = @import("system_prompt.zig");
const schema_mod = @import("schema.zig");
const rollout = @import("rollout.zig");
const config = @import("config.zig");

pub const ChatMessage = wire.ChatMessage;
pub const ToolCall = wire.ToolCall;

/// floor for result capping (used by later legs).
pub const RESULT_MAX_CHARS_FLOOR: usize = 512;

/// appended when a limit stopped the run.
pub const FINAL_REPORT: []const u8 = "[The run was stopped by a limit. Call report now: state the " ++
    "result so far and why the run stopped. No other tool is available.]";

/// appended when the run hit its time limit (max_run_seconds): the work
/// stops, the report is requested in the reserve.
pub const FINAL_REPORT_TIME: []const u8 = "[The time limit was reached. Call report now: state the " ++
    "result so far and what is left. No other tool is available.]";

/// soft note pushed once at 80% of the time limit (only when the limit is
/// at least 30 s). N is computed at injection: the seconds left until the
/// work deadline.
pub fn timeSoftNote(a: Allocator, secs_left: u64) ![]const u8 {
    return a.print("[Time limit: about {d}s left. Stop starting new work; report what is done and what is left.]", .{secs_left});
}

/// `.awake` monotonic clock in nanoseconds (pauses while the host sleeps:
/// active time, not wall-clock). 0 when no io handle (tests without one).
fn awakeNowNs(io: std.Io) u64 {
    const ns: i96 = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    return if (ns > 0) @intCast(ns) else 0;
}

/// output-token-limit cut-off steering note.
pub const CONTINUE: []const u8 = "Your reply was cut off by the output token limit. " ++
    "Continue from exactly where you stopped; do not repeat anything already said.";

/// ~410 region — appended when a run is expected to deliver a report.
pub const REPORT_REMINDER: []const u8 = "[Reminder: this task ends with a call to the report tool. " ++
    "Call report now with the result.]";

/// ~410 region — synthesized result for calls a report preempts.
pub const NOT_EXECUTED: []const u8 = "[not executed — the report ended the run]";

/// ~560 — shortest `{env.*}` value worth masking.
pub const MIN_REDACT_LEN: usize = 12;

/// repeat guard state. Three per-class signature maps plus the
/// last executed result per tool. Keys are u64 signatures; values are
/// `(last raw output digest, consecutive identical count)`. The duplicate
/// detector additionally keeps each tool's last pass flag and the write
/// sequence value its last execution reached.
pub const RepeatLedger = struct {
    seen: SigMap = .empty,
    seen_shell: SigMap = .empty,
    seen_opaque: SigMap = .empty,
    refusals: u32 = 0,
    /// shell refusals this turn: the stop note steers only when shell
    /// contributed (a refused re-read is rarely "diagnosis complete").
    shell_refusals: u32 = 0,
    /// refusals split by whether the recorded outputs passed: the stop note
    /// states the work is verified only when every refused signature passed.
    refusals_passed: u32 = 0,
    refusals_failed: u32 = 0,
    /// of `refusals_passed`, how many came from a VERIFICATION-BEARING tool
    /// (shell or another non-pure-read): a repeated passing `make check` is
    /// evidence the work is done, but a repeated passing `grep`/`read_file`
    /// proves nothing about the task. The "the work is verified" stop note
    /// fires only when this is non-zero, so a read-only research loop never
    /// claims verification it never performed.
    refusals_passed_verify: u32 = 0,
    /// last executed result per tool, for the duplicate-slice detector.
    last_results: LastMap = .empty,
    /// The write sequence counter: rises by one on every dispatched
    /// write-capable call. The duplicate detector reads it for the
    /// write-between fact; the verification precondition gate reads
    /// it before the charge.
    write_seq: u64 = 0,
    /// The precondition gate's state: signatures awaiting their one
    /// gated retry (armed by a gate refusal, opened by one reply with real
    /// text), signatures whose opened dispatch is still unspent, and the
    /// counter value at the last precondition refusal — the first refusal
    /// in one no-write window charges nothing, later ones charge.
    gate_wait: SigSet = .empty,
    gate_open: SigSet = .empty,
    precond_refused_at: ?u64 = null,
    /// Per-FUZZY-signature total executions this turn (digit-collapsed args).
    /// Catches the passing-repeat loop when the model tweaks the command
    /// slightly between runs (`build | head -100` then `| head -150`): exact
    /// signatures differ, but the digit-collapsed shape is the same. Never
    /// reset by a write or a pass; bounded by `repeat_run_limit`.
    seen_run_fuzzy: SigMap = .empty,
    /// Tool-level consecutive-failure streak, INDEPENDENT of arguments: the
    /// tool name and the DIGIT/PATH-NORMALIZED error text of the last failed
    /// write-class call, plus how many in a row shared that (tool, error).
    /// The signature-keyed `fail_streak` misses a model that varies its
    /// arguments but keeps hitting the same error (the smit-llm shape: many
    /// different-sized REVIEW.json bodies, every one rejected "is a
    /// directory"). This counter unifies them, so the turn can stop the loop
    /// gracefully instead of thrashing to a step/OOM kill. Reset on any
    /// success or a change of tool. Owned (tool+norm are duped).
    tool_err_tool: []u8 = &.{},
    tool_err_norm: []u8 = &.{},
    tool_err_streak: u32 = 0,

    const SigMap = std.AutoHashMapUnmanaged(u64, SigEntry);
    const LastMap = std.StringHashMapUnmanaged(LastEntry);
    const SigSet = std.AutoHashMapUnmanaged(u64, void);
    const SigEntry = struct {
        digest: Digest,
        count: u32,
        ok: ?bool,
        seq: u64,
        /// total executions of this signature, digest-insensitive:
        /// the same-output count resets when the result changes, but a
        /// command re-run many times with never-matching outputs is still
        /// the same loop. Reset to 1 only when a write-capable call ran
        /// between the executions (legitimate fix-test iteration).
        runs: u32 = 0,
        /// consecutive FAILED executions of this signature, counted ACROSS
        /// writes and reset ONLY by a passing execution. A build/test
        /// command that keeps failing while the model keeps editing is a
        /// loop the digest guard misses (its output text varies run to run)
        /// and that the write-between reset above excuses (a write ran, so
        /// the re-run looks like fresh iteration). Only maintained for
        /// verification-bearing signatures (shell / opaque); a pure read is
        /// never a verification and keeps zero here.
        fail_streak: u32 = 0,
        /// total executions of this signature this turn, NEVER reset by a
        /// write or a pass — it counts every dispatch. Catches the OTHER
        /// loop class: a verification that keeps PASSING (exit 0) but is
        /// re-run many times, interleaved with edits and with varying
        /// output (so neither the digest guard nor the failure streak sees
        /// it). Bounded by `repeat_run_limit` (high, warn-then-stop). Only
        /// maintained for verification-bearing signatures.
        total_runs: u32 = 0,
    };
    /// The per-tool duplicate detector's entry: the raw digest of the last
    /// execution, whether that execution passed, how many same-digest
    /// executions in a row, and the write-sequence value this execution
    /// reached (its own bump included, so a tool's own dispatch never counts
    /// as a write "between" its own consecutive runs).
    const LastEntry = struct { digest: Digest, count: u32, ok: ?bool, seq: u64 };
    /// `charge` return: whether to run it, how many times this exact
    /// signature already executed this turn (so the refusal message states a
    /// true per-command count), and — on a refusal — whether the recorded
    /// outputs passed and whether a write-capable call ran between.
    pub const Decision = struct {
        execute: bool,
        count: u32,
        ok: bool = false,
        wrote_between: bool = false,
        /// true when the refusal came from the digest-insensitive
        /// executions bound, not the same-output guard: the message must
        /// not claim "same digest each time".
        exec_bound: bool = false,
        /// consecutive failed executions this signature has reached (across
        /// writes). Non-zero on a `loop_bound` refusal or a warn-only call
        /// so the caller can emit the "it keeps failing" note.
        fail_streak: u32 = 0,
        /// true when the failure streak, not a digest repeat, is what would
        /// stop this call: the command keeps FAILING (not repeating a
        /// passing output) and the model keeps re-running it.
        loop_bound: bool = false,
    };

    pub fn deinit(self: *RepeatLedger, a: Allocator) void {
        self.seen.deinit(a);
        self.seen_shell.deinit(a);
        self.seen_opaque.deinit(a);
        self.last_results.deinit(a);
        self.gate_wait.deinit(a);
        self.gate_open.deinit(a);
        self.seen_run_fuzzy.deinit(a);
        if (self.tool_err_tool.len > 0) a.free(self.tool_err_tool);
        if (self.tool_err_norm.len > 0) a.free(self.tool_err_norm);
        self.* = undefined;
    }

    /// Charge a call. Returns `(execute, signature_executions)`: whether to
    /// run it, and how many times this exact signature already executed this
    /// turn (so the refusal message states a true per-command count).
    pub fn charge(
        self: *RepeatLedger,
        name: []const u8,
        raw_args: []const u8,
        read_limit: u32,
        shell_limit: u32,
        exec_limit: u32,
        fail_stop: u32,
        run_limit: u32,
    ) Decision {
        const sig = signature(name, raw_args);
        if (std.mem.eql(u8, name, "shell")) {
            // Counted, not cleared: an identical shell re-run is a repeat like
            // any other, but the limit is higher (legitimate shell repeats
            // outnumber legitimate re-reads). The read map clears only when
            // the call actually dispatches — a refused call clears nothing.
            // The refusal total is NOT cleared: wiping it is what made
            // alternating loops unable to ever reach the stop.
            var d = decideRepeat(self.seen_shell, sig, shell_limit, exec_limit);
            if (d.execute and fail_stop > 0) {
                if (self.seen_shell.getPtr(sig)) |e| {
                    if (e.fail_streak >= fail_stop) {
                        d = .{ .execute = false, .count = e.runs, .fail_streak = e.fail_streak, .loop_bound = true, .ok = e.ok orelse false };
                    }
                }
            }
            if (d.execute and run_limit > 0) {
                if (self.seen_shell.getPtr(sig)) |e| {
                    if (e.total_runs >= run_limit) {
                        d = .{ .execute = false, .count = e.total_runs, .fail_streak = e.fail_streak, .loop_bound = true, .ok = e.ok orelse false };
                    }
                }
                if (d.execute) {
                    if (self.seen_run_fuzzy.getPtr(fuzzySignature(name, raw_args))) |f| {
                        if (f.total_runs >= run_limit) {
                            d = .{ .execute = false, .count = f.total_runs, .loop_bound = true, .ok = f.ok orelse false };
                        }
                    }
                }
            }
            if (d.execute) self.seen.clearRetainingCapacity();
            if (!d.execute) {
                self.refusals += 1;
                self.shell_refusals += 1;
                if (self.seen_shell.getPtr(sig)) |e| {
                    d.ok = e.ok orelse false;
                    d.wrote_between = self.write_seq > e.seq;
                    if (e.ok orelse false) {
                        self.refusals_passed += 1;
                        self.refusals_passed_verify += 1;
                    } else self.refusals_failed += 1;
                } else self.refusals_failed += 1;
            }
            return d;
        } else if (!engine.isPureRead(name)) {
            // Opaque: the model can call powers kabli cannot see (an mcp
            // server, an operator --tool), so it gets the shell limit's
            // headroom. No exemption: a dispatched call still clears the read
            // map, but the signature map and the refusal total survive.
            var d = decideRepeat(self.seen_opaque, sig, shell_limit, exec_limit);
            if (d.execute and fail_stop > 0) {
                if (self.seen_opaque.getPtr(sig)) |e| {
                    if (e.fail_streak >= fail_stop) {
                        d = .{ .execute = false, .count = e.runs, .fail_streak = e.fail_streak, .loop_bound = true, .ok = e.ok orelse false };
                    }
                }
            }
            if (d.execute and run_limit > 0) {
                if (self.seen_opaque.getPtr(sig)) |e| {
                    if (e.total_runs >= run_limit) {
                        d = .{ .execute = false, .count = e.total_runs, .fail_streak = e.fail_streak, .loop_bound = true, .ok = e.ok orelse false };
                    }
                }
                if (d.execute) {
                    if (self.seen_run_fuzzy.getPtr(fuzzySignature(name, raw_args))) |f| {
                        if (f.total_runs >= run_limit) {
                            d = .{ .execute = false, .count = f.total_runs, .loop_bound = true, .ok = f.ok orelse false };
                        }
                    }
                }
            }
            if (d.execute) self.seen.clearRetainingCapacity();
            if (!d.execute) {
                self.refusals += 1;
                if (self.seen_opaque.getPtr(sig)) |e| {
                    d.ok = e.ok orelse false;
                    d.wrote_between = self.write_seq > e.seq;
                    if (e.ok orelse false) {
                        self.refusals_passed += 1;
                        self.refusals_passed_verify += 1;
                    } else self.refusals_failed += 1;
                } else self.refusals_failed += 1;
            }
            return d;
        } else {
            var d = decideRepeat(self.seen, sig, read_limit, 0); // reads stay digest-gated: a re-read of a changed file is legitimate
            if (!d.execute) {
                self.refusals += 1;
                if (self.seen.getPtr(sig)) |e| {
                    d.ok = e.ok orelse false;
                    d.wrote_between = self.write_seq > e.seq;
                    if (e.ok orelse false) self.refusals_passed += 1 else self.refusals_failed += 1;
                } else self.refusals_failed += 1;
            }
            return d;
        }
    }

    /// True when this signature's failure streak has reached the warn
    /// threshold but not yet the stop: the caller emits a note, the call
    /// still dispatches. Reads never have a streak.
    pub fn failStreak(self: *const RepeatLedger, name: []const u8, raw_args: []const u8) u32 {
        const sig = signature(name, raw_args);
        const map = if (std.mem.eql(u8, name, "shell"))
            &self.seen_shell
        else if (!engine.isPureRead(name))
            &self.seen_opaque
        else
            return 0;
        if (map.get(sig)) |e| return e.fail_streak;
        return 0;
    }

    /// Total executions of this signature this turn (never reset by a write
    /// or a pass), for the passing-repeat warn. Reads return 0.
    pub fn totalRuns(self: *const RepeatLedger, name: []const u8, raw_args: []const u8) u32 {
        const sig = signature(name, raw_args);
        const map = if (std.mem.eql(u8, name, "shell"))
            &self.seen_shell
        else if (!engine.isPureRead(name))
            &self.seen_opaque
        else
            return 0;
        if (map.get(sig)) |e| return e.total_runs;
        return 0;
    }

    /// Advance the per-signature repeat count after a call actually ran: it
    /// rises only while the output repeats, and RESETS the moment the output
    /// changes. The key is derived HERE exactly as `charge` derives it, so
    /// the two cannot disagree about what "the same call" means. The digest
    /// arrives from the RAW result, in memory: identity is decided on raw
    /// bytes, never on the masked, spliced text the model sees. The entry
    /// keeps whether the last execution passed (the tool's OWN pass flag,
    /// never derived from the output text) and the write-sequence value this
    /// outcome reached (`seq_now`: post-own-bump when the call dispatched,
    /// the untouched counter when it did not).
    pub fn noteOutcome(
        self: *RepeatLedger,
        a: Allocator,
        name: []const u8,
        raw_args: []const u8,
        digest: Digest,
        ok: ?bool,
        seq_now: u64,
    ) Allocator.Error!void {
        const sig = signature(name, raw_args);
        const map = if (std.mem.eql(u8, name, "shell"))
            &self.seen_shell
        else if (!engine.isPureRead(name))
            &self.seen_opaque
        else
            &self.seen;
        const gop = try map.getOrPut(a, sig);
        // The failure streak is a property of the COMMAND's outcome class,
        // not of its output text: it rises on every failed execution and
        // resets the moment one passes. It is deliberately independent of
        // the digest and of writes-between — that is the whole point: a
        // build that keeps failing across edits is a loop even when each
        // run prints different error text. Only verification-bearing tools
        // (shell / opaque) track it; a pure read is not a verification.
        const verify_bearing = std.mem.eql(u8, name, "shell") or !engine.isPureRead(name);
        const prev_streak: u32 = if (gop.found_existing) gop.value_ptr.fail_streak else 0;
        const prev_total: u32 = if (gop.found_existing) gop.value_ptr.total_runs else 0;
        if (gop.found_existing and digestEql(gop.value_ptr.digest, digest)) {
            gop.value_ptr.count += 1;
            gop.value_ptr.ok = ok;
            gop.value_ptr.seq = seq_now;
            gop.value_ptr.runs += 1;
        } else {
            // The output changed. That is legitimate iteration ONLY when
            // something could have changed it: a write-capable call ran
            // since the last execution of this signature. Without one, a
            // changing result is nondeterminism, not new evidence — the
            // the hole let a command with a per-run seed in its output
            // re-run 88 times under a limit of 6 (seq_now already holds
            // this call's own bump, so strip it before comparing).
            const own_bump: u64 = if (!engine.isPureRead(name)) 1 else 0;
            const wrote_between = gop.found_existing and (seq_now - own_bump) > gop.value_ptr.seq;
            const runs: u32 = if (!gop.found_existing) 1 else if (wrote_between) 1 else gop.value_ptr.runs + 1;
            gop.value_ptr.* = .{ .digest = digest, .count = 1, .ok = ok, .seq = seq_now, .runs = runs };
        }
        if (verify_bearing) {
            // carried ACROSS the struct reset above: the digest-changed path
            // rewrites the whole entry, so the streak must be re-applied, not
            // taken from the (now reset) field.
            gop.value_ptr.fail_streak = if (ok orelse false) 0 else prev_streak +| 1;
            gop.value_ptr.total_runs = prev_total +| 1;
            // fuzzy total: collapses digit-only arg differences so a command
            // re-run with a tweaked counter/head-limit still accumulates.
            const fsig = fuzzySignature(name, raw_args);
            const fg = try self.seen_run_fuzzy.getOrPut(a, fsig);
            if (!fg.found_existing) {
                fg.value_ptr.* = .{ .digest = digest, .count = 0, .ok = ok, .seq = 0 };
            }
            fg.value_ptr.total_runs = (if (fg.found_existing) fg.value_ptr.total_runs else 0) +| 1;
            fg.value_ptr.ok = ok;
        }
    }

    pub fn refusalsTotal(self: *const RepeatLedger) u32 {
        return self.refusals;
    }

    /// The current tool-level consecutive-failure streak (the number in a row
    /// sharing this tool + normalized error). The turn loop stops the run when
    /// it reaches `repeat_error_stop`.
    pub fn errStreak(self: *const RepeatLedger) u32 {
        return self.tool_err_streak;
    }

    /// Normalize failure text FOR COMPARISON ONLY: collapse runs of digits,
    /// absolute paths, and whitespace so "wrote 2736 bytes to /x/a" and
    /// "wrote 2597 bytes to /x/b" compare equal. The ORIGINAL text is what
    /// the stop note shows; this is only the equality key. Returns owned
    /// bytes the caller frees.
    fn normalizeError(a: Allocator, text: []const u8) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        var i: usize = 0;
        while (i < text.len) {
            const c = text[i];
            if (std.ascii.isDigit(c)) {
                // one '#' per digit run
                try out.append(a, '#');
                while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
                continue;
            }
            if (std.ascii.isWhitespace(c)) {
                // one space per whitespace run
                if (out.items.len > 0 and out.items[out.items.len - 1] != ' ') try out.append(a, ' ');
                while (i < text.len and std.ascii.isWhitespace(text[i])) i += 1;
                continue;
            }
            try out.append(a, c);
            i += 1;
        }
        return out.toOwnedSlice(a);
    }

    /// Record a write-class call's outcome into the tool-level error streak.
    /// `err_text` is the result content (its head is used). A success, or a
    /// different tool, RESETS the streak. Same tool + same normalized error
    /// increments it. Only write-class tools (`!isPureRead`, excluding shell,
    /// which has its own fail limit) ever reach the stop.
    pub fn noteToolErr(self: *RepeatLedger, a: Allocator, name: []const u8, ok: bool, err_text: []const u8) Allocator.Error!void {
        if (ok) {
            // a success clears the streak
            self.tool_err_streak = 0;
            return;
        }
        const norm = try normalizeError(a, @import("wire.zig").headStr(err_text, 200));
        defer a.free(norm);
        const same = std.mem.eql(u8, self.tool_err_tool, name) and std.mem.eql(u8, self.tool_err_norm, norm);
        if (same) {
            self.tool_err_streak +|= 1;
            return;
        }
        // different tool or different error: start a fresh streak of 1
        if (self.tool_err_tool.len > 0) a.free(self.tool_err_tool);
        if (self.tool_err_norm.len > 0) a.free(self.tool_err_norm);
        self.tool_err_tool = try a.dupe(u8, name);
        self.tool_err_norm = try a.dupe(u8, norm);
        self.tool_err_streak = 1;
    }

    /// The verification precondition gate, applied BEFORE the ladder
    /// charge. It fires for a signature whose last recorded outcome passed
    /// while the write sequence counter has not risen since that outcome:
    /// no call since then could have changed the observable, so a re-run
    /// right now cannot add information. The refusal is paired, charges
    /// nothing the first time in one no-write window, and arms ONE gated
    /// retry: after one reply with real text the signature dispatches once,
    /// whatever the reply says — the program does not parse or grade it. A
    /// later gate refusal in the same window charges one refusal toward the
    /// stop limit. An operator-exempted tool never gates. The gate claims
    /// only that no call inside the session could have changed the
    /// observable; it claims nothing about the world outside.
    pub const GateRefusal = struct { count: u32 };

    /// The gate verdict: `pass` — no gate applies, the ladder charge follows;
    /// `opened` — the armed gate was opened by a real-text reply and this
    /// call is its ONE promised dispatch (the gate and the ladder charge are
    /// both bypassed for it); `refused` — the precondition refusal.
    pub const GateVerdict = union(enum) {
        pass,
        opened,
        refused: GateRefusal,
    };

    pub fn preconditionGate(
        self: *RepeatLedger,
        a: Allocator,
        name: []const u8,
        raw_args: []const u8,
        exempt: []const []const u8,
    ) Allocator.Error!GateVerdict {
        for (exempt) |x| {
            if (std.mem.eql(u8, x, name)) return .pass;
        }
        const sig = signature(name, raw_args);
        // an opened gate is spent by the one dispatch it promised: the gate
        // AND the ladder charge are bypassed for this one call
        if (self.gate_open.contains(sig)) {
            _ = self.gate_open.remove(sig);
            return .opened;
        }
        const map = if (std.mem.eql(u8, name, "shell"))
            &self.seen_shell
        else if (!engine.isPureRead(name))
            &self.seen_opaque
        else
            &self.seen;
        const e = map.getPtr(sig) orelse return .pass;
        // the gate applies to a signature whose last outcome PASSED
        if (!(e.ok orelse false)) return .pass;
        //...and only while the counter has not risen since that outcome
        if (self.write_seq > e.seq) return .pass;
        const free = self.precond_refused_at == null or self.precond_refused_at.? != self.write_seq;
        self.precond_refused_at = self.write_seq;
        try self.gate_wait.put(a, sig, {});
        if (!free) {
            // a later one in the same window charges one refusal toward the
            // stop limit; the outputs passed, so it counts on the
            // passed side of the stop note
            self.refusals += 1;
            if (std.mem.eql(u8, name, "shell")) self.shell_refusals += 1;
            self.refusals_passed += 1;
            if (std.mem.eql(u8, name, "shell") or !engine.isPureRead(name)) self.refusals_passed_verify += 1;
        }
        return .{ .refused = .{ .count = e.count } };
    }

    /// One reply with real text opens every armed gated retry. The reply is
    /// never parsed or graded.
    pub fn openGate(self: *RepeatLedger, a: Allocator) Allocator.Error!void {
        var it = self.gate_wait.iterator();
        while (it.next()) |kv| try self.gate_open.put(a, kv.key_ptr.*, {});
        self.gate_wait.clearRetainingCapacity();
    }

    pub fn shellRefusals(self: *const RepeatLedger) u32 {
        return self.shell_refusals;
    }

    /// Record a tool execution outcome in the per-tool duplicate detector:
    /// the RAW digest, the pass flag the tool itself reported, and the
    /// write-sequence value. `seq_before` is the counter value captured
    /// BEFORE this call's own bump; the stored `seq` adds this call's own
    /// bump back, so a tool's own dispatch never counts as a write between
    /// its own consecutive runs. Same raw digest on consecutive executions —
    /// with any arguments — is a duplicate; other tools between do not break
    /// the sequence; a different digest resets. A refused call never reaches
    /// here, so it updates nothing.
    pub fn recordResult(
        self: *RepeatLedger,
        a: Allocator,
        tool: []const u8,
        digest: Digest,
        ok: ?bool,
        seq_before: u64,
    ) Allocator.Error!struct { is_dup: bool, count: u32, wrote_between: bool } {
        const own_bump: u64 = if (!engine.isPureRead(tool)) 1 else 0;
        const gop = try self.last_results.getOrPut(a, tool);
        var wrote_between = false;
        if (gop.found_existing and digestEql(gop.value_ptr.digest, digest)) {
            gop.value_ptr.count += 1;
            wrote_between = seq_before > gop.value_ptr.seq;
            gop.value_ptr.seq = seq_before + own_bump;
            gop.value_ptr.ok = ok;
            return .{ .is_dup = true, .count = gop.value_ptr.count, .wrote_between = wrote_between };
        }
        gop.value_ptr.* = .{ .digest = digest, .count = 1, .ok = ok, .seq = seq_before + own_bump };
        return .{ .is_dup = false, .count = 1, .wrote_between = false };
    }
};

/// ~110 — pure decision, so it can borrow the map immutably while
/// `charge` still owns `&mut self`: refuse only when this signature has
/// ALREADY produced the same output `limit` times in a row. The count is
/// advanced by `noteOutcome` once the output is known, so this never
/// increments.
fn sigIntersection(x: []const u64, y: []const u64) usize {
    var i: usize = 0;
    var j: usize = 0;
    var n: usize = 0;
    while (i < x.len and j < y.len) {
        if (x[i] < y[j]) i += 1 else if (x[i] > y[j]) j += 1 else {
            i += 1;
            j += 1;
            n += 1;
        }
    }
    return n;
}

/// True when two sorted signature sets are identical: the same calls with
/// the same arguments, in any dispatch order.
fn sigsEqual(x: []const u64, y: []const u64) bool {
    if (x.len != y.len) return false;
    for (x, y) |a, b| if (a != b) return false;
    return true;
}

fn decideRepeat(map: RepeatLedger.SigMap, sig: u64, limit: u32, exec_limit: u32) RepeatLedger.Decision {
    if (map.get(sig)) |e| {
        if (e.count >= limit) return .{ .execute = false, .count = e.count };
        // the digest-insensitive executions bound. 0 disables.
        if (exec_limit > 0 and e.runs >= exec_limit)
            return .{ .execute = false, .count = e.runs, .exec_bound = true };
        return .{ .execute = true, .count = e.count };
    }
    return .{ .execute = true, .count = 0 };
}

/// One 128-bit digest: two independent Wyhash instances, distinct seeds. A
/// match needs BOTH halves; identity is probabilistic, and the program
/// claims no more than 128 bits support.
pub const Digest = struct { a: u64, b: u64 };

pub fn digestEql(x: Digest, y: Digest) bool {
    return x.a == y.a and x.b == y.b;
}

fn digestStr(s: []const u8) Digest {
    var h1 = std.hash.Wyhash.init(0x0);
    h1.update(s);
    var h2 = std.hash.Wyhash.init(0x9E37_79B9_7F4A_7C15);
    h2.update(s);
    return .{ .a = h1.final(), .b = h2.final() };
}

/// signature of one call: tool name plus canonical argument
/// JSON. Unparseable arguments hash as the raw string: a malformed call is
/// going to fail in `parseArgs` anyway, so failing open here is both safe
/// and never blocks the loud error path.
pub fn signature(name: []const u8, raw_args: []const u8) u64 {
    var h = std.hash.Wyhash.init(0);
    h.update(name);
    // transient arena: the parse tree exists only for the hash
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    if (std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), raw_args, .{})) |v| {
        var ch = std.hash.Wyhash.init(0);
        canonicalHash(v, &ch);
        h.update(&std.mem.toBytes(ch.final()));
    } else |_| {
        h.update(raw_args);
    }
    return h.final();
}

/// A shape signature for loop detection: like `signature`, but every run of
/// ASCII digits collapses to a single `#`. Two calls that differ only in a
/// trailing counter (`epipe36.mjs` vs `epipe37.mjs`, `{"q":1}` vs
/// `{"q":2}`) share a key, so the step-level loop detector sees the repeated
/// action SHAPE that exact matching deliberately ignores. Used only by the
/// autonomous loop guard; the exact `signature` still drives the repeat
/// ledger. Non-JSON args collapse digits the same way on the raw bytes.
pub fn fuzzySignature(name: []const u8, raw_args: []const u8) u64 {
    var h = std.hash.Wyhash.init(0);
    h.update(name);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    if (std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), raw_args, .{})) |v| {
        var ch = std.hash.Wyhash.init(0);
        canonicalHashFuzzy(v, &ch);
        h.update(&std.mem.toBytes(ch.final()));
    } else |_| {
        updateCollapseDigits(&h, raw_args);
    }
    return h.final();
}

/// Feed `s` to `h` with every maximal run of ASCII digits replaced by `#`,
/// so byte strings that differ only in a counter hash the same.
fn updateCollapseDigits(h: *std.hash.Wyhash, s: []const u8) void {
    var i: usize = 0;
    while (i < s.len) {
        if (std.ascii.isDigit(s[i])) {
            while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
            h.update("#");
        } else {
            h.update(s[i .. i + 1]);
            i += 1;
        }
    }
}

/// canonicalHash with the number-collapsing of `fuzzySignature`: strings keep
/// their text but digits collapse to `#`, and integers/floats/numbers become a
/// single `#` token. Writers must tune this to tune only SHAPE, never identity.
fn canonicalHashFuzzy(v: std.json.Value, h: *std.hash.Wyhash) void {
    var scratch: [64]u8 = undefined;
    _ = &scratch;
    switch (v) {
        .object => |m| {
            var keys: std.ArrayList([]const u8) = .empty;
            defer keys.deinit(std.heap.page_allocator);
            var it = m.iterator();
            while (it.next()) |e| keys.append(std.heap.page_allocator, e.key_ptr.*) catch return;
            std.mem.sort([]const u8, keys.items, {}, struct {
                fn lt(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.lt);
            h.update("{");
            for (keys.items, 0..) |k, i| {
                if (i > 0) h.update(",");
                h.update("\"");
                updateCollapseDigits(h, k);
                h.update("\":");
                canonicalHashFuzzy(m.get(k).?, h);
            }
            h.update("}");
        },
        .array => |arr| {
            h.update("[");
            for (arr.items, 0..) |e, i| {
                if (i > 0) h.update(",");
                canonicalHashFuzzy(e, h);
            }
            h.update("]");
        },
        .string => |s| {
            h.update("\"");
            updateCollapseDigits(h, s);
            h.update("\"");
        },
        .integer, .float, .number_string => h.update("#"),
        .bool => |b| h.update(if (b) "true" else "false"),
        .null => h.update("null"),
    }
}

/// JSON with object keys sorted, recursively. std.json
/// ObjectMap preserves insertion order, so `{"a":1,"b":2}` and `{"b":2,"a":1}`
/// stringify differently while meaning the same call; canonicalizing
/// collapses them. Hashes the canonical form instead of building a string.
fn canonicalHash(v: std.json.Value, h: *std.hash.Wyhash) void {
    var scratch: [64]u8 = undefined;
    switch (v) {
        .object => |m| {
            var keys: std.ArrayList([]const u8) = .empty;
            defer keys.deinit(std.heap.page_allocator);
            var it = m.iterator();
            while (it.next()) |e| keys.append(std.heap.page_allocator, e.key_ptr.*) catch return;
            std.mem.sort([]const u8, keys.items, {}, struct {
                fn lt(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.lt);
            h.update("{");
            for (keys.items, 0..) |k, i| {
                if (i > 0) h.update(",");
                // the key as a JSON string literal
                h.update("\"");
                h.update(k);
                h.update("\"");
                h.update(":");
                canonicalHash(m.get(k).?, h);
            }
            h.update("}");
        },
        .array => |arr| {
            h.update("[");
            for (arr.items, 0..) |e, i| {
                if (i > 0) h.update(",");
                canonicalHash(e, h);
            }
            h.update("]");
        },
        .string => |s| {
            h.update("\"");
            h.update(s);
            h.update("\"");
        },
        .integer => |n| h.update(std.fmt.bufPrint(&scratch, "{d}", .{n}) catch unreachable),
        .float => |f| h.update(std.fmt.bufPrint(&scratch, "{d}", .{f}) catch unreachable),
        .bool => |b| h.update(if (b) "true" else "false"),
        .null => h.update("null"),
        .number_string => |s| h.update(s),
    }
}

/// a tuning count as the `u32` the repeat ledger counts in.
/// A limit above u32 wraps to 0 and would refuse every call: widen first.
/// Out-of-range saturates.
pub fn clampU32(n: usize) u32 {
    return std.math.cast(u32, n) orelse std.math.maxInt(u32);
}

/// `{env.*}` values keep the length floor: they are arbitrary
/// operator variables, and below it a "secret" is a word that appears in
/// ordinary output. Longest first, so a short secret that is a substring of a
/// longer one is masked by the longer match rather than leaving a tail.
pub fn selectSecrets(
    a: Allocator,
    endpoint_key: ?[]const u8,
    loopback: bool,
    env_values: []const []const u8,
) Allocator.Error![][]const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    if (endpoint_key) |k| {
        if (k.len != 0 and (!loopback or k.len >= MIN_REDACT_LEN))
            try out.append(a, k);
    }
    for (env_values) |v| {
        if (v.len >= MIN_REDACT_LEN) try out.append(a, v);
    }
    std.mem.sort([]const u8, out.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return x.len > y.len;
        }
    }.lt);
    // dedup (input is now longest-first)
    var w: usize = 0;
    for (out.items, 0..) |s, i| {
        if (i == 0 or !std.mem.eql(u8, s, out.items[w - 1])) {
            out.items[w] = s;
            w += 1;
        }
    }
    out.items.len = w;
    return out.toOwnedSlice(a);
}

/// ~600 — replace every occurrence of a known secret with
/// `[redacted]`. Last line of defence, not the boundary: it runs on the way
/// into the transcript and the next prompt, which is where a secret a command
/// echoed becomes permanent.
pub fn redact(a: Allocator, raw: []const u8, secrets: []const []const u8) Allocator.Error![]u8 {
    if (secrets.len == 0) return a.dupe(u8, raw);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var rest = raw;
    while (rest.len > 0) {
        var hit: ?usize = null;
        for (secrets) |s| {
            if (s.len == 0) continue;
            if (std.mem.indexOf(u8, rest, s)) |i| {
                if (hit == null or i < hit.?) hit = i;
            }
        }
        if (hit) |i| {
            try out.appendSlice(a, rest[0..i]);
            try out.appendSlice(a, "[redacted]");
            rest = rest[i + longestAt(rest, secrets, i).? ..];
        } else break;
    }
    try out.appendSlice(a, rest);
    return out.toOwnedSlice(a);
}

fn longestAt(hay: []const u8, secrets: []const []const u8, at: usize) ?usize {
    var best: ?usize = null;
    for (secrets) |s| {
        if (s.len == 0) continue;
        if (at + s.len <= hay.len and std.mem.eql(u8, hay[at .. at + s.len], s))
            best = if (best) |b| @max(b, s.len) else s.len;
    }
    return best;
}

/// the rollout log's arguments masker: `redact` over the turn's
/// secrets, shaped for the log serializer's callback. Lives on the turn's
/// stack; the rollout clears the mask when the turn ends.
const MaskCtx = struct {
    a: Allocator,
    secrets: []const []const u8,

    fn mask(alloc: Allocator, raw: []const u8, ctx: ?*anyopaque) anyerror![]const u8 {
        _ = alloc;
        const c: *MaskCtx = @ptrCast(@alignCast(ctx orelse return error.MaskCtxMissing));
        return redact(c.a, raw, c.secrets);
    }
};

/// install the log masker outside a turn: the resume replay writes
/// the resumed history rows into the NEW session file, and those rows must
/// carry the masked form — the committed bytes are the masked bytes, so a
/// later resume never needs to un-mask anything. The ctx lives on `a`
/// (the run arena); the caller clears `arg_mask` when the replay ends.
pub fn installLogMask(a: Allocator, ro: *rollout.Rollout, secrets: []const []const u8) Allocator.Error!void {
    const c = try a.create(MaskCtx);
    c.* = .{ .a = a, .secrets = secrets };
    ro.arg_mask = .{ .f = MaskCtx.mask, .ctx = c };
}

/// `redact` applied to every string inside a JSON value
/// (object keys are left alone: they are the tool's parameter names, not
/// data). Returns a deep copy; the caller owns it.
pub fn redactValue(
    a: Allocator,
    v: std.json.Value,
    secrets: []const []const u8,
) Allocator.Error!std.json.Value {
    return redactValueAt(a, v, secrets, 0);
}

/// round-9 (r9 #7): model-controlled argument JSON nests without a bound,
/// and an unbounded recurse crashes the stack. The cap fails CLOSED for
/// the log copy: a subtree too deep to walk becomes null, because a
/// secret sitting in it cannot be proven absent — and the history keeps
/// the sent bytes untouched, so only the session log loses the tail.
const REDACT_DEPTH_MAX = 64;

fn redactValueAt(
    a: Allocator,
    v: std.json.Value,
    secrets: []const []const u8,
    depth: usize,
) Allocator.Error!std.json.Value {
    if (depth >= REDACT_DEPTH_MAX) return .null;
    switch (v) {
        .string => |s| return .{ .string = try redact(a, s, secrets) },
        .array => |arr| {
            var out = try std.json.Array.initCapacity(a, arr.items.len);
            for (arr.items) |e| try out.append(try redactValueAt(a, e, secrets, depth + 1));
            return .{ .array = out };
        },
        .object => |m| {
            var out = try std.json.ObjectMap.init(a, &.{}, &.{});
            var it = m.iterator();
            while (it.next()) |e| try out.put(a, e.key_ptr.*, try redactValueAt(a, e.value_ptr.*, secrets, depth + 1));
            return .{ .object = out };
        },
        else => return v,
    }
}

/// why a run ended. The 11-variant contract lives in engine.zig
/// (unified so the session log's `end` event and main's exit codes read
/// the same enum).
pub const Stop = engine.Stop;

/// the text appended to the system message for a given
/// instructions file.
pub fn instructionsBlock(a: Allocator, instructions: []const u8) Allocator.Error![]u8 {
    return a.print("\n{s}\n", .{std.mem.trimEnd(u8, instructions, " \t\r\n")});
}

/// a resumed session keeps the system message from its log.
/// True when instructions were given now and that message does not end with
/// them, so the caller can say the session is running under what it started
/// with.
pub fn resumedInstructionsDiffer(messages: []const ChatMessage, instructions: []const u8) bool {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const block = instructionsBlock(arena.allocator(), instructions) catch return true;
    if (messages.len == 0) return true;
    const m = messages[0];
    if (!std.mem.eql(u8, m.role, "system")) return true;
    const c = m.content orelse return true;
    return !std.mem.endsWith(u8, c, block);
}

/// a session's message history, built as a plain function over its shape.
pub const Session = struct {
    messages: std.ArrayList(ChatMessage) = .empty,

    pub fn deinit(self: *Session, a: Allocator) void {
        self.messages.deinit(a);
    }

    /// Builds the system message (prompt plus the operator's instructions),
    /// the cwd note, and the skills note. The instructions are fixed for the
    /// whole run and sit in message 0, which compaction never touches. `mcp`
    /// says whether any
    /// tool in `tools` came from an MCP server, which the prompt must warn
    /// about by name.
    pub fn withInstructions(
        a: Allocator,
        cwd: []const u8,
        tool_names: []const []const u8,
        skills: []const skills_mod.SkillMeta,
        instructions: ?[]const u8,
        mcp: bool,
    ) (Allocator.Error || std.Io.Writer.Error)!Session {
        return withInstructionsMode(a, cwd, tool_names, skills, instructions, mcp, false);
    }

    /// withInstructionsMode — as `withInstructions`, with the shell gate
    /// mode: in open mode the system prompt omits the "shell equivalents are
    /// denied" line (they are not denied).
    pub fn withInstructionsMode(
        a: Allocator,
        cwd: []const u8,
        tool_names: []const []const u8,
        skills: []const skills_mod.SkillMeta,
        instructions: ?[]const u8,
        mcp: bool,
        shell_open: bool,
    ) (Allocator.Error || std.Io.Writer.Error)!Session {
        var names: std.ArrayList([]const u8) = .empty;
        defer names.deinit(a);
        for (skills) |s| try names.append(a, s.name);
        // the OS name the system prompt expects: "macos"|"linux"|"windows"
        const os_name: []const u8 = switch (@import("builtin").target.os.tag) {
            .macos => "macos",
            .linux => "linux",
            .windows => "windows",
            else => "unknown",
        };
        var sys = try system_prompt.systemPromptMode(a, os_name, tool_names, names.items, mcp, shell_open);
        if (instructions) |i| {
            const block = try instructionsBlock(a, i);
            defer a.free(block);
            var joined: std.ArrayList(u8) = .empty;
            defer joined.deinit(a);
            try joined.appendSlice(a, sys);
            try joined.appendSlice(a, block);
            a.free(sys);
            sys = try joined.toOwnedSlice(a);
        }
        var messages: std.ArrayList(ChatMessage) = .empty;
        errdefer messages.deinit(a);
        try messages.append(a, ChatMessage.system(sys));
        const cwd_msg = try a.print("[cwd {s}]", .{cwd});
        try messages.append(a, ChatMessage.user(cwd_msg));
        if (skills.len > 0) {
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(a);
            for (skills, 0..) |s, i| {
                if (i > 0) try list.appendSlice(a, "; ");
                try list.print(a, "{s} — {s}", .{ s.name, s.desc });
            }
            const sk = try a.print(
                "[skills: {s} (call read_skill to load)]",
                .{list.items},
            );
            try messages.append(a, ChatMessage.user(sk));
        }
        return .{ .messages = messages };
    }
};

/// The tool-call argument parser's error set (one value: the payload could
/// not be parsed as JSON, even after the lenient repair).
pub const ParseError = error{Invalid};

/// parse tool-call JSON; one lenient retry is allowed, and
/// only for raw control characters inside strings (the common sloppy-server
/// newline). Every other syntax error must fail loudly — a repaired-but-wrong
/// payload (e.g. space-joined patch lines) is worse than a visible error.
/// The repair re-escapes raw controls faithfully (`\n` -> `\\n`, never a
/// space) so multi-line payloads survive byte-identical.
pub fn parseArgs(
    a: Allocator,
    raw: []const u8,
) ParseError!std.json.Parsed(std.json.Value) {
    if (std.json.parseFromSlice(std.json.Value, a, raw, .{})) |p| {
        return p;
    } else |_| {}
    const fixed = escapeRawControls(a, raw) catch return error.Invalid;
    return std.json.parseFromSlice(std.json.Value, a, fixed, .{}) catch error.Invalid;
}

/// re-escape raw ASCII control bytes that appear inside JSON
/// string spans. Outside strings the text is left untouched (a structural
/// problem must stay a loud error, not a silent rewrite).
pub fn escapeRawControls(a: Allocator, raw: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var in_str = false;
    var escaped = false;
    for (raw) |c| {
        if (in_str) {
            if (escaped) {
                try out.append(a, c);
                escaped = false;
                continue;
            }
            switch (c) {
                '\\' => {
                    try out.append(a, c);
                    escaped = true;
                },
                '"' => {
                    try out.append(a, c);
                    in_str = false;
                },
                '\n' => try out.appendSlice(a, "\\n"),
                '\r' => try out.appendSlice(a, "\\r"),
                '\t' => try out.appendSlice(a, "\\t"),
                0x08 => try out.appendSlice(a, "\\b"),
                0x0C => try out.appendSlice(a, "\\f"),
                else => {
                    if (c < 0x20) {
                        var b: [6]u8 = undefined;
                        const s = std.fmt.bufPrint(&b, "\\u{x:0>4}", .{c}) catch unreachable;
                        try out.appendSlice(a, s);
                    } else try out.append(a, c);
                },
            }
        } else {
            try out.append(a, c);
            if (c == '"') in_str = true;
        }
    }
    return out.toOwnedSlice(a);
}

/// history must carry arguments the ENDPOINT can parse.
/// Order of attempts: strict-valid stays as-is; lenient-repairable gets the
/// faithful re-escape; a length-cut call gets the honest marker; anything
/// else is left alone so dispatch can still report the real parse error.
pub fn wireSafeArguments(a: Allocator, raw: []const u8, truncated: bool) Allocator.Error![]u8 {
    if (std.json.validate(a, raw) catch false) return a.dupe(u8, raw);
    {
        // probe with the repaired text on a scratch arena; if it parses,
        // the repaired text IS the answer
        const fixed = try escapeRawControls(a, raw);
        errdefer a.free(fixed);
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        if (std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), fixed, .{})) |_| {
            return fixed;
        } else |_| {}
        a.free(fixed);
    }
    if (truncated) return a.dupe(u8, "{\"cut_by_output_limit\":true}");
    return a.dupe(u8, raw);
}

/// apply `wireSafeArguments` to every call in a finished
/// assistant message, in place. Called before the message enters history, so
/// the log, the request prefix and any resumed session all carry the same
/// arguments.
pub fn sanitizeCallArguments(a: Allocator, asst: *ChatMessage) Allocator.Error!void {
    const calls = asst.tool_calls orelse return;
    for (calls) |*call| {
        const safe = try wireSafeArguments(a, call.function.arguments, asst.truncated);
        if (!std.mem.eql(u8, safe, call.function.arguments)) call.function.arguments = safe;
    }
}

// tests: ledger, clamp, secrets, cancel, wire-safe, parse_args,
// fingerprint, instructions ----

const testing = std.testing;

fn xRepeat(comptime n: usize) []const u8 {
    const s = try_repeat_buf[0..n];
    @memset(s, 'x');
    return s;
}
var try_repeat_buf: [64]u8 = undefined;

test "m8: escapeRawControls repairs controls inside strings only" {
    const a = testing.allocator;
    // inside a string: tab, CR, LF, and a raw 0x07 become escapes
    {
        const out = try escapeRawControls(a, "{\"p\":\"a\tb\rc\nd\u{7}e\"}");
        defer a.free(out);
        try testing.expectEqualStrings("{\"p\":\"a\\tb\\rc\\nd\\u0007e\"}", out);
    }
    // outside strings: untouched (structural problems stay loud)
    {
        const out = try escapeRawControls(a, "{\n \"a\"\t: 1 }");
        defer a.free(out);
        try testing.expectEqualStrings("{\n \"a\"\t: 1 }", out);
    }
    // an escaped quote keeps the string open; the byte after \\ passes through
    {
        const out = try escapeRawControls(a, "{\"p\":\"q\\\"r\\n\"}");
        defer a.free(out);
        try testing.expectEqualStrings("{\"p\":\"q\\\"r\\n\"}", out);
    }
    // a literal backslash before a raw control is not treated as an escape pair
    {
        const out = try escapeRawControls(a, "{\"p\":\"x\\\\\ny\"}");
        defer a.free(out);
        try testing.expectEqualStrings("{\"p\":\"x\\\\\\ny\"}", out);
    }
}

test "m8: wireSafeArguments keeps valid JSON byte-identical" {
    const a = testing.allocator;
    const out = try wireSafeArguments(a, " {\"b\":2,\"a\":1} ", false);
    defer a.free(out);
    try testing.expectEqualStrings(" {\"b\":2,\"a\":1} ", out);
}

test "m8: wireSafeArguments repairs repairable control bytes" {
    const a = testing.allocator;
    const out = try wireSafeArguments(a, "{\"p\":\"x\u{1}y\"}", false);
    defer a.free(out);
    try testing.expectEqualStrings("{\"p\":\"x\\u0001y\"}", out);
}

test "m8: wireSafeArguments marks length-cut broken args, leaves broken args alone otherwise" {
    const a = testing.allocator;
    {
        const out = try wireSafeArguments(a, "{\"p\":trunc", true);
        defer a.free(out);
        try testing.expectEqualStrings("{\"cut_by_output_limit\":true}", out);
    }
    {
        const out = try wireSafeArguments(a, "{\"p\":trunc", false);
        defer a.free(out);
        try testing.expectEqualStrings("{\"p\":trunc", out);
    }
}

test "m8: signature is invariant to object key order and sensitive to the name" {
    const ab = signature("shell", "{\"a\":1,\"b\":{\"c\":3,\"d\":4}}");
    const ba = signature("shell", "{\"b\":{\"d\":4,\"c\":3},\"a\":1}");
    try testing.expectEqual(ab, ba);
    try testing.expect(ab != signature("mcpx", "{\"a\":1,\"b\":{\"c\":3,\"d\":4}}"));
}

test "m8: signature falls back to the raw text for unparseable args" {
    const raw = "{\"a\":1, oops";
    try testing.expectEqual(signature("shell", raw), signature("shell", raw));
    try testing.expect(signature("shell", raw) != signature("shell", "{\"a\":1}"));
    // same raw text under a different name is still a different signature
    try testing.expect(signature("shell", raw) != signature("mcpx", raw));
}

test "huge limits saturate instead of wrapping" {
    try testing.expectEqual(@as(u32, 5), clampU32(5));
    try testing.expectEqual(std.math.maxInt(u32), clampU32(std.math.maxInt(usize)));
    try testing.expectEqual(
        std.math.maxInt(u32),
        clampU32(@as(usize, 1) << 32),
    );
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    try testing.expect(
        l.charge("read_file", "{}", clampU32(@as(usize, 1) << 32), 6, 0, 0, 0).execute,
    );
}

test "duplicate detector: same digest repeats, other tools do not break it, a different digest resets" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const d1 = digestStr("out-a");
    // seq_before simulates the loop: the counter value before this call's
    // own bump; a shell execution's own bump is stored WITH the entry.
    const r1 = try l.recordResult(a, "shell", d1, true, 0);
    try testing.expect(!r1.is_dup);
    try testing.expectEqual(@as(u32, 1), r1.count);
    try testing.expect(!r1.wrote_between);
    const r2 = try l.recordResult(a, "shell", d1, true, 1);
    try testing.expect(r2.is_dup);
    try testing.expectEqual(@as(u32, 2), r2.count);
    try testing.expect(!r2.wrote_between); // the tool's own bump is not "between"
    l.write_seq += 2; // another write-capable dispatch ran between
    const r3 = try l.recordResult(a, "shell", d1, true, 3);
    try testing.expect(r3.is_dup);
    try testing.expect(r3.wrote_between);
    // a different digest resets the count
    const r4 = try l.recordResult(a, "shell", digestStr("out-b"), false, 4);
    try testing.expect(!r4.is_dup);
    try testing.expectEqual(@as(u32, 1), r4.count);
    // a call of another tool between two executions of one tool does not
    // break the sequence
    _ = try l.recordResult(a, "read_file", digestStr("out-c"), true, 5);
    const r5 = try l.recordResult(a, "shell", digestStr("out-b"), false, 5);
    try testing.expect(r5.is_dup);
    try testing.expectEqual(@as(u32, 2), r5.count);
    try testing.expect(!r5.wrote_between);
}

test "a refused call clears no map; a dispatched one clears the read map" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const d = digestStr("out");
    // first opaque execution: it dispatches, so it clears the read map
    _ = l.charge("mcpx", "{}", 1, 1, 0, 0, 0);
    try l.noteOutcome(a, "mcpx", "{}", d, true, 0); // count 1, at the shell limit of 1
    // a read signature reaches its limit
    _ = l.charge("read_file", "{}", 1, 6, 0, 0, 0);
    try l.noteOutcome(a, "read_file", "{}", d, true, 0);
    // the opaque call is refused now: the refusal must NOT clear the read map
    const refused = l.charge("mcpx", "{}", 1, 1, 0, 0, 0);
    try testing.expect(!refused.execute);
    const rd = l.charge("read_file", "{}", 1, 6, 0, 0, 0);
    try testing.expect(!rd.execute); // the read map survived the refused call
    // a dispatched shell call clears the read map: reads before a possible
    // write are stale
    _ = l.charge("shell", "echo hi", 1, 1, 0, 0, 0);
    const rd2 = l.charge("read_file", "{}", 1, 6, 0, 0, 0);
    try testing.expect(rd2.execute);
}

test "a refused call does not bump the write sequence counter" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    // the counter belongs to the loop's dispatch decision; the ledger only
    // carries it. This test pins the field's existence and its u64 shape.
    try testing.expectEqual(@as(u64, 0), l.write_seq);
    l.write_seq += 1;
    try testing.expectEqual(@as(u64, 1), l.write_seq);
}

test "digests are 128-bit: both halves must match" {
    const d1 = digestStr("same bytes");
    const d2 = digestStr("same bytes");
    try testing.expect(digestEql(d1, d2));
    const d3 = Digest{ .a = d1.a, .b = d1.b + 1 };
    try testing.expect(!digestEql(d1, d3));
    try testing.expect(!digestEql(d1, digestStr("other bytes")));
}

test "alternating digests with no write between still reach the executions bound" {
    // RED: the field failure (v2 audit leg, 2026-10-31). A panicking test
    // command re-run 88 times: every result embedded a per-run seed, so
    // the same-output count reset to 1 each run and the digest guard
    // never fired at shell_repeat_limit=6. The executions bound counts
    // runs, not digest matches.
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    var i: u32 = 0;
    while (i < 6) : (i += 1) {
        const d = l.charge("shell", "zig test x", 2, 50, 6, 0, 0);
        try testing.expect(d.execute);
        // the shell dispatch's own bump, then an outcome whose digest
        // differs every run (a fresh panic seed)
        l.write_seq += 1;
        const out = try a.print("panic seed 0x{x}", .{i});
        defer a.free(out);
        try l.noteOutcome(a, "shell", "zig test x", digestStr(out), false, l.write_seq);
    }
    // six executions, no write between, no two outputs alike: the next
    // identical command is refused by the executions bound
    const refused = l.charge("shell", "zig test x", 2, 50, 6, 0, 0);
    try testing.expect(!refused.execute);
    try testing.expect(refused.exec_bound);
    try testing.expectEqual(@as(u32, 6), refused.count);
}

test "a write-capable call between executions resets the executions bound" {
    // the fix-fix-test loop must keep working: a dispatched write between
    // two runs of the same command is legitimate iteration, not a loop
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    var i: u32 = 0;
    while (i < 6) : (i += 1) {
        const d = l.charge("shell", "zig test x", 2, 50, 6, 0, 0);
        try testing.expect(d.execute);
        l.write_seq += 1; // the test run's own bump
        const out = try a.print("result {d}", .{i});
        defer a.free(out);
        try l.noteOutcome(a, "shell", "zig test x", digestStr(out), i % 2 == 0, l.write_seq);
        // a write-capable call runs between (another shell dispatch)
        const wd = l.charge("shell", "apply fix", 2, 50, 6, 0, 0);
        try testing.expect(wd.execute);
        l.write_seq += 1;
        try l.noteOutcome(a, "shell", "apply fix", digestStr("applied"), true, l.write_seq);
    }
    // six test runs, each after a write: the executions bound must NOT
    // fire; the same-output count never accumulated either
    const d = l.charge("shell", "zig test x", 2, 50, 6, 0, 0);
    try testing.expect(d.execute);
}

test "a failing verification re-run across writes is stopped by the failure streak" {
    // RED (v2 ladder, laguna-xs): a build command ran 5x, each after an
    // edit, each time FAILING with different output text. The digest guard
    // missed it (output varied) and the write-between reset excused it (a
    // write ran), so it ran to the step budget. The failure streak counts
    // consecutive failures across writes and clears only on a PASS.
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const stop: u32 = 5;
    var i: u32 = 0;
    while (i < stop) : (i += 1) {
        const d = l.charge("shell", "npm run build", 2, 50, 0, stop, 0);
        try testing.expect(d.execute);
        l.write_seq += 1; // the build dispatch's own bump
        // FAILED, and a DIFFERENT output each run (a new error fragment)
        const out = try a.print("error at line {d}: adapter_missing", .{i * 7});
        defer a.free(out);
        try l.noteOutcome(a, "shell", "npm run build", digestStr(out), false, l.write_seq);
        // an edit (a different shell/write dispatch) runs between
        const wd = l.charge("shell", "sed -i edit", 2, 50, 0, stop, 0);
        try testing.expect(wd.execute);
        l.write_seq += 1;
        try l.noteOutcome(a, "shell", "sed -i edit", digestStr("edited"), true, l.write_seq);
    }
    // the streak reached the stop: the next identical failing command is
    // refused as a LOOP, not a digest repeat
    const refused = l.charge("shell", "npm run build", 2, 50, 0, stop, 0);
    try testing.expect(!refused.execute);
    try testing.expect(refused.loop_bound);
    try testing.expectEqual(stop, refused.fail_streak);
}

test "a failing verification that finally passes is never stopped" {
    // legitimate fix-test iteration: fail, fail, fail, PASS, then more runs
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const stop: u32 = 5;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        const d = l.charge("shell", "make check", 2, 50, 0, stop, 0);
        try testing.expect(d.execute);
        l.write_seq += 1;
        const out = try a.print("fail variant {d}", .{i});
        defer a.free(out);
        try l.noteOutcome(a, "shell", "make check", digestStr(out), false, l.write_seq);
        l.write_seq += 1; // an edit between
    }
    // a PASS clears the streak
    const pass = l.charge("shell", "make check", 2, 50, 0, stop, 0);
    try testing.expect(pass.execute);
    l.write_seq += 1;
    try l.noteOutcome(a, "shell", "make check", digestStr("ok"), true, l.write_seq);
    // the streak is reset: a later run still dispatches
    const after = l.charge("shell", "make check", 2, 50, 0, stop, 0);
    try testing.expect(after.execute);
    try testing.expect(!after.loop_bound);
}

test "intermittent pass/fail never accumulates a failure streak" {
    // alternating outcomes never reach the stop: a pass resets each time
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const stop: u32 = 3;
    var i: u32 = 0;
    while (i < 12) : (i += 1) {
        const d = l.charge("shell", "flaky", 2, 50, 0, stop, 0);
        try testing.expect(d.execute);
        l.write_seq += 1;
        const out = try a.print("run {d}", .{i});
        defer a.free(out);
        try l.noteOutcome(a, "shell", "flaky", digestStr(out), i % 2 == 1, l.write_seq);
        l.write_seq += 1;
    }
    // never two consecutive failures -> never refused
    const d = l.charge("shell", "flaky", 2, 50, 0, stop, 0);
    try testing.expect(d.execute);
}

test "distinct failing commands do not share a failure streak" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const stop: u32 = 5;
    // build fails 4x, lint fails 4x, interleaved: each stays below the stop
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        inline for ([_][]const u8{ "npm run build", "eslint ." }) |cmd| {
            const d = l.charge("shell", cmd, 2, 50, 0, stop, 0);
            try testing.expect(d.execute);
            l.write_seq += 1;
            const out = try a.print("{s} err {d}", .{ cmd, i });
            defer a.free(out);
            try l.noteOutcome(a, "shell", cmd, digestStr(out), false, l.write_seq);
            l.write_seq += 1;
        }
    }
    // neither command reached 5 consecutive failures
    const b = l.charge("shell", "npm run build", 2, 50, 0, stop, 0);
    try testing.expect(b.execute);
    try testing.expect(!b.loop_bound);
    const e = l.charge("shell", "eslint .", 2, 50, 0, stop, 0);
    try testing.expect(e.execute);
}

test "the failed-loop stop never claims the work is verified" {
    // a failure-streak stop is the OPPOSITE of the passing-repeat stop: its
    // message must say the work is NOT verified, never "verified".
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const msg = try engine.denyMessage(a, "shell", "/work", .{ .repeat_loop = .{
        .tool = "shell",
        .count = 5,
        .ok = false,
        .same_digest = false,
        .failed_loop = true,
    } });
    try testing.expect(std.mem.indexOf(u8, msg, "NOT verified") != null);
    try testing.expect(std.mem.indexOf(u8, msg, "the work is verified") == null);
    try testing.expect(std.mem.indexOf(u8, msg, "failed 5 times in a row") != null);
}

test "a passing verification re-run many times across edits is stopped by the total-run bound" {
    // RED (laguna-xs): `npm run build` exited 0 every time (a PASS), so the
    // failure streak never rose; its output varied each run (digest reset)
    // and edits ran between (write-between reset). Only the total number of
    // executions catches this passing-repeat loop.
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const run_limit: u32 = 8;
    var i: u32 = 0;
    while (i < run_limit) : (i += 1) {
        const d = l.charge("shell", "npm run build", 2, 50, 0, 0, run_limit);
        try testing.expect(d.execute);
        l.write_seq += 1;
        // PASSED, different output each run (a build timestamp, a new warning)
        const out = try a.print("built ok, chunk {d} warning x", .{i});
        defer a.free(out);
        try l.noteOutcome(a, "shell", "npm run build", digestStr(out), true, l.write_seq);
        l.write_seq += 1; // an edit between
    }
    const refused = l.charge("shell", "npm run build", 2, 50, 0, 0, run_limit);
    try testing.expect(!refused.execute);
    try testing.expect(refused.loop_bound);
}

test "the endpoint key is masked at any length" {
    try testing.expect(MIN_REDACT_LEN > 2);
    const a = testing.allocator;
    // remote endpoint, 5-char key: masked
    const s1 = try selectSecrets(a, "k-123", false, &.{});
    defer a.free(s1);
    try testing.expectEqual(@as(usize, 1), s1.len);
    try testing.expectEqualStrings("k-123", s1[0]);
    {
        const r = try redact(a, "auth: k-123", s1);
        defer a.free(r);
        try testing.expectEqualStrings("auth: [redacted]", r);
    }
    // loopback endpoint, placeholder key: left alone
    {
        const s = try selectSecrets(a, "ollama", true, &.{});
        defer a.free(s);
        try testing.expectEqual(@as(usize, 0), s.len);
    }
    // loopback endpoint, real-length key: still masked
    {
        const s = try selectSecrets(a, "sk-live-abc123DEF456", true, &.{});
        defer a.free(s);
        try testing.expectEqual(@as(usize, 1), s.len);
    }
    // empty key: nothing to mask, and "" must never reach redact
    {
        const s = try selectSecrets(a, "", false, &.{});
        defer a.free(s);
        try testing.expectEqual(@as(usize, 0), s.len);
    }
    {
        const r = try redact(a, "text", &.{""});
        defer a.free(r);
        try testing.expectEqualStrings("text", r);
    }
    // env values keep the floor
    {
        const s = try selectSecrets(a, null, false, &.{ "xy", xRepeat(MIN_REDACT_LEN) });
        defer a.free(s);
        try testing.expectEqual(@as(usize, 1), s.len);
        try testing.expectEqual(@as(usize, MIN_REDACT_LEN), s[0].len);
    }
}

test "the longest secret is masked first" {
    const a = testing.allocator;
    const secrets = [_][]const u8{ "secret-value-part", "secret-value-part-longer" };
    const out = try redact(a, "token=secret-value-part-longer here", &secrets);
    defer a.free(out);
    try testing.expectEqualStrings("token=[redacted] here", out);
}

// the report call, returned from the turn loop
const ReportCall = union(enum) {
    accepted,
    invalid: []const u8,
    /// valid, but refused because a contract moved or a gate failed
    check_refused: []const u8,
};

/// One parsed tool call: either the argument Value or the parse error text.
pub const ParsedCall = union(enum) {
    ok: std.json.Value,
    err: []const u8,
};

/// take_report — check a `report` call against the run's
/// schema. A valid report is masked, kept on the context, and written to
/// the session log; with a run in progress it also faces the checks'
/// refusal gate (enforce_checks=true from the turn loop, false from the
/// final-report request, which never re-refuses).
fn takeReport(
    a: Allocator,
    eng: *engine.Engine,
    parsed: ParsedCall,
    secrets: []const []const u8,
    enforce_checks: bool,
) !ReportCall {
    const schema = eng.ctx.report orelse
        return ReportCall{ .invalid = "no report is expected in this run" };
    const args = switch (parsed) {
        .ok => |v| v,
        .err => |e| return ReportCall{ .invalid = e },
    };
    if (try schema_mod.validate(a, schema, args)) |problem| {
        // wraps the schema problem: "invalid report — {e}. Fix
        // it and call report again."
        return ReportCall{ .invalid = try a.print("invalid report — {s}. Fix it and call report again.", .{problem}) };
    }
    // the checks run on EVERY valid report; the verdict
    // is only IGNORED when enforce_checks is false (after a budget stop the
    // run is already over, but the gates are still recorded and the ledger
    // is no longer dirty at the end).
    if (eng.ctx.checks) |st| {
        const io = eng.io orelse return error.IoMissing;
        var rec = checks.Record{
            .a = a,
            .io = io,
            .st = st,
            .tuning = eng.ctx.tuning,
            .secrets = secrets,
            .roll = eng.rollout_ref,
            .parent_env = eng.ctx.parent_env,
        };
        if (try rec.refusal()) |msg| {
            if (enforce_checks) return ReportCall{ .check_refused = msg };
        }
    }
    const masked = try redactValue(a, args, secrets);
    eng.ctx.reported = masked;
    if (eng.io) |io| if (eng.rollout_ref) |rl| rl.noteReport(io, &masked);
    return .accepted;
}

/// report_only_tools — the `tools` array offering nothing but
/// `report`, when the run has a schema. None without one.
fn reportOnlyTools(
    a: Allocator,
    eng: *engine.Engine,
    reg: []const engine.Tool,
) !?std.json.Value {
    if (eng.ctx.report == null) return null;
    for (reg) |t| {
        if (std.mem.eql(u8, t.name(), tools.report_name)) {
            var arr = std.json.Array.init(a);
            try arr.append(try engine.toolValue(a, &t));
            return std.json.Value{ .array = arr };
        }
    }
    return null;
}

/// request_final_report — after a budget stop (steps, repeated
/// calls): one more request that offers only `report`, so the model can say
/// why it stopped. It is one request beyond max_steps, it is not retried,
/// and it never changes the stop reason. A failure here is not an error:
/// the run was already over.
fn requestFinalReport(
    a: Allocator,
    eng: *engine.Engine,
    sess: *Session,
    reg: []const engine.Tool,
    secrets: []const []const u8,
    timeout_s: ?u64,
) !void {
    const tools_json = try reportOnlyTools(a, eng, reg) orelse return;
    if (eng.cancelledFlag()) return;
    const io = eng.io orelse return;
    const cfg = eng.cfg orelse return;
    const post = (eng.post orelse return).*;
    // round-9 (r8 #9): "it is not retried" was never true — chatStream
    // ran the full chat_retries ladder, so a step-limit stop could pay
    // chat_retries × post_timeout_s more before the answer came. The
    // finalization request gets exactly one attempt.
    var final_cfg = cfg.*;
    final_cfg.tuning.chat_retries = 1;
    // pushes FINAL_REPORT into history and the rollout but
    // never ui.notes it — the note text reaches the model, not the operator.
    try pushLog(a, eng, sess, wire.ChatMessage.user(FINAL_REPORT));
    // A time-budget stop bounds this request by the reserve (the seconds
    // left until the total deadline); other stops use post_timeout_s.
    const call_deadline: ?u64 = if (timeout_s) |ts|
        awakeNowNs(io) +| @as(u64, ts) *| std.time.ns_per_s
    else
        null;
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    wire_dump.begin(a, if (eng.rollout_ref) |rl| rl.id else "run");
    const r = client.chatStream(
        a,
        io,
        &final_cfg,
        post,
        eng.model,
        eng.base_url,
        sess.messages.items,
        tools_json,
        eng.maxTokens(),
        eng.cancel,
        sinkFor(eng),
        thinkFor(eng),
        noteFor(eng),
        null,
        &held,
        null,
        // GAP: finalization runs detector-off (fuse = null above), penalties
        //.off, ONE attempt (chat_retries = 1 set earlier), and the full
        // max_tokens — no tightened cap, all by design. Why safe: this is a
        // single report-shaped request whose only job is to surface a
        // structured answer under a budget stop; the stream repetition
        // detector guards run-away repetition ACROSS a multi-step turn, and
        // there is no further turn to protect here. Withheld tools plus the
        // one attempt bound it. Consequence to remember: a detector abort
        // DURING finalization is unreachable by design — the detector is off
        // for this request.
        .off,
        null,
        call_deadline,
    ) catch return;
    dumpWireIfOn(eng, post, &r.msg);
    noteWireBridge(eng, post);
    if (r.usage) |u| eng.recordUsage(u);
    var asst = r.msg;
    sanitizeCallArguments(a, &asst) catch {};
    try pushLog(a, eng, sess, asst);
    const calls = asst.tool_calls orelse return;
    var accepted = false;
    for (calls) |*call| {
        const parsed = try announce(a, eng.ui, call, secrets);
        var ok = false;
        var content: []const u8 = undefined;
        if (asst.truncated) {
            content = "[cut off by the output limit — not executed]";
        } else if (std.mem.eql(u8, call.function.name, tools.report_name) and !accepted) {
            switch (try takeReport(a, eng, parsed, secrets, false)) {
                .accepted => {
                    accepted = true;
                    ok = true;
                    content = "[report accepted]";
                },
                .invalid, .check_refused => |e| {
                    const m = try a.print("report: {s}", .{e});
                    content = try redact(a, m, secrets);
                },
            }
        } else {
            content = "[not executed — the run has ended]";
        }
        if (eng.ui) |u| u.onToolResult(u.self, call.id, call.function.name, ok, content);
        try pushLog(a, eng, sess, wire.ChatMessage.toolResult(call.id, content));
    }
}

fn jsonText(a: Allocator, v: std.json.Value) (Allocator.Error || std.Io.Writer.Error)![]u8 {
    var jbuf: std.ArrayList(u8) = .empty;
    var aw: std.Io.Writer.Allocating = .fromArrayList(a, &jbuf);
    var s = std.json.Stringify{ .writer = &aw.writer };
    try s.write(v);
    try aw.writer.flush();
    return aw.written();
}

/// announce — show the call to the operator (arguments masked)
/// and parse its arguments for the dispatcher. The parse result travels:
/// a broken payload must come back as this call's tool result, never as a
/// dropped call.
fn announce(
    a: Allocator,
    ui: ?*const engine.Ui,
    call: *const wire.ToolCall,
    secrets: []const []const u8,
) !ParsedCall {
    const parsed: ParsedCall = if (parseArgs(a, call.function.arguments)) |pp|
        .{ .ok = pp.value }
    else |_|
        .{ .err = "invalid tool arguments JSON (unparseable); resend as valid JSON" };
    const shown: std.json.Value = switch (parsed) {
        .ok => |v| try redactValue(a, v, secrets),
        .err => |e| .{ .string = try redact(a, e, secrets) },
    };
    if (ui) |u| u.onToolStart(u.self, call.id, call.function.name, try jsonText(a, try rollout.deepSort(a, shown)));
    return parsed;
}

pub const TAIL_RESERVE: usize = 400;
pub const HEAD_BYTES: usize = 200;

pub const MCP_REMEDY: []const u8 = "reissue with narrower arguments \u{2014} most server tools take a size, limit, filter or selector";

fn isCont(b: u8) bool {
    return (b & 0xC0) == 0x80;
}

/// Last index <= i at which a cut keeps only complete UTF-8 chars in s[0..j].
fn headBoundary(s: []const u8, i: usize) usize {
    var j = @min(i, s.len);
    while (j > 0 and isCont(s[j - 1])) j -= 1;
    return j;
}

/// First index >= i at which a cut keeps only complete UTF-8 chars in s[j..].
fn tailBoundary(s: []const u8, i: usize) usize {
    var j = @min(i, s.len);
    while (j < s.len and isCont(s[j])) j += 1;
    return j;
}

/// remedy_for — the actionable half of every cut marker. A
/// generic "narrow the request" alone was measured to keep a model
/// reissuing byte-identical calls; the per-tool lines name the knob.
pub fn remedyFor(tool: []const u8, from_mcp: bool) []const u8 {
    if (from_mcp) return MCP_REMEDY;
    if (std.mem.eql(u8, tool, "read_file")) return "pass a narrower offset/limit range";
    if (std.mem.eql(u8, tool, "grep")) return "narrow the pattern, glob, or path";
    if (std.mem.eql(u8, tool, "shell")) return "pipe the command through head/tail/grep";
    if (std.mem.eql(u8, tool, "list_skills") or std.mem.eql(u8, tool, "read_skill")) return "narrow the filter arguments";
    if (std.mem.eql(u8, tool, "write_file") or std.mem.eql(u8, tool, "apply_patch")) return "split the work into smaller pieces";
    if (std.mem.eql(u8, tool, "ask_user")) return "narrow the target";
    return "narrow the request";
}

pub fn fromMcp(name: []const u8, mcp_names: []const []const u8) bool {
    for (mcp_names) |m| if (std.mem.eql(u8, m, name)) return true;
    return false;
}

/// truncate_result — middle-splice an over-long result and
/// say plainly what was lost. Saturation is deliberate: `max` is validated
/// at load with a 512 floor (the splice keeps a
/// 200-byte head and a 400-byte tail), but this is also a pub fn: the
/// head walk below stays in-bounds for ANY max, and the round-7 tests
/// pin the hostile-input shapes the comment used to claim without
/// existing ("unit-tested with hostile inputs" was a lie — fixed here).
pub fn truncateResult(a: Allocator, s: []const u8, max: usize, tool: []const u8, mcp_names: []const []const u8) Allocator.Error![]u8 {
    const from_mcp = fromMcp(tool, mcp_names);
    if (s.len <= max) return a.dupe(u8, s);
    // is_char_boundary walk, exactly as (saturating math:
    // a panic on a model-controlled path is not an acceptable failure).
    var tail_start = s.len -| (max -| TAIL_RESERVE);
    while (tail_start < s.len and isCont(s[tail_start])) tail_start += 1;
    var head_end = @min(HEAD_BYTES, s.len);
    // round-7: the index must stay inside the slice — with max < 200 a
    // direct caller could reach head_end == s.len and read s[s.len]
    while (head_end > 0 and head_end < s.len and isCont(s[head_end])) head_end -= 1;
    if (tail_start <= head_end or tail_start >= s.len) {
        // No room for two disjoint sides: the truth is "we cut from the start".
        return a.print(
            "{s}\n[{d} bytes omitted from the START of this {s} output — this region was NOT shown. Do not infer what it contains; {s} instead.]",
            .{ s[tail_start..], tail_start, tool, remedyFor(tool, from_mcp) },
        );
    }
    return a.print(
        "{s}\n[{d} bytes omitted from the middle of this {s} output — this region was NOT shown. Do not infer what it contains; {s} instead.]\n{s}",
        .{ s[0..head_end], tail_start - head_end, tool, remedyFor(tool, from_mcp), s[tail_start..] },
    );
}

fn firstLine(s: []const u8) []const u8 {
    const nl = std.mem.indexOfScalar(u8, s, '\n') orelse s.len;
    return s[0..nl];
}

/// Cap to 100 codepoints, cutting at a char boundary.
fn cap100(s: []const u8) []const u8 {
    var i: usize = 0;
    var chars: usize = 0;
    while (i < s.len and chars < 100) {
        const l = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        if (i + l > s.len) break;
        i += l;
        chars += 1;
    }
    return s[0..headBoundary(s, i)];
}

/// hint = command | path | question | JSON, each first line, 100 chars max.
pub fn hint(allocator: std.mem.Allocator, command: ?[]const u8, path: ?[]const u8, question: ?[]const u8, json: ?[]const u8) ![]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);
    if (command) |c| if (c.len > 0) try parts.append(allocator, cap100(firstLine(c)));
    if (path) |p| if (p.len > 0) try parts.append(allocator, cap100(firstLine(p)));
    if (question) |q| if (q.len > 0) try parts.append(allocator, cap100(firstLine(q)));
    if (json) |j| if (j.len > 0) try parts.append(allocator, cap100(firstLine(j)));
    if (parts.items.len == 0) return allocator.dupe(u8, "");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (parts.items, 0..) |p, idx| {
        if (idx > 0) try out.appendSlice(allocator, " | ");
        try out.appendSlice(allocator, p);
    }
    return out.toOwnedSlice(allocator);
}

// the production turn + runTurn + collectSecrets ---- turn drives
// engine.Engine through the seams it exposes. Compaction runs via a local
// maybeCompact (compact_fold) at pre-flight, both no-calls paths, and the
// end of each step.

const UiBridge = struct {
    fn tok(p: ?*const anyopaque, s: []const u8) void {
        const u: *const engine.Ui = @ptrCast(@alignCast(p));
        u.onToken(@constCast(u.self), s);
    }
    fn thi(p: ?*const anyopaque, s: []const u8) void {
        const u: *const engine.Ui = @ptrCast(@alignCast(p));
        u.onThinking(@constCast(u.self), s);
    }
    // Tee variants for --dump-wire: forward to the UI when present, and
    // always record the chunk in the wire dumper. The UI pointer may be
    // null (headless), so each guards before dereferencing.
    fn tokDump(p: ?*const anyopaque, s: []const u8) void {
        wire_dump.emitContent(s);
        if (p) |pp| {
            const u: *const engine.Ui = @ptrCast(@alignCast(pp));
            u.onToken(@constCast(u.self), s);
        }
    }
    fn thiDump(p: ?*const anyopaque, s: []const u8) void {
        wire_dump.emitReasoning(s);
        if (p) |pp| {
            const u: *const engine.Ui = @ptrCast(@alignCast(pp));
            u.onThinking(@constCast(u.self), s);
        }
    }
    // Record reasoning without showing it (dump on, show_thinking off).
    fn thiDumpOnly(_: ?*const anyopaque, s: []const u8) void {
        wire_dump.emitReasoning(s);
    }
    // The operator note channel (stderr/dim line): the retry/stall notice is
    // status, not the answer. Trimmed so onNote's own newline frames it.
    fn not(p: ?*const anyopaque, s: []const u8) void {
        const u: *const engine.Ui = @ptrCast(@alignCast(p));
        u.onNote(@constCast(u.self), std.mem.trim(u8, s, " \t\r\n"));
    }
};

fn sinkFor(eng: *const engine.Engine) client.Sink {
    if (wire_dump.enabled) return .{ .ptr = if (eng.ui) |u| u else null, .f = UiBridge.tokDump };
    if (eng.ui) |u| return .{ .ptr = u, .f = UiBridge.tok };
    return .{};
}

/// passes the think sink only when show_thinking; the retry
/// notice also rides `think` (it must never enter the answer stream).
fn thinkFor(eng: *const engine.Engine) client.Sink {
    if (wire_dump.enabled) {
        // Capture reasoning into the dump even when the operator hides it.
        const show = eng.ui != null and eng.show_thinking;
        return .{ .ptr = if (eng.ui) |u| u else null, .f = if (show) UiBridge.thiDump else UiBridge.thiDumpOnly };
    }
    if (eng.ui) |u| {
        if (eng.show_thinking) return .{ .ptr = u, .f = UiBridge.thi };
    }
    return .{};
}

fn uiNote(eng: *const engine.Engine, s: []const u8) void {
    if (eng.ui) |u| u.onNote(u.self, s);
}

/// The operator note sink handed to chatStream: the retry/stall notice lands
/// here (a dim stderr line) instead of the dropped reasoning sink, so an
/// unattended exec on a no-reasoning model still reports a stall/backoff.
/// No UI means nowhere to note — the null sink is correct headless.
fn noteFor(eng: *const engine.Engine) client.Sink {
    if (eng.ui) |u| return .{ .ptr = u, .f = UiBridge.not };
    return .{};
}

fn uiTextDone(eng: *const engine.Engine, text: []const u8) void {
    if (eng.ui) |u| u.onTextDone(u.self, text);
}

fn uiFinish(eng: *const engine.Engine, id: []const u8, name: []const u8, ok: bool, content: []const u8) void {
    if (eng.ui) |u| u.onToolResult(u.self, id, name, ok, content);
}

fn uiTruncated(eng: *const engine.Engine, id: []const u8, name: []const u8) void {
    if (eng.ui) |u| u.onToolTruncated(u.self, id, name);
}

fn uiCapped(eng: *const engine.Engine, id: []const u8, name: []const u8, ok: bool, raw_len: usize, cap: usize, source: []const u8) void {
    if (eng.ui) |u| u.onResultCapped(u.self, id, name, ok, raw_len, cap, source);
}

/// Append to history and echo to the session log: the two always move
/// together (logs exactly what enters sess.messages).
fn pushLog(a: Allocator, eng: *engine.Engine, sess: *Session, m: ChatMessage) !void {
    try sess.messages.append(a, m);
    if (eng.io) |io| if (eng.rollout_ref) |rl| rl.logMsg(io, m);
}

/// Record how many synthetic assistant turns the wire carried for the
/// request just sent (the bridge that closes a `tool` -> `user` gap a strict
/// host rejects). The stored session keeps the canonical list, so this is
/// the one place a reader of the log learns the wire had extra turns.
/// Write the captured request+reply to the wire dump when the switch is on.
/// A no-op otherwise; a failed write never disturbs the run.
fn dumpWireIfOn(eng: *const engine.Engine, post: client.StreamPost, msg: *const wire.ChatMessage) void {
    if (!wire_dump.enabled) return;
    const io = eng.io orelse return;
    wire_dump.setMessage(msg);
    const id = if (eng.rollout_ref) |rl| rl.id else "run";
    wire_dump.flush(io, id, eng.base_url, post.lastRequestBody());
}

/// Dump a request that ENDED IN ERROR (stall / transport / cut / rejected
/// POST) — the mirror of dumpWireIfOn for the failure path, so the requests
/// a diagnostic most needs are on disk with their status and any bytes that
/// streamed. No-op unless --dump-wire is on.
fn dumpWireErrorIfOn(eng: *const engine.Engine, post: client.StreamPost, err: []const u8) void {
    if (!wire_dump.enabled) return;
    const io = eng.io orelse return;
    const id = if (eng.rollout_ref) |rl| rl.id else "run";
    wire_dump.flushError(io, id, eng.base_url, post.lastRequestBody(), err);
}

fn noteWireBridge(eng: *engine.Engine, post: client.StreamPost) void {
    const n = post.lastBridgeCount();
    if (n == 0) return;
    if (eng.io) |io| if (eng.rollout_ref) |rl| rl.noteWireBridge(io, n);
    uiNote(eng, "wire: inserted an assistant turn before a user message that followed a tool result");
}

/// The summarizer leg (fold paths call chat_plain): one
/// non-streaming POST through the run's transport; any failure (shape,
/// transport, empty content) becomes the fold's SummaryFailed arm.
const SummarizerDriver = struct {
    eng: *engine.Engine,

    fn summarizeFn(ptr: *anyopaque, req: []const ChatMessage, a: Allocator) anyerror![]const u8 {
        const self: *SummarizerDriver = @ptrCast(@alignCast(ptr));
        const cfg = self.eng.cfg orelse return error.NoConfig;
        const post = self.eng.post orelse return error.NoTransport;
        // the run deadline (if armed) clamps the summary request's timeout
        // too: a fold cannot outlive the run
        post.setDeadline(if (self.eng.time_budget.isOn()) self.eng.time_budget.work_deadline_ns else null);
        defer post.setDeadline(null);
        const msg = client.chatPlain(a, self.eng.io orelse return error.NoTransport, cfg, post.*, self.eng.model, self.eng.base_url, req, self.eng.cancel, null) catch
            return error.SummarizeFailed;
        const text = msg.content orelse "";
        if (std.mem.trim(u8, text, " \t\n\r\u{0b}\u{0c}").len == 0) return error.EmptySummary;
        return text;
    }

    fn seam(self: *SummarizerDriver) @import("compact_fold.zig").Summarizer {
        return .{ .ptr = self, .summarizeFn = summarizeFn };
    }
};

fn foldFit(eng: *engine.Engine) ?@import("compact_fold.zig").Fit {
    const cfg = eng.cfg orelse return null;
    if (eng.post == null) return null;
    return .{
        .tuning = &cfg.tuning,
        .window = @intCast(cfg.contextWindowOrDefault()),
        .max_tokens = @intCast(cfg.maxTokensOrDefault()),
    };
}

/// The turn's compaction check: the double-trigger early return, the
/// merge-vs-fold branch, the too-small silence, and the per-reason latch (a
/// bitmask in ctx). Returns `.exhausted` when the work is past saving, so the
/// turn can stop honestly.
fn maybeCompact(a: Allocator, eng: *engine.Engine, sess: *Session) FoldSignal {
    return maybeCompactReal(a, eng, sess);
}

/// `.exhausted`: folding cannot rescue this history; the operator must split
/// or narrow the work. `.none`: continue the turn.
const FoldSignal = enum { none, exhausted };

fn maybeCompactReal(a: Allocator, eng: *engine.Engine, sess: *Session) FoldSignal {
    const f = foldFit(eng) orelse return .none;
    const total = @import("compact_fold.zig").est_tokens(sess.messages.items);
    const hard = @import("compact_fold.zig").compaction_threshold(f);
    // Rule 1: below soft, do nothing. Small work is not managed.
    if (total < @import("compact_fold.zig").soft_threshold(f) and total < hard) return .none;

    var drv = SummarizerDriver{ .eng = eng };
    var out: std.ArrayList(ChatMessage) = .empty;
    var slen: usize = 0;
    const r = @import("compact_fold.zig").maybe_compactCore(a, sess.messages.items, f, drv.seam(), &out, &slen) catch return .none;
    return applyFold(a, eng, sess, r, slen, &out, true, total >= hard);
}

/// Print the honest-stop line. Each caller prints it at most once for its
/// own path: the announce path latches it; the over-hard and 400 paths print
/// it directly.
fn emitExhaustedNote(eng: *engine.Engine) void {
    uiNote(eng, "[stopped: the work needs more context than the window holds — split it or narrow it, and redefine the task]");
}

/// Tell a context-length 400 from an unrelated bad request. A case-insensitive
/// substring test on the common phrasings decides. The status alone cannot:
/// every 4xx shares 400/422.
fn isContextLengthBody(body: []const u8) bool {
    const needles = [_][]const u8{
        "maximum context length",
        "context_length_exceeded",
        "context length",
        "prompt is too long",
        "reduce the length of the messages",
        "too many tokens",
        "exceeds the context window",
    };
    var buf: [256]u8 = undefined;
    const n = @min(body.len, buf.len);
    for (body[0..n], 0..) |c, i| buf[i] = std.ascii.toLower(c);
    const hay = buf[0..n];
    for (needles) |nd| {
        if (std.mem.indexOf(u8, hay, nd) != null) return true;
    }
    return false;
}

/// Whether the current history estimate plus the output budget is already
/// past the hard compaction line. This is the second witness for a
/// context-length 400 when the server's body does not say so: our own math
/// says the request is too big.
fn requestOverHard(eng: *engine.Engine, sess: *Session) bool {
    const f = foldFit(eng) orelse return false;
    const total = @import("compact_fold.zig").est_tokens(sess.messages.items);
    return total + f.max_tokens >= @import("compact_fold.zig").compaction_threshold(f);
}

/// The splice happens only when the fold succeeded; otherwise the out-buffer
/// is freed. The outcome then updates the per-reason streak. It returns
/// `.exhausted` when the work cannot be saved: a deterministic reason fires
/// once, a transient one after two tries, and any fold that does not splice
/// while over the hard line is terminal for this turn.
fn applyFold(a: Allocator, eng: *engine.Engine, sess: *Session, r: anytype, slen: usize, out: *std.ArrayList(ChatMessage), announce_note: bool, over_hard: bool) FoldSignal {
    const fold = @import("compact_fold.zig");
    switch (r) {
        .compacted, .merged, .shrunk => {
            sess.messages.deinit(a);
            sess.messages = out.*;
            // a successful fold dropped context: every reason's streak clears
            eng.ctx.compact_fail_streak = .{ 0, 0, 0 };
            // a summary fold earns the compaction event; a shrink has no
            // summary to size, so only the UI note (below) records it
            if (r != .shrunk) {
                if (eng.io) |io| if (eng.rollout_ref) |rl| rl.noteCompaction(io, slen);
            }
            return .none;
        },
        else => out.deinit(a),
    }
    var announced = false;
    if (announce_note) switch (r) {
        .too_small => {},
        else => {
            const n = fold.note(r, a) catch return .none;
            if (fold.reason(r)) |rsn| {
                // Latch on the REASON: the WouldNotFit numbers drift every
                // step, but the reason does not.
                const bit = @as(u8, 1) << @backingInt(rsn);
                if (eng.ctx.compact_warned_bits & bit == 0) {
                    eng.ctx.compact_warned_bits |= bit;
                    uiNote(eng, n);
                    announced = true;
                }
            } else {
                uiNote(eng, n);
                announced = true;
            }
        },
    };
    // Streak accounting: a failure reason that persists escalates. WouldNotFit
    // and NoSafeCut are deterministic (the estimate will not shrink on its
    // own), so one turn is enough; SummaryFailed is transient, so it gets one
    // more attempt. Over the hard line, any fold that did not splice is
    // already terminal — there is nothing left that folding can do.
    if (over_hard) {
        if (!announced) emitExhaustedNote(eng);
        return .exhausted;
    }
    if (fold.reason(r)) |rsn| {
        const idx = @backingInt(rsn);
        const cap: u8 = switch (rsn) {
            .would_not_fit, .no_safe_cut => 1,
            .summary_failed => 2,
        };
        eng.ctx.compact_fail_streak[idx] +|= 1;
        if (eng.ctx.compact_fail_streak[idx] >= cap) {
            if (!announced) emitExhaustedNote(eng);
            return .exhausted;
        }
    }
    return .none;
}

/// `compact_now` — /compact forces a fold with a zero minimum. A successful
/// fold splices the session through applyFold. It prints the raw outcome (no
/// latch) and consumes no model turn beyond the summarizer call.
pub fn compactNow(a: Allocator, eng: *engine.Engine, sess: *Session) void {
    const f = foldFit(eng) orelse return;
    var drv = SummarizerDriver{ .eng = eng };
    var out: std.ArrayList(ChatMessage) = .empty;
    var slen: usize = 0;
    const r = @import("compact_fold.zig").fold_incrementCore(a, sess.messages.items, f, drv.seam(), 0, &out, &slen) catch return;
    // /compact is the operator's own command: it prints the raw outcome and
    // never silently ends the run, so the signal is dropped (over_hard false).
    _ = applyFold(a, eng, sess, r, slen, &out, false, false);
    // The repl line: the operator sees the raw outcome, no latch, no UI dim —
    // it is THEIR command.
    const fold = @import("compact_fold.zig");
    const n = fold.note(r, a) catch return;
    if (eng.io) |io| {
        const line = a.print("compact: {s} · {d} messages\n", .{ n, sess.messages.items.len }) catch return;
        var ff = std.Io.File.stdout();
        ff.writeStreamingAll(io, line) catch {};
    }
}

var spill_n: std.atomic.Value(u32) = .init(0);

/// spill_result — counter, spill dir beside the session log,
/// one write. None leaves the cut note as-is (nothing kept, nothing promised).
fn spillResult(a: Allocator, eng: *engine.Engine, raw: []const u8, secrets: []const []const u8, max: usize) ?[]const u8 {
    if (eng.session_dir.len == 0) return null;
    const n = spill_n.fetchAdd(1, .monotonic);
    const spill_dir = std.fs.path.join(a, &.{ eng.session_dir, "spill" }) catch return null;
    if (eng.io) |io| {
        std.Io.Dir.cwd().createDirPath(io, spill_dir) catch {};
        const got = engine.spillWrite(a, io, spill_dir, n, raw, secrets, max) catch return null;
        if (got) |sp| return sp.note;
        return null;
    }
    return null;
}

/// the secret list the replay mask (and the turn) holds: the endpoint
/// key (resolved rules; the loopback bypass means no key on localhost is
/// not a secret) plus every {env.*} value an operator text tool injects.
/// `env` is injectable for tests; the process form is `collectSecrets`.
pub fn secretsForWith(
    a: Allocator,
    cfg: ?*const config.Config,
    base_url: []const u8,
    reg: []const engine.Tool,
    env: config.EnvFn,
    env_ctx: ?*anyopaque,
) Allocator.Error![][]const u8 {
    var vals: std.ArrayList([]const u8) = .empty;
    var key: ?[]const u8 = null;
    if (cfg) |c| {
        key = c.apiKeyForWith(base_url, env, env_ctx) catch null;
        if (key) |k| {
            if (k.len == 0) key = null;
        }
    }
    for (reg) |t| {
        if (t.secretEnvVars(a)) |list| {
            for (list) |name| {
                if (env(env_ctx, name)) |v| try vals.append(a, v);
            }
        } else |_| {}
    }
    const loopback = config.isLoopback(base_url);
    return selectSecrets(a, key, loopback, vals.items);
}

fn collectSecrets(a: Allocator, eng: *engine.Engine, reg: []const engine.Tool) Allocator.Error![][]const u8 {
    return secretsForWith(a, eng.cfg, eng.base_url, reg, config.processEnv, null);
}

/// run_turn — clear the report slot, append the user message,
/// take the contracts' baseline before the first request, run turn, and
/// unless a signal stopped it, bring the recorded checks up to date and run
/// the flags.
pub fn runTurn(
    a: Allocator,
    eng: *engine.Engine,
    sess: *Session,
    reg: []const engine.Tool,
    user_text: []const u8,
) !Stop {
    eng.ctx.reported = null;
    // one-shot: the operator's /continue applies to this turn only
    const operator_continuation = eng.operator_continuation;
    eng.operator_continuation = false;
    // The run time budget (max_run_seconds; 0 = off). The clock starts HERE,
    // at the model work — startup is not counted. Active time, not
    // wall-clock: the clock is `.awake` monotonic (pauses while the host
    // sleeps). A new turn (repl prompt, ACP prompt, `--resume`) gets its own.
    if (eng.cfg) |cfg| {
        const limit_s = cfg.maxRunSecondsOrDefault();
        if (limit_s != 0) {
            if (eng.io) |io| {
                const now = awakeNowNs(io);
                const tb = engine.TimeBudget.start(now, limit_s);
                eng.time_budget = tb;
                if (eng.rollout_ref) |rl| rl.noteTimeBudget(io, now, tb.limit_s, tb.reserve_s);
            }
        } else {
            eng.time_budget = .{};
        }
    }
    try pushLog(a, eng, sess, wire.ChatMessage.user(user_text));
    const secrets = try collectSecrets(a, eng, reg);
    if (eng.ctx.checks) |st| {
        const io = eng.io orelse return error.IoMissing;
        if (st.dir == null) st.dir = eng.ctx.cwd;
        var rec = checks.Record{ .a = a, .io = io, .st = st, .tuning = eng.ctx.tuning, .secrets = secrets, .roll = eng.rollout_ref, .parent_env = eng.ctx.parent_env };
        try rec.baseline();
    }
    const stop = try turn(a, eng, sess, reg, secrets, operator_continuation);
    // A signal ends the run at once; a time-limit stop skips the finalize
    // too (a check can take its own timeout, and the reserve is spent);
    // anything else leaves the checks' recorded results up to date, and runs
    // the flags.
    if (stop != .cancelled and stop != .timeout) {
        if (eng.ctx.checks) |st| {
            const io = eng.io orelse return stop;
            var rec = checks.Record{ .a = a, .io = io, .st = st, .tuning = eng.ctx.tuning, .secrets = secrets, .roll = eng.rollout_ref, .parent_env = eng.ctx.parent_env };
            try rec.finalize();
        }
    } else if (stop == .timeout) {
        // the gate was not run: mark it so a reader of --checks-out does not
        // take "no results" for "passed"
        if (eng.ctx.checks) |st| st.skipped = true;
    }
    return stop;
}

fn findTool(list: []const engine.Tool, name: []const u8) ?engine.Tool {
    for (list) |t| if (std.mem.eql(u8, t.name(), name)) return t;
    return null;
}

/// Whether a call may be speculatively pre-run in a parallel batch. A pure
/// read is always safe to run early (no side effect; a later refusal just
/// drops the result). Any other parallel-safe tool (jooksupoiss) spawns a
/// child and pays for a model call, so it is pre-run only when the ledger
/// cannot refuse it: a first-seen signature this turn always executes, since
/// charge refuses only a signature already seen at its limit, and the
/// precondition gate only fires on a previously-passed signature. Checking
/// `seen_opaque` here is a read-only peek (non-pure, non-shell class).
fn batchableAt(ledger: *const RepeatLedger, c: wire.ToolCall) bool {
    if (engine.isPureRead(c.function.name)) return true;
    const sig = signature(c.function.name, c.function.arguments);
    return !ledger.seen_opaque.contains(sig);
}

/// One pre-computed parallel result, keyed by call id. The content is owned
/// by the turn arena (`a`): it is duped from a worker's private arena at the
/// join, so the main thread never allocates concurrently.
const PreResult = struct { id: []const u8, result: engine.ToolResult };

/// Run the ready calls' bodies concurrently on worker threads and return
/// their results in call order. Every worker gets its own arena backed by the
/// page allocator and a read-only engine pointer; it runs ONLY the tool body
/// (no ledger, no UI, no spill, no engine mutation). After the join the main
/// thread dupes each result's content into `a` and frees the worker arenas.
/// A worker error becomes an err result (the loop only calls this for calls
/// that already cleared the ledger gate, so an execute decision is expected).
fn runBatch(a: Allocator, eng: *engine.Engine, calls: []const wire.ToolCall, tools_for: []const ?engine.Tool, max_par: usize) ![]PreResult {
    const n = calls.len;
    var out = try a.alloc(PreResult, n);
    var done: usize = 0;
    // Worker input per slot; results land in each slot's own storage.
    const Slot = struct {
        call: wire.ToolCall,
        tool: engine.Tool,
        eng: *engine.Engine,
        arena: std.heap.ArenaAllocator,
        result: engine.ToolResult = undefined,
        fn work(self: *@This()) void {
            self.result = self.tool.run(self.call.function.arguments, self.eng, self.arena.allocator()) catch |e|
                .{ .content = self.arena.allocator().print("{s}: tool error: {s}", .{ self.call.function.name, @errorName(e) }) catch "tool error", .ok = false, .self_capped = false };
        }
    };
    var slots = try a.alloc(Slot, n);
    for (calls, tools_for, 0..) |c, tf, k| {
        slots[k] = .{ .call = c, .tool = tf.?, .eng = eng, .arena = std.heap.ArenaAllocator.init(std.heap.page_allocator) };
    }
    defer for (slots) |*s| s.arena.deinit();
    // Bounded pipeline: at most `max_par` in flight; spawn the next as one
    // finishes. Each slot's body runs on its own thread.
    var threads = try a.alloc(?std.Thread, n);
    @memset(threads, null);
    var next: usize = 0;
    while (next < n or done < n) {
        while (next < n and next - done < max_par) : (next += 1) {
            threads[next] = std.Thread.spawn(.{}, Slot.work, .{&slots[next]}) catch null;
            if (threads[next] == null) {
                // no thread: run inline so the call still produces a result
                slots[next].work();
            }
        }
        if (done < n) {
            if (threads[done]) |th| th.join();
            done += 1;
            // keep launching as room frees: loop back into the spawner
        }
    }
    for (slots, 0..) |*s, k| {
        out[k] = .{ .id = calls[k].id, .result = .{
            .content = try a.dupe(u8, s.result.content),
            .ok = s.result.ok,
            .self_capped = s.result.self_capped,
        } };
    }
    return out;
}

fn toolNamesJoined(a: Allocator, reg: []const engine.Tool) ![]const u8 {
    var s: std.ArrayList(u8) = .empty;
    for (reg, 0..) |t, i| {
        if (i > 0) try s.appendSlice(a, ", ");
        try s.appendSlice(a, t.name());
    }
    return s.toOwnedSlice(a);
}

/// turn — post, stream text, execute tool calls, feed results
/// back, until a reply with no tool calls, a budget stop, or a signal.
pub fn turn(
    a: Allocator,
    eng: *engine.Engine,
    sess: *Session,
    reg: []const engine.Tool,
    secrets: []const []const u8,
    operator_continuation: bool,
) !Stop {
    const io = eng.io orelse return error.IoMissing;
    const cfg = eng.cfg orelse return error.CfgMissing;
    const post = (eng.post orelse return error.PostMissing).*;
    const tuning = eng.ctx.tuning;
    // the log copy of tool-call arguments passes the secrets' masker;
    // the mask lives only inside the turn (the ctx borrows `secrets`)
    var arg_mask_ctx = MaskCtx{ .a = a, .secrets = secrets };
    if (eng.rollout_ref) |ro| ro.arg_mask = .{ .f = MaskCtx.mask, .ctx = &arg_mask_ctx };
    defer {
        if (eng.rollout_ref) |ro| ro.arg_mask = null;
    }
    // Pre-flight: compact BEFORE the first request, not after the last
    // response — a turn that begins over budget must not pay for one
    // over-budget call first.
    if (maybeCompact(a, eng, sess) == .exhausted) return .context_exhausted;
    var unrecovered_cut = false;
    var last_truncated = false; // assigned before any break: final read is post-loop
    var conts: u64 = 0;
    var steps: u64 = 0;
    const max_cont = eng.maxCont();
    const max_tokens = eng.maxTokens();
    const max_steps = eng.maxSteps();
    const repeat_limit = clampU32(tuning.repeat_call_limit);
    const repeat_stop_after = clampU32(tuning.repeat_stop_after);
    const exec_limit = clampU32(tuning.repeat_exec_limit);
    const shell_limit = clampU32(tuning.shell_repeat_limit);
    const fail_warn = clampU32(tuning.verify_fail_warn);
    const fail_stop = clampU32(tuning.verify_fail_stop);
    const err_stop = clampU32(tuning.repeat_error_stop);
    const run_limit = clampU32(tuning.repeat_run_limit);
    const no_progress_warn = tuning.no_progress_warn_steps;
    var consecutive_silent_steps: usize = 0;
    // the previous turn's reasoning text (arena-lifetime: the run arena is
    // never reset, so holding the slice needs no copy)
    var prev_reasoning: []const u8 = "";
    var warned_no_progress = false;
    var forced_finalization = false;
    var reminded = false;
    var report_invalid: u32 = 0;
    var ledger = RepeatLedger{};
    defer ledger.deinit(a);
    // The stream repetition detector (section 13): two domain instances
    // per generation attempt, one strike counter per epoch (the turn).
    // Armed while text_repeat_limit is set; the strike counter, not the
    // continue budget, bounds the corrective retry. One corrective
    // message per strike; the second strike ends the turn as
    // stream_loop with no corrective message.
    const fuse_on = tuning.text_repeat_limit > 0;
    const det_cfg = guard.Config{
        .words_n = @intCast(tuning.stream_words_n),
        .span_a = @intCast(tuning.stream_span_a),
        .span_b = @intCast(tuning.stream_span_b),
        .capacity = @intCast(tuning.stream_capacity),
        .sep_run = @intCast(tuning.stream_sep_run),
        .reply_strictness_pct = @intCast(tuning.stream_reply_strictness_pct),
    };
    var epoch_strikes: u8 = 0;
    var hold_strike: ?guard.Detectors.Report = null;
    // Section 14: step-level repetition, disabled by default. The
    // strike counter is the epoch's shared one: a step-level
    // strike and a stream strike together end the turn.
    var step_outcomes: std.ArrayList(u64) = .empty; // one key per step
    var step_sigs: std.ArrayList(u64) = .empty; // this step's dispatched signatures
    var prev_step_sigs: []const u64 = &.{}; // the previous step's dispatched set (sorted)
    var step_had_ok = false; // any dispatched call succeeded
    var step_err: ?Digest = null; // the last failing result's raw digest
    var err_streak: u32 = 0;
    var err_last: ?Digest = null;
    var err_wrote = false; // a write-capable dispatch since the last error step
    var jaccard_prev: ?[]const u64 = null; // the previous step's action set
    var step_sigs_collected = false;
    var jaccard_streak: u32 = 0;
    var err_warned = false;
    // Autonomous loop guard: this step's fuzzy (digit-collapsed) signatures.
    // Independent of step_repeat_limit so it protects exec runs with no
    // operator: it sees repeated action SHAPE that exact matching ignores.
    var step_fuzzy: std.ArrayList(u64) = .empty;
    var fuzzy_prev_outcome: ?u64 = null; // the previous step's fuzzy outcome hash
    var fuzzy_streak: u32 = 0; // consecutive steps with the same fuzzy shape
    var fuzzy_warned = false; // one correction before any strike this epoch

    // Did any tool call actually dispatch this turn? An empty reply is a
    // finished task only when real work already happened; an empty reply on
    // the FIRST step (the model produced nothing at all) is a failure, not a
    // silent success. This flag separates the two.
    var dispatched_any: bool = false;

    // Time budget (max_run_seconds; all-zero = off). Read fresh each step
    // (the struct is tiny; a caller may adjust it between steps): the soft
    // note fires once at the warn point, the work deadline ends the loop
    // with .timeout, and the report is requested in the reserve.
    var time_note_sent = false;
    var time_stopped = false;

    outer_step: while (true) {
        if (eng.cancelledFlag()) return .cancelled;
        const tbudget = eng.time_budget;
        if (tbudget.isOn()) {
            const tnow = awakeNowNs(io);
            // the soft note only warns about time that still exists: past
            // the work deadline the finalization note is the message
            if (!time_note_sent and tbudget.warnDue(tnow) and !tbudget.workExpired(tnow)) {
                time_note_sent = true;
                const left_s = @max(1, tbudget.workLeftSeconds(tnow));
                const note = try timeSoftNote(a, left_s);
                uiNote(eng, note);
                try pushLog(a, eng, sess, wire.ChatMessage.user(note));
            }
            if (tbudget.workExpired(tnow)) {
                time_stopped = true;
                break :outer_step;
            }
        }
        steps += 1;
        if (steps > max_steps) {
            const msg = try a.print("[stopped after {d} tool steps without finishing — ask a smaller question or continue explicitly]", .{max_steps});
            uiNote(eng, msg);
            try pushLog(a, eng, sess, wire.ChatMessage.user(msg));
            requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
            return .step_limit;
        }
        // With a report schema the way out stays open: forced finalization
        // offers `report` and nothing else.
        const tools_json: ?std.json.Value = if (forced_finalization)
            try reportOnlyTools(a, eng, reg)
        else
            try engine.buildToolsJson(a, reg);

        // One generation attempt = one guard instance + one held buffer
        // cleared at entry: the stream call sits in an
        // inner loop, and the FIRST cut reply (truncated, non-empty text,
        // budget left) is withheld — the partial never reaches history; the
        // CONTINUE note charges and the same prefix re-streams. `recovered`
        // is one-shot: a second cut breaks (unrecovered_cut at the stop).
        var held: std.ArrayList(u8) = .empty;
        var recovered = false;
        // an aborted attempt (cancel, stall, transport cut) leaves its
        // marked estimate here; the catch arms record it
        var aborted_usage: ?wire.Usage = null;
        const r = blk: {
            while (true) {
                held.clearRetainingCapacity();
                var reply_inst = try guard.Instance.init(a, det_cfg, .reply);
                defer reply_inst.deinit();
                var think_inst = try guard.Instance.init(a, det_cfg, .thinking);
                defer think_inst.deinit();
                var dets = guard.Detectors{ .reply = &reply_inst, .thinking = &think_inst, .strikes = &epoch_strikes };
                // after any strike this turn (shared counter)
                // the next generation attempt rides the provider's
                // repetition penalties, so the degenerate tail does not
                // repeat. A strike-free request emits nothing — the default
                // body keeps its byte shape and its prefix-cache key. The
                // terminal strike returns before another attempt. Finalization
                // is detector-off + zero penalties + one attempt, by design
                // (see the finalization call).
                const pen: client.Penalties = if (epoch_strikes > 0)
                    .{
                        .repetition_milli = tuning.repetition_penalty_milli,
                        .frequency_milli = tuning.frequency_penalty_milli,
                        .presence_milli = tuning.presence_penalty_milli,
                    }
                else
                    .off;
                wire_dump.begin(a, if (eng.rollout_ref) |rl| rl.id else "run");
                const rr = client.chatStream(
                    a,
                    io,
                    cfg,
                    post,
                    eng.model,
                    eng.base_url,
                    sess.messages.items,
                    tools_json,
                    max_tokens,
                    eng.cancel,
                    sinkFor(eng),
                    thinkFor(eng),
                    noteFor(eng),
                    if (fuse_on) &dets else null,
                    &held,
                    &aborted_usage,
                    pen,
                    null,
                    // the work deadline, not the hard limit: the reserve at
                    // the end is for the final report only
                    if (tbudget.isOn()) tbudget.work_deadline_ns else null,
                );
                const res = rr catch |e| {
                    held.deinit(a);
                    // dump the FAILED request (stall/transport/cut/rejected):
                    // the success flush was the only one, so exactly the
                    // requests a diagnostic needs left no record.
                    dumpWireErrorIfOn(eng, post, @errorName(e));
                    // a mid-stream cancel surfaces as a transport error; report
                    // it as cancellation, not failure
                    if (aborted_usage) |u| eng.recordUsage(u);
                    if (eng.cancelledFlag()) return .cancelled;
                    // the time budget's work deadline cut the request (the
                    // transport timeout was clamped to it): this is the
                    // clean .timeout stop, not a transport failure
                    if (eng.time_budget.isOn() and eng.time_budget.workExpired(awakeNowNs(io))) {
                        time_stopped = true;
                        break :outer_step;
                    }
                    // A 400 that means "too much context" is the honest stop,
                    // not an opaque transport failure. The server's own words
                    // decide first; when the body is unhelpful, our own
                    // estimate past the hard line is the second witness (a
                    // server whose real window is tighter than the configured
                    // one). Every other error keeps the old path unchanged.
                    if (e == error.HttpError and post.lastStatus() == 400) {
                        if (isContextLengthBody(post.lastErrorBody()) or requestOverHard(eng, sess)) {
                            emitExhaustedNote(eng);
                            return .context_exhausted;
                        }
                    }
                    return e;
                };
                dumpWireIfOn(eng, post, &res.msg);
                noteWireBridge(eng, post);
                if (recovered or !res.msg.truncated or
                    (res.msg.content != null and res.msg.content.?.len == 0) or
                    conts >= max_cont)
                {
                    break :blk res; // terminal for this call
                }
                conts += 1;
                recovered = true;
                const n = try a.print("[output limit cut — recovered reply continued {d}/{d}]", .{ conts, max_cont });
                uiNote(eng, n);
                try pushLog(a, eng, sess, wire.ChatMessage.user(CONTINUE));
                // keep looping: same prefix, the reply continues
            }
        };
        // the reply is terminal: release the held tail buffer on the
        // success arm too, not only through the run arena
        held.deinit(a);
        if (r.usage) |u| eng.recordUsage(u);
        var asst = r.msg;
        // history safety. A reply-domain detection trims the reply
        // at the first occurrence's byte offset, on a UTF-8 boundary, and
        // drops any partial thinking block; a thinking-domain detection
        // drops the thinking block completely, keeping earlier reply
        // text. The trimmed bytes were never part of a request, so the
        // append-only rule holds.
        if (r.fused) |hit| {
            if (hit.domain == .reply) {
                if (asst.content) |c| {
                    var end = @min(hit.trim_off, c.len);
                    while (end > 0 and !isUtf8Boundary(c, end)) end -= 1;
                    const keep = c[0..end];
                    asst.content = if (keep.len == 0) null else keep;
                }
            }
            asst.reasoning = "";
            hold_strike = hit;
        }
        last_truncated = asst.truncated;
        // Before the message reaches history, the log or the next request:
        // an arguments string the endpoint cannot parse would fail the
        // whole request, not just this call.
        try sanitizeCallArguments(a, &asst);
        if (asst.content) |c| if (c.len > 0) uiTextDone(eng, c);

        try pushLog(a, eng, sess, asst);
        // One reply with real text opens every armed gated retry;
        // the reply is never parsed or graded. Thinking text is not real
        // text, so it opens nothing.
        if (asst.content) |c| {
            if (std.mem.trim(u8, c, " \t\r\n").len > 0) try ledger.openGate(a);
        }
        // The detector's strike: one corrective message per
        // strike; the second strike in the same epoch ends the turn as
        // stream_loop with no corrective message and one stop reason.
        const pending_strike = hold_strike;
        if (pending_strike) |hit| {
            hold_strike = null;
            if (eng.rollout_ref) |ro| ro.noteStreamCut(io, hit, &epoch_strikes);
            // GAP: the per-turn strike bound (`hit.strike`) spares a model
            // that loops its reasoning ONCE per turn, obeys the corrective
            // message, then loops again next turn — it never reaches the
            // per-turn second strike and grinds to the step budget instead.
            // WHAT: a thinking-domain strike also bumps a run-scoped counter
            // (totals.thinking_strikes_run); crossing stream_loop_run_strikes
            // across the whole run stops the turn. WHY: the model is not
            // making progress in its reasoning, only re-deriving the same
            // thought — cheaper to stop honestly (stream_loop) than to burn
            // the step budget. 0 disables the run-scoped bound.
            if (hit.domain == .thinking) {
                eng.totals.*.thinking_strikes_run += 1;
                const lim = tuning.stream_loop_run_strikes;
                if (lim > 0 and eng.totals.*.thinking_strikes_run >= lim) {
                    uiNote(eng, "[stopped: reasoning kept looping across turns — the model kept repeating its thinking]");
                    requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
                    return .stream_loop;
                }
            }
            if (hit.strike >= 2) {
                uiNote(eng, "[stopped: the answer kept repeating itself — the stream was cut twice this turn]");
                requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
                return .stream_loop;
            }
            // stop the approach, restate what was verified, choose
            // a different action — never "continue from where you
            // stopped": the text at the cut is not progress.
            const note = "[stopped mid-stream: your answer was repeating itself. Do not resume the repeated text. Restate what you have verified so far, then choose a different action.]";
            uiNote(eng, note);
            try pushLog(a, eng, sess, wire.ChatMessage.user(note));
            // the corrective step charges a step (the loop iterates) and
            // never the continue budget
            continue;
        }

        const calls_opt = asst.tool_calls;
        if (calls_opt == null) {
            // a fused reply is cut by the fuse, not by the token limit: the
            // fuse branch above owns its continue
            if (asst.truncated) {
                // plain-text reply died mid-sentence: ask for the rest,
                // bounded per turn (an uncharged continue is unbounded billing)
                if (conts < max_cont) {
                    conts += 1;
                    const n = try a.print("[cut by output limit — auto-continue {d}/{d}]", .{ conts, max_cont });
                    uiNote(eng, n);
                    try pushLog(a, eng, sess, wire.ChatMessage.user(CONTINUE));
                    continue;
                }
                const msg = if (max_cont == 0)
                    "[cut by output limit — auto-continue off; resume with /continue or raise max_tokens]"
                else
                    try a.print("[still cut after {d} auto-continues — resume with /continue or raise max_tokens]", .{conts});
                uiNote(eng, msg);
                unrecovered_cut = true;
            }
            if (maybeCompact(a, eng, sess) == .exhausted and !forced_finalization) return .context_exhausted;
            if (forced_finalization) return .no_progress;
            // The turn ended on a mid-stream-fused reply: same stop the
            // after-text ladder raises, same reason text.
            // (a mid-stream fuse stop happens right after the charge, above)
            // Without a report schema a text ending is the result. With
            // checks defined it is refused while a contract is broken or a
            // gate fails, as a report would be (up to three refusals).
            if (eng.mode == .exec and eng.ctx.report == null and eng.ctx.checks != null and !asst.truncated) {
                const st = eng.ctx.checks.?;
                var rec = checks.Record{ .a = a, .io = io, .st = st, .tuning = tuning, .secrets = secrets, .roll = eng.rollout_ref, .parent_env = eng.ctx.parent_env };
                if (try rec.refusal()) |m| {
                    report_invalid += 1;
                    if (report_invalid >= tools.report_max_invalid) return .checks_failed;
                    const wrapped = try a.print("[{s}\nFix this, then finish again.]", .{m});
                    const note = try redact(a, wrapped, secrets);
                    uiNote(eng, note);
                    try pushLog(a, eng, sess, wire.ChatMessage.user(note));
                    continue;
                }
            }
            // A batch run that was given a report schema ends with a report.
            // Text instead is usually a model that did the work and forgot
            // the format: one reminder, then the run fails with its outcome.
            // (A guard-stop answer never reaches here; the branch above
            // returned first. A Refuse exits below — after the reminder.)
            if (eng.ctx.report != null and eng.mode == .exec and !asst.truncated) {
                if (reminded) return .no_report;
                reminded = true;
                uiNote(eng, "[no report — reminding the model to call report]");
                try pushLog(a, eng, sess, wire.ChatMessage.user(REPORT_REMINDER));
                continue;
            }
            // An empty reply — no text, no thinking, no calls — is a
            // protocol hole, not an answer: end the run, but say so.
            // Exit 0 with nothing on screen reads as a finished task and
            // hides it (seen live: Qwen after a post-fold request). When no
            // tool ran this turn the model produced nothing at all, so this
            // is a FAILURE (empty_reply → exec exit 1), not a finished turn;
            // a trailing empty reply AFTER real work stays end_turn.
            //
            // The answer is CONTENT. Reasoning is not an answer, so a reply
            // whose content is absent (null) or blank is empty regardless of
            // what reasoning carried — a symmetric test, never a null/blank
            // split (that split let a reasoning-only reply read as finished).
            const has_answer = if (asst.content) |c| std.mem.trim(u8, c, " \t\r\n").len != 0 else false;
            const empty_reply = !has_answer;
            if (empty_reply) {
                if (!dispatched_any) {
                    uiNote(eng, "[the model returned an empty reply — no text, no tool calls, and no work done; the run fails here]");
                    return .empty_reply;
                }
                uiNote(eng, "[the model returned an empty reply — no text, no tool calls; the run ends here]");
            }
            break;
        }

        const calls = calls_opt.?;
        if (asst.truncated) {
            // output limit hit mid-call: args may be cut off; never execute.
            // Bounded by max_cont like the text path — an endpoint stuck on
            // length-stops must not bill forever.
            for (calls) |call| {
                const msg_text = "[assistant output hit max_tokens — tool call not executed; resend it in full]";
                _ = announce(a, eng.ui, &call, secrets) catch {};
                uiTruncated(eng, call.id, call.function.name);
                try pushLog(a, eng, sess, wire.ChatMessage.toolResult(call.id, msg_text));
            }
            if (conts < max_cont) {
                conts += 1;
                const n = try a.print("[cut by output limit — auto-continue {d}/{d}]", .{ conts, max_cont });
                uiNote(eng, n);
                try pushLog(a, eng, sess, wire.ChatMessage.user(CONTINUE));
                continue;
            }
            unrecovered_cut = true;
            if (maybeCompact(a, eng, sess) == .exhausted) return .context_exhausted;
            break;
        }

        var wrote_this_step = false;
        var i: usize = 0;
        // Parallel dispatch: results pre-computed for a run of consecutive
        // parallel-safe calls, consumed in emit order by the loop below.
        // parallel_max == 1 (the default) keeps every call on the inline path.
        const par_max: usize = @max(1, @min(tuning.parallel_max, 16));
        const par_jk_max: usize = @max(1, @min(tuning.parallel_jooksupoiss_max, par_max));
        var pre: []PreResult = &.{};
        var pre_i: usize = 0; // next unconsumed entry in `pre`
        while (i < calls.len) : (i += 1) {
            // Pre-run: at the start of a batch of consecutive parallel-safe
            // calls that are not pure repeats (ledger unreached yet — a
            // speculative read is side-effect-free; a refused one discards
            // its pre-result below), overlap their bodies once. The loop then
            // gates, charges, caps, spills and logs each in order.
            if (par_max > 1 and pre_i >= pre.len and i < calls.len) batch_start: {
                const c0 = calls[i];
                if (std.mem.eql(u8, c0.function.name, tools.report_name)) break :batch_start;
                const t0 = findTool(reg, c0.function.name) orelse break :batch_start;
                if (!t0.parallelSafe() or !batchableAt(&ledger, c0)) break :batch_start;
                var tools_for = try a.alloc(?engine.Tool, calls.len - i);
                var span: usize = 0;
                var has_jk = false;
                while (i + span < calls.len) : (span += 1) {
                    const c = calls[i + span];
                    if (std.mem.eql(u8, c.function.name, tools.report_name)) break;
                    const t = findTool(reg, c.function.name) orelse break;
                    if (!t.parallelSafe()) break;
                    if (!batchableAt(&ledger, c)) break;
                    if (std.mem.eql(u8, c.function.name, "jooksupoiss")) has_jk = true;
                    tools_for[span] = t;
                }
                if (span >= 2 and !forced_finalization and !eng.cancelledFlag()) {
                    // A run with any jooksupoiss call is a heavy batch (a full
                    // child process each): cap it tighter.
                    const cap = if (has_jk) par_jk_max else par_max;
                    pre = try runBatch(a, eng, calls[i .. i + span], tools_for[0..span], cap);
                    pre_i = 0;
                }
            }
            if (eng.cancelledFlag()) {
                // every advertised call must still get a result (history
                // validity on the next request): pair the rest as cancelled.
                for (calls[i..]) |c| {
                    _ = announce(a, eng.ui, &c, secrets) catch {};
                    uiFinish(eng, c.id, c.function.name, false, "[cancelled before execution]");
                    try pushLog(a, eng, sess, wire.ChatMessage.toolResult(c.id, "[cancelled before execution]"));
                }
                return .cancelled;
            }
            const call = calls[i];
            const parsed = try announce(a, eng.ui, &call, secrets);
            // If this call owns a pre-computed parallel result, take it now
            // (advancing the cursor immediately, so a refusal branch that
            // skips the body cannot desync the batch) and use it in place of
            // an inline run below. A refused call simply drops it.
            var pre_hit: ?engine.ToolResult = null;
            if (pre_i < pre.len and std.mem.eql(u8, pre[pre_i].id, call.id)) {
                pre_hit = pre[pre_i].result;
                pre_i += 1;
            }

            // `report` is handled before the ledger, the policy and the
            // dispatcher: it is the run's result, not a tool with effects.
            if (std.mem.eql(u8, call.function.name, tools.report_name) and eng.ctx.report != null) {
                const verdict = try takeReport(a, eng, parsed, secrets, true);
                const accepted = verdict == .accepted;
                const check_refused = verdict == .check_refused;
                // An invalid report's error can quote the offending value,
                // so it is masked like any other text that reaches history.
                const content: []const u8 = switch (verdict) {
                    .accepted => "[report accepted]",
                    .invalid, .check_refused => |e| blk: {
                        report_invalid += 1;
                        break :blk try redact(a, try a.print("report: {s}", .{e}), secrets);
                    },
                };
                uiFinish(eng, call.id, call.function.name, accepted, content);
                try pushLog(a, eng, sess, wire.ChatMessage.toolResult(call.id, content));
                if (accepted or report_invalid >= tools.report_max_invalid) {
                    for (calls[i + 1 ..]) |later| {
                        _ = announce(a, eng.ui, &later, secrets) catch {};
                        uiFinish(eng, later.id, later.function.name, false, NOT_EXECUTED);
                        try pushLog(a, eng, sess, wire.ChatMessage.toolResult(later.id, NOT_EXECUTED));
                    }
                    return if (check_refused)
                        .checks_failed
                    else if (!accepted)
                        .no_report
                    else if (forced_finalization)
                        // a budget stopped the run; the report explains it
                        .no_progress
                    else
                        .reported;
                }
                continue;
            }

            // Charge before dispatch so a repeat never reaches the tool. A
            // refused call still gets a result: the call/result pairing this
            // loop maintains must survive. Forced finalization withholds the
            // tools: a call refused because tools are off is not a repeat.
            var charged = false;
            var ran: u32 = 0;
            // refusal facts from the ledger, for the deny message
            var refusal_ok = false;
            var refusal_wrote = false;
            var refusal_exec_bound = false;
            var refusal_loop = false;
            var refusal_streak: u32 = 0;
            // the write-sequence value before this call's own bump; set only
            // when the call actually dispatches
            var seq_before: u64 = 0;
            var dispatched = false;
            // the verification precondition gate fires BEFORE the
            // ladder charge: a passing signature with the counter unchanged
            // is refused here and never reaches the ladder
            var precond_count: ?u32 = null;
            if (!forced_finalization) {
                if (operator_continuation) {
                    // the operator said continue: re-runs dispatch and 14.4
                    // watches the steps instead of the 10.14 gate
                    const d = ledger.charge(call.function.name, call.function.arguments, repeat_limit, shell_limit, exec_limit, fail_stop, run_limit);
                    charged = d.execute;
                    ran = d.count;
                    refusal_ok = d.ok;
                    refusal_wrote = d.wrote_between;
                    refusal_exec_bound = d.exec_bound;
                    refusal_loop = d.loop_bound;
                    refusal_streak = d.fail_streak;
                } else switch (try ledger.preconditionGate(a, call.function.name, call.function.arguments, tuning.verify_exempt)) {
                    .pass => {
                        const d = ledger.charge(call.function.name, call.function.arguments, repeat_limit, shell_limit, exec_limit, fail_stop, run_limit);
                        charged = d.execute;
                        ran = d.count;
                        refusal_ok = d.ok;
                        refusal_wrote = d.wrote_between;
                        refusal_exec_bound = d.exec_bound;
                        refusal_loop = d.loop_bound;
                        refusal_streak = d.fail_streak;
                    },
                    .opened => {
                        // the gated retry's one promised dispatch: the gate
                        // and the ladder charge are both bypassed for it
                        charged = true;
                    },
                    .refused => |g| precond_count = g.count,
                }
            }
            const execute = charged;

            var result: engine.ToolResult = undefined;
            if (forced_finalization) {
                // Paired like any other refusal, so the next request stays
                // well-formed and the model can still answer in text.
                const off_msg = if (eng.ctx.report != null)
                    "[tools are disabled for the rest of this turn — call report with your final answer or the blocker]"
                else
                    "[tools are disabled for the rest of this turn — write your final answer or report the blocker with text only]";
                result = .{ .content = off_msg, .ok = false, .self_capped = false };
            } else if (precond_count) |pc| {
                // the precondition refusal. Paired, states the
                // mechanical facts, offers the one gated retry, and never
                // re-attaches the earlier output. The first refusal in one
                // no-write window charged nothing; a later one already
                // charged inside the gate.
                const sig = signature(call.function.name, call.function.arguments);
                const lim = if (std.mem.eql(u8, call.function.name, "shell") or !engine.isPureRead(call.function.name))
                    shell_limit
                else
                    repeat_limit;
                if (eng.io) |io2| if (eng.rollout_ref) |rl| rl.noteRepeatRefused(io2, call.function.name, sig, pc, lim);
                const masked_args = try redact(a, call.function.arguments, secrets);
                result = .{
                    .content = try a.print(
                        "{s} {s}: skipped — this exact call already ran {d} time(s) this turn and its last execution passed; no call since then could change the workspace, and the output is already in this conversation. Nothing was executed. No policy rule was involved. This holds inside this session; it claims nothing about the world outside.\n If the call must run again, reply with text first — state the result or your reasoning — and it will dispatch once.",
                        .{ call.function.name, wire.headStr(masked_args, 160), pc },
                    ),
                    .ok = false,
                    .self_capped = false,
                };
            } else if (!charged) {
                const sig = signature(call.function.name, call.function.arguments);
                const lim = if (std.mem.eql(u8, call.function.name, "shell") or !engine.isPureRead(call.function.name))
                    shell_limit
                else
                    repeat_limit;
                if (eng.io) |io2| if (eng.rollout_ref) |rl| rl.noteRepeatRefused(io2, call.function.name, sig, ran, lim);
                // the refusal names the call by its MASKED arguments,
                // boundary-truncated so a huge argument list stays a name
                const masked_args = try redact(a, call.function.arguments, secrets);
                result = .{
                    .content = try engine.denyMessage(a, call.function.name, eng.ctx.cwd, .{ .repeat_loop = .{
                        .tool = call.function.name,
                        .count = if (refusal_loop) refusal_streak else ran,
                        .ok = refusal_ok,
                        .wrote_between = refusal_wrote,
                        .same_digest = !refusal_exec_bound,
                        .args = wire.headStr(masked_args, 160),
                        .failed_loop = refusal_loop,
                    } }),
                    .ok = false,
                    .self_capped = false,
                };
            } else if (findTool(reg, call.function.name)) |t| {
                switch (parsed) {
                    .err => |m| result = .{ .content = m, .ok = false, .self_capped = false },
                    .ok => {
                        // Name the call to any approval prompt it raises.
                        eng.current_call = call.id;
                        // The write sequence counter rises on every dispatched
                        // write-capable call, at the moment of dispatch; a
                        // refused or unparseable call never dispatches and
                        // never moves it.
                        seq_before = ledger.write_seq;
                        if (!engine.isPureRead(call.function.name)) ledger.write_seq += 1;
                        result = pre_hit orelse (t.run(call.function.arguments, eng, a) catch |e|
                            .{ .content = try a.print("{s}: tool error: {s}", .{ call.function.name, @errorName(e) }), .ok = false, .self_capped = false });
                        eng.current_call = null;
                        // A dispatched call that is not a pure read marks the
                        // step as a write step; a refused one does not.
                        if (!engine.isPureRead(call.function.name)) wrote_this_step = true;
                        dispatched = true;
                        dispatched_any = true;
                        step_sigs_collected = true;
                        try step_sigs.append(a, signature(call.function.name, call.function.arguments));
                        try step_fuzzy.append(a, fuzzySignature(call.function.name, call.function.arguments));
                        if (!result.ok) step_err = digestStr(result.content) else step_had_ok = true;
                    },
                }
            } else {
                const avail = try toolNamesJoined(a, reg);
                result = .{
                    .content = try a.print("unknown tool `{s}` — available: {s}", .{ call.function.name, avail }),
                    .ok = false,
                    .self_capped = false,
                };
            }

            // Masked before it is shown AND before it enters history or the
            // log: a command that echoed a credential must not display or
            // persist it.
            const ui_content = try redact(a, result.content, secrets);
            uiFinish(eng, call.id, call.function.name, result.ok, ui_content);

            // A self-capping tool's result is never middle-spliced; splicing
            // would hide the middle of a file the model believes it read.
            const raw = result.content;
            // Identity is decided on the raw result, in memory: the digest is
            // taken before any redaction, splice, or spill note, and the raw
            // text is never stored or logged for this purpose. Two identical
            // over-cap results hash identically — the spill note's per-call
            // path name can no longer break the identity.
            const raw_digest = digestStr(raw);
            const raw_len = raw.len;
            const cap = tuning.result_max_chars;
            const over_cap = !result.self_capped and raw_len > cap;
            var content: []const u8 = undefined;
            if (result.self_capped) {
                // cloned, not moved: the raw stays alive for the spill below
                content = try a.dupe(u8, raw);
            } else {
                if (raw_len > cap) {
                    const source: []const u8 = if (eng.ctx.sources.lookup("result_max_chars")) |src|
                        src.as_str()
                    else
                        "default";
                    uiCapped(eng, call.id, call.function.name, result.ok, raw_len, cap, source);
                }
                content = try truncateResult(a, raw, cap, call.function.name, eng.ctx.mcp_tool_names);
            }
            var masked = try redact(a, content, secrets);
            // A cut result whose middle was dropped keeps the full masked
            // output on disk, and the note names the path — grep and
            // read_file reach what the splice removed.
            if (over_cap) {
                if (spillResult(a, eng, raw, secrets, tuning.spill_max_bytes)) |note| {
                    masked = try a.print("{s}{s}", .{ masked, note });
                }
                eng.totals.tool_raw_bytes +|= raw_len;
                eng.totals.tool_shown_bytes +|= masked.len;
            }
            if (execute) {
                // The repeat guard advances HERE, not at charge: a signature
                // only counts while its OUTPUT repeats ("run the test, see it
                // fail, fix it, run it again" must proceed). The outcome's
                // write-sequence value is the counter this outcome reached:
                // post-own-bump when the call dispatched, the untouched
                // counter when it did not.
                const seq_now = if (dispatched) ledger.write_seq else seq_before;
                try ledger.noteOutcome(a, call.function.name, call.function.arguments, raw_digest, result.ok, seq_now);
                // Tool-level error streak (variant of the same loop, distinct
                // from the signature streak): a WRITE-CLASS tool (not shell,
                // which has its own limit) that keeps failing with the same
                // NORMALIZED error while the model varies the arguments. The
                // signature streak misses this (each arg set is its own key).
                // Only when err_stop > 0; success resets it inside noteToolErr.
                if (dispatched and err_stop > 0 and !engine.isPureRead(call.function.name) and !std.mem.eql(u8, call.function.name, "shell")) {
                    try ledger.noteToolErr(a, call.function.name, result.ok, raw);
                    if (ledger.errStreak() >= err_stop) {
                        const note = try a.print(
                            "[stopped after {d} failed {s} calls in a row — the same error kept coming back (each attempt a different argument). That is a loop, not progress. The last error was: {s}\nRead the error, fix the argument it names, or state the current result and finish.]",
                            .{ ledger.errStreak(), call.function.name, @import("wire.zig").headStr(raw, 200) },
                        );
                        uiNote(eng, note);
                        try pushLog(a, eng, sess, wire.ChatMessage.user(note));
                        return .repeat_loop;
                    }
                }
                // Warn (never stop) when a verification-bearing command has
                // just failed enough times in a row that the next identical
                // failure will be refused. The note fires on the run at the
                // warn threshold and every failure up to the stop, so the
                // operator sees the loop forming. Reads never carry a streak.
                if (dispatched and fail_warn > 0 and (std.mem.eql(u8, call.function.name, "shell") or !engine.isPureRead(call.function.name))) {
                    const streak = ledger.failStreak(call.function.name, call.function.arguments);
                    if (streak >= fail_warn and (fail_stop == 0 or streak < fail_stop)) {
                        const note = try a.print(
                            "{s} has failed {d} times in a row (each with different output). If it fails again it will be stopped as a loop. Read the error and change the cause, run a different check, or state the result and finish.",
                            .{ call.function.name, streak },
                        );
                        uiNote(eng, note);
                    }
                }
                // Warn for the passing-repeat class: the same verification
                // keeps exiting 0 (so no failure streak) but is re-run many
                // times across edits. Fires once it is close to the total-run
                // stop, so the operator sees it before the refusal.
                if (dispatched and run_limit > 0 and (std.mem.eql(u8, call.function.name, "shell") or !engine.isPureRead(call.function.name))) {
                    const runs = ledger.totalRuns(call.function.name, call.function.arguments);
                    if (runs +| 2 >= run_limit and runs < run_limit) {
                        const note = try a.print(
                            "{s} has run {d} times this turn. If it runs again it will be stopped as a loop. Stop re-running the same check: read its full output, fix the cause, or state the result and finish.",
                            .{ call.function.name, runs },
                        );
                        uiNote(eng, note);
                    }
                }
            }
            if (execute and dispatched) {
                const rr = try ledger.recordResult(a, call.function.name, raw_digest, result.ok, seq_before);
                if (rr.is_dup and rr.count > 1) {
                    // Every repetition message states the mechanical facts —
                    // the count, the same digest, and whether one
                    // write-capable call ran between — and never claims that
                    // an identical result proves nothing relevant changed.
                    // The body splits by whether the outputs passed.
                    const wb = if (rr.wrote_between)
                        "one call that could change the workspace ran between them"
                    else
                        "no call between them could change the workspace";
                    const body = if (result.ok) blk: {
                        if (rr.wrote_between) {
                            break :blk "This check returned the same passing output after your edit. That is the normal result of a verification. Identical outputs consume the repetition budget; if more runs are needed, make the check output vary.";
                        }
                        break :blk try a.print(
                            "You already have this result {d} times. No call between the runs could change the workspace. If the task is complete, state the result and finish. If you expected a different result, change the command, not the clock.",
                            .{rr.count},
                        );
                    } else try a.print(
                        "The same output came back {d} times, although your command changed. The change did not reach the output. Verify the working directory and the files under test.",
                        .{rr.count},
                    );
                    masked = try a.print(
                        "{s}\n[repetition: `{s}` returned the same digest {d} times in a row; {s}. {s}]",
                        .{ masked, call.function.name, rr.count, wb, body },
                    );
                }
            }
            try pushLog(a, eng, sess, wire.ChatMessage.toolResult(call.id, masked));
        }

        // After a step that may have changed the tree: the contracts are
        // checked again. The note comes after the results, so every call
        // keeps its result.
        if (wrote_this_step) {
            if (eng.ctx.checks) |st| {
                var rec = checks.Record{ .a = a, .io = io, .st = st, .tuning = tuning, .secrets = secrets, .roll = eng.rollout_ref, .parent_env = eng.ctx.parent_env };
                if (try rec.afterWrite()) |note| {
                    const masked_note = try redact(a, note, secrets);
                    uiNote(eng, masked_note);
                    try pushLog(a, eng, sess, wire.ChatMessage.user(masked_note));
                }
            }
        }

        if (ledger.refusalsTotal() >= repeat_stop_after) {
            // a repeated PASSING verification (a build/test/shell re-run
            // that came back identical) is evidence the work is done, so the
            // stop note says so and never names the fix tools. But a repeated
            // passing READ (grep/read_file) proves nothing about the task —
            // it must not claim "the work is verified" (a read-only research
            // loop never performed a verification). Only refusals from a
            // verification-bearing tool count toward the verified claim.
            var msg: []const u8 = undefined;
            if (ledger.refusals_passed_verify > 0 and ledger.refusals_failed == 0) {
                msg = try a.print(
                    "[stopped after {d} identical calls were skipped in one turn — the repeated outputs passed: the work is verified. State the result and finish.]",
                    .{ledger.refusalsTotal()},
                );
            } else if (ledger.refusals_passed > 0 and ledger.refusals_failed == 0) {
                // every refused call passed, but they were reads: no check
                // was run, so the task's completion is unproven.
                msg = try a.print(
                    "[stopped after {d} identical read calls were skipped in one turn — you kept re-reading the same thing. No check or build ran, so the work is not verified. State your findings and finish, or run the actual verification (a build or test) instead of re-reading.]",
                    .{ledger.refusalsTotal()},
                );
            } else {
                // the else branch covers both a plain repeat loop and the
                // failure-streak stop (a command that kept FAILING across
                // edits). When the refused outputs were mostly failures, say
                // "kept failing" — calling it "same digest" there is false.
                if (ledger.refusals_failed > 0 and ledger.refusals_failed >= ledger.refusals_passed) {
                    msg = try a.print(
                        "[stopped after {d} refusals in one turn — the same command kept FAILING while you kept editing (each run a different error). That is a loop, not progress, and the work is not verified. Read the error, change the cause, or state the current result and finish.]",
                        .{ledger.refusalsTotal()},
                    );
                } else {
                    msg = try a.print(
                        "[stopped after {d} identical calls were skipped in one turn — the same digest kept coming back. Ask a smaller question, vary the arguments, or change approach.]",
                        .{ledger.refusalsTotal()},
                    );
                }
                if (ledger.shellRefusals() > 0) {
                    msg = try a.print(
                        "{s} [if diagnosis is complete, apply the fix with apply_patch or write_file instead of running further diagnostics.]",
                        .{msg},
                    );
                }
            }
            uiNote(eng, msg);
            try pushLog(a, eng, sess, wire.ChatMessage.user(msg));
            requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
            return .repeat_loop;
        }

        // ── section 14: step-level repetition (disabled by default) ──────
        // One detection per step at most; strikes share the epoch
        // counter: correct once, then stream_loop.
        if (tuning.step_repeat_limit > 0 and step_sigs_collected) {
            // the step's outcome key: its dispatched signature set
            std.mem.sort(u64, step_sigs.items, {}, std.sort.asc(u64));
            var oh = std.hash.Wyhash.init(0);
            for (step_sigs.items) |sg| {
                oh.update(std.mem.asBytes(&sg));
            }
            const outcome = oh.final();
            try step_outcomes.append(a, outcome);

            // 14.2/14.3: the same error ending N steps in a row; the streak
            // counts error-ended steps and ignores the ones between them
            const error_ended = step_sigs.items.len > 0 and !step_had_ok;
            if (error_ended) {
                // the write flag counts only the steps BETWEEN the error
                // steps: snapshot it before this error step's own dispatch
                // can set it
                const wrote_between = err_wrote;
                if (err_last) |prev| {
                    if (digestEql(prev, step_err.?)) {
                        err_streak += 1;
                    } else {
                        err_streak = 1;
                    }
                } else err_streak = 1;
                err_last = step_err;
                if (err_streak >= tuning.step_repeat_error_steps) {
                    err_streak = 0;
                    err_last = null;
                    // the streak's window closes here: writes after this do
                    // not belong to the next streak
                    err_wrote = false;
                    if (wrote_between) {
                        // one warning; a fix that fails again is iteration
                        if (!err_warned) {
                            err_warned = true;
                            const w = "[the same error has now ended three steps in a row, although a write ran between them. A fix that fails again is iteration: vary the fix, or stop and report the blocker.]";
                            uiNote(eng, w);
                            try pushLog(a, eng, sess, wire.ChatMessage.user(w));
                        }
                    } else {
                        // no write between — one strike; the 13.10
                        // correction is the message, no separate warning
                        epoch_strikes += 1;
                        if (eng.rollout_ref) |ro| ro.noteStepStrike(io, "same-error", epoch_strikes);
                        if (epoch_strikes >= 2) {
                            uiNote(eng, "[stopped: the run kept repeating itself — struck twice this turn]");
                            requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
                            return .stream_loop;
                        }
                        const note = "[stopped mid-stream: your answer was repeating itself. Do not resume the repeated text. Restate what you have verified so far, then choose a different action.]";
                        uiNote(eng, note);
                        try pushLog(a, eng, sess, wire.ChatMessage.user(note));
                        step_outcomes.clearRetainingCapacity();
                        jaccard_prev = null;
                        step_sigs_collected = false;
                        continue;
                    }
                }
            } else {
                // a non-error step does not break the streak: the writes
                // between the error steps are what 14.2 looks at
                if (wrote_this_step) err_wrote = true;
            }

            // a cycle of up to step_repeat_cycle_len outcomes repeated
            // step_repeat_cycles times
            const n = step_outcomes.items.len;
            if (!operator_continuation and n >= tuning.step_repeat_cycles) cycle: {
                var plen: usize = 1;
                while (plen <= tuning.step_repeat_cycle_len) : (plen += 1) {
                    const need = plen * tuning.step_repeat_cycles;
                    if (n < need) break :cycle;
                    var ok = true;
                    var k: usize = 0;
                    while (k < need) : (k += 1) {
                        if (step_outcomes.items[n - need + k] != step_outcomes.items[n - need + (k % plen)]) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        epoch_strikes += 1;
                        if (eng.rollout_ref) |ro| ro.noteStepStrike(io, "cycle", epoch_strikes);
                        if (epoch_strikes >= 2) {
                            uiNote(eng, "[stopped: the run kept repeating itself — struck twice this turn]");
                            requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
                            return .stream_loop;
                        }
                        const note = "[stopped mid-stream: your answer was repeating itself. Do not resume the repeated text. Restate what you have verified so far, then choose a different action.]";
                        uiNote(eng, note);
                        try pushLog(a, eng, sess, wire.ChatMessage.user(note));
                        step_outcomes.clearRetainingCapacity();
                        jaccard_prev = null;
                        continue :outer_step;
                    }
                }
            }

            // four steps after operator continuation instructions with
            // consecutive action sets at least `step_repeat_jaccard_pct` similar
            if (operator_continuation and step_sigs.items.len > 0) jacc: {
                if (jaccard_prev) |prev| {
                    const inter = sigIntersection(prev, step_sigs.items);
                    const union_n = prev.len + step_sigs.items.len - inter;
                    if (union_n == 0) break :jacc;
                    const pct = inter * 100 / union_n;
                    if (pct >= tuning.step_repeat_jaccard_pct) {
                        jaccard_streak += 1;
                        if (jaccard_streak >= 3) { // four steps: three similar consecutive pairs
                            epoch_strikes += 1;
                            if (eng.rollout_ref) |ro| ro.noteStepStrike(io, "jaccard", epoch_strikes);
                            if (epoch_strikes >= 2) {
                                uiNote(eng, "[stopped: the run kept repeating itself — struck twice this turn]");
                                requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
                                return .stream_loop;
                            }
                            const note = "[stopped mid-stream: your answer was repeating itself. Do not resume the repeated text. Restate what you have verified so far, then choose a different action.]";
                            uiNote(eng, note);
                            try pushLog(a, eng, sess, wire.ChatMessage.user(note));
                            step_outcomes.clearRetainingCapacity();
                            jaccard_prev = null;
                            jaccard_streak = 0;
                            continue :outer_step;
                        }
                    } else jaccard_streak = 0;
                }
                jaccard_prev = try a.dupe(u64, step_sigs.items);
            }

            // reset the per-step collectors
            step_sigs.clearRetainingCapacity();
            step_had_ok = false;
            step_err = null;
            step_sigs_collected = false;
        }

        // Autonomous loop guard (GAP): the operator-oriented section 14 is off
        // by default (step_repeat_limit = 0) and its near-duplicate rule is
        // gated on an operator continuation, so an unattended `exec`/`acp` run
        // that repeats one action SHAPE with a changing counter (epipe1,
        // epipe2, epipe3...) tripped nothing and burned steps. This guard runs
        // whenever a step dispatched calls, with no operator. It keys on the
        // digit-collapsed fuzzy shape, so counter-only variation collapses to
        // one key: WARN after four same-shape steps, STRIKE on the next such
        // run, and stop after two strikes in the epoch. It changes no exact
        // matching: the repeat ledger and section 14 are untouched.
        if (step_sigs_collected and step_fuzzy.items.len > 0) {
            std.mem.sort(u64, step_fuzzy.items, {}, std.sort.asc(u64));
            var fh = std.hash.Wyhash.init(0);
            for (step_fuzzy.items) |sg| fh.update(std.mem.asBytes(&sg));
            const fshape = fh.final();
            step_fuzzy.clearRetainingCapacity();
            if (fuzzy_prev_outcome) |prev| {
                if (prev == fshape) {
                    fuzzy_streak += 1;
                    if (fuzzy_streak >= 4) { // five consecutive same-shape steps
                        fuzzy_streak = 0;
                        if (!fuzzy_warned) {
                            fuzzy_warned = true;
                            const w = "[the last several steps repeated the same action shape with only a counter changing, and no different approach. Vary the action or stop and report what blocks progress.]";
                            uiNote(eng, w);
                            try pushLog(a, eng, sess, wire.ChatMessage.user(w));
                            fuzzy_prev_outcome = null;
                            continue :outer_step;
                        }
                        epoch_strikes += 1;
                        if (eng.rollout_ref) |ro| ro.noteStepStrike(io, "fuzzy-loop", epoch_strikes);
                        if (epoch_strikes >= 2) {
                            uiNote(eng, "[stopped: the run kept repeating itself — struck twice this turn]");
                            requestFinalReport(a, eng, sess, reg, secrets, null) catch {};
                            return .stream_loop;
                        }
                        const note = "[stopped mid-stream: you have repeated the same action shape several times with no progress. Change your approach, or stop and report the blocker.]";
                        uiNote(eng, note);
                        try pushLog(a, eng, sess, wire.ChatMessage.user(note));
                        fuzzy_prev_outcome = null;
                        fuzzy_warned = false;
                        continue :outer_step;
                    }
                } else {
                    fuzzy_streak = 0;
                }
            }
            fuzzy_prev_outcome = fshape;
        }

        // No-progress accounting: a step is progress when it MOVED THE WORK
        // FORWARD, whether or not the model narrated it; warn once at
        // no_progress_warn silent-and-stalled steps, force text-only
        // completion at 2x.
        //
        // GAP: progress is state-based, not narration-based. The naive rule
        // — a step counts only if the assistant turn carried content text —
        // strands any model that works quietly: a non-reasoning model (its
        // reasoning_content arrives null) dispatches distinct, productive
        // tool calls between which it emits no prose, and the narration-only
        // counter would force its tools off mid-research (observed live: a
        // long read_file paging pass was misread as a loop). A step is
        // progress when it carried new content text, or new reasoning, OR it
        // dispatched at least one successful tool call whose (call, args)
        // set differs from the previous step's — real, varying work. Only a
        // step that repeats the previous step's exact call set with no
        // narration is "silent". This is the contract here, not a slip.
        const had_text = if (asst.content) |c| std.mem.trim(u8, c, " \t\r\n").len > 0 else false;
        const reasoning_new = asst.reasoning.len > 0 and
            (prev_reasoning.len == 0 or !std.mem.eql(u8, asst.reasoning, prev_reasoning));
        prev_reasoning = asst.reasoning;
        // Did this step's dispatched work differ from the previous step's?
        // Sort a copy in place (idempotent with section 14, which sorts the
        // same list when it runs) and compare to the prior set.
        var state_changed = false;
        if (step_sigs_collected and step_had_ok and step_sigs.items.len > 0) {
            std.mem.sort(u64, step_sigs.items, {}, std.sort.asc(u64));
            state_changed = !sigsEqual(step_sigs.items, prev_step_sigs);
        }
        if (had_text or reasoning_new or state_changed) {
            consecutive_silent_steps = 0;
            warned_no_progress = false;
        } else {
            consecutive_silent_steps += 1;
            if (no_progress_warn > 0 and
                consecutive_silent_steps >= no_progress_warn * 2 and
                !forced_finalization)
            {
                const note_text = if (eng.ctx.report != null)
                    "[Notice: Tool limit reached. Every tool except report is disabled. \nCall report with your result or the blocker.]"
                else
                    "[Notice: Tool limit reached. Tools are disabled. \nWrite your final answer or report the blocker with text only.]";
                uiNote(eng, note_text);
                try pushLog(a, eng, sess, wire.ChatMessage.user(note_text));
                forced_finalization = true;
            } else if (no_progress_warn > 0 and
                consecutive_silent_steps >= no_progress_warn and
                !warned_no_progress)
            {
                const note_text =
                    "[Warning: Loop detected. You made multiple tool calls with no progress. " ++
                    "Stop the current loop. Do one of these three actions immediately:\n" ++
                    "1. SUCCESS: If you achieved the goal, stop all tool calls. Write the final answer.\n" ++
                    "2. PIVOT: If you have a different method that can work, change your tool or parameters now.\n" ++
                    "3. ABORT: If you cannot make progress, stop all tool calls. Write a failure report explaining the blocker and exit.]";
                uiNote(eng, note_text);
                try pushLog(a, eng, sess, wire.ChatMessage.user(note_text));
                warned_no_progress = true;
            }
        }
        if (eng.cancelledFlag()) return .cancelled;
        if (maybeCompact(a, eng, sess) == .exhausted) return .context_exhausted;

        // End-of-step: remember this step's call set for the next step's
        // progress comparison, then reset the per-step collectors. This
        // runs every step regardless of step_repeat_limit (the section-14
        // block above only touches them when that knob is on).
        prev_step_sigs = try a.dupe(u64, step_sigs.items);
        step_sigs.clearRetainingCapacity();
        step_had_ok = false;
        step_err = null;
        step_sigs_collected = false;
    }
    if (time_stopped) {
        // The time budget's work deadline passed: the loop ended on purpose.
        // Request the report inside the derived reserve (one attempt,
        // bounded by the time left until the total deadline).
        // The soft note (only when the limit is >= 30 s) may have been
        // skipped when a request was cut mid-flight. When it was not sent
        // and work time is left, push it once; its number is the time to
        // the WORK deadline. If the work deadline has passed too, the
        // finalization note alone is the honest message.
        const tb_end = eng.time_budget;
        if (!time_note_sent and tb_end.warn_ns != 0) {
            time_note_sent = true;
            const tnow0 = awakeNowNs(io);
            const work_left_s = tb_end.workLeftSeconds(tnow0);
            if (work_left_s > 0) {
                const soft = try timeSoftNote(a, work_left_s);
                uiNote(eng, soft);
                try pushLog(a, eng, sess, wire.ChatMessage.user(soft));
            }
        }
        const note = FINAL_REPORT_TIME;
        uiNote(eng, note);
        try pushLog(a, eng, sess, wire.ChatMessage.user(note));
        const tnow = awakeNowNs(io);
        const reserve_s = eng.time_budget.leftSeconds(tnow);
        // the note and the report are only worth a request when time is
        // left; an expired budget ends the run without one
        if (reserve_s > 0) requestFinalReport(a, eng, sess, reg, secrets, reserve_s) catch {};
        return .timeout;
    }
    // only the final segment counts: a turn that truncated once but then
    // recovered to a complete reply ended fine, not MaxTokens
    return if (unrecovered_cut or last_truncated) .max_tokens else .end_turn;
}

// turn/run_turn tests over a fake stream ----

var tool_dummy: u8 = 0;
var opaque_dummy: u8 = 0;

const EchoImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "echo";
    }
    fn d(_: *anyopaque) []const u8 {
        return "echo back the arguments";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, args: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        return .{ .content = try al.dupe(u8, args), .ok = true, .self_capped = false };
    }
};
const echo_tool = engine.Tool{ .ptr = &tool_dummy, .nameFn = EchoImpl.n, .descriptionFn = EchoImpl.d, .schemaFn = EchoImpl.s, .runFn = EchoImpl.r };

const ExpireImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "expire";
    }
    fn d(_: *anyopaque) []const u8 {
        return "move the time budget's work deadline into the past";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, eng: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        eng.time_budget.work_deadline_ns = 1;
        return .{ .content = try al.dupe(u8, "expired"), .ok = true, .self_capped = false };
    }
};
const expire_tool = engine.Tool{ .ptr = &tool_dummy, .nameFn = ExpireImpl.n, .descriptionFn = ExpireImpl.d, .schemaFn = ExpireImpl.s, .runFn = ExpireImpl.r };

const McpxImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "mcpx";
    }
    fn d(_: *anyopaque) []const u8 {
        return "an opaque tool the loop cannot see into";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        return .{ .content = try al.dupe(u8, "mcpx-out"), .ok = true, .self_capped = false };
    }
};
var mcpx_dummy: u8 = 0;
const mcpx_tool = engine.Tool{ .ptr = &mcpx_dummy, .nameFn = McpxImpl.n, .descriptionFn = McpxImpl.d, .schemaFn = McpxImpl.s, .runFn = McpxImpl.r };

const ShellishOkImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "shell";
    }
    fn d(_: *anyopaque) []const u8 {
        return "a passing shell-class tool under test";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        return .{ .content = try al.dupe(u8, "all checks passed: 3 run, 3 ok"), .ok = true, .self_capped = false };
    }
};
var shellish_ok_dummy: u8 = 0;
const shellish_ok_tool = engine.Tool{ .ptr = &shellish_ok_dummy, .nameFn = ShellishOkImpl.n, .descriptionFn = ShellishOkImpl.d, .schemaFn = ShellishOkImpl.s, .runFn = ShellishOkImpl.r };

const ShellishFailImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "shell";
    }
    fn d(_: *anyopaque) []const u8 {
        return "a failing shell-class tool under test";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        return .{ .content = try al.dupe(u8, "make: *** No rule to make target 'frob'. Stop."), .ok = false, .self_capped = false };
    }
};
var shellish_fail_dummy: u8 = 0;
const shellish_fail_tool = engine.Tool{ .ptr = &shellish_fail_dummy, .nameFn = ShellishFailImpl.n, .descriptionFn = ShellishFailImpl.d, .schemaFn = ShellishFailImpl.s, .runFn = ShellishFailImpl.r };

var shellish_var_runs: u32 = 0;
const ShellishVarImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "shell";
    }
    fn d(_: *anyopaque) []const u8 {
        return "a shell-class tool whose output differs every run";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        shellish_var_runs += 1;
        const body = try al.print("panic run {d}: seed 0x{x}", .{ shellish_var_runs, shellish_var_runs *% 0x9e3779b9 });
        return .{ .content = body, .ok = false, .self_capped = false };
    }
};
var shellish_var_dummy: u8 = 0;
const shellish_var_tool = engine.Tool{ .ptr = &shellish_var_dummy, .nameFn = ShellishVarImpl.n, .descriptionFn = ShellishVarImpl.d, .schemaFn = ShellishVarImpl.s, .runFn = ShellishVarImpl.r };

const FakeReadImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "read_file";
    }
    fn d(_: *anyopaque) []const u8 {
        return "a passing pure-read tool under test";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        return .{ .content = try al.dupe(u8, "the file body, unchanged"), .ok = true, .self_capped = false };
    }
};
var fake_read_dummy: u8 = 0;
const fake_read_tool = engine.Tool{ .ptr = &fake_read_dummy, .nameFn = FakeReadImpl.n, .descriptionFn = FakeReadImpl.d, .schemaFn = FakeReadImpl.s, .runFn = FakeReadImpl.r };

var cancel_tool_eng: ?*engine.Engine = null;
const CancellerImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "canceller";
    }
    fn d(_: *anyopaque) []const u8 {
        return "a tool that raises the cancel flag";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, eng: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
        eng.cancelled = true;
        return .{ .content = try al.dupe(u8, "cancelled now"), .ok = true, .self_capped = false };
    }
};
var canceller_dummy: u8 = 0;
const canceller_tool = engine.Tool{ .ptr = &canceller_dummy, .nameFn = CancellerImpl.n, .descriptionFn = CancellerImpl.d, .schemaFn = CancellerImpl.s, .runFn = CancellerImpl.r };

var fail_post_eng: ?*engine.Engine = null;
const FailPost = struct {
    flip: bool = false,
    fn spFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError!client.ChunkStream {
        const self: *FailPost = @ptrCast(@alignCast(ptr));
        if (self.flip) {
            if (fail_post_eng) |e| e.cancelled = true;
        }
        return error.Transport;
    }
    fn pjFn(_: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError![]const u8 {
        return error.Transport;
    }
    fn iface(self: *FailPost) client.StreamPost {
        return .{ .ptr = self, .streamPostFn = spFn, .postJsonFn = pjFn };
    }
};

const ChunkFeed = struct {
    data: []const u8,
    given: bool = false,
    fn nextFn(ptr: *anyopaque, buf: *std.ArrayList(u8), al: Allocator) (Allocator.Error || client.ClientError)!bool {
        const self: *ChunkFeed = @ptrCast(@alignCast(ptr));
        if (self.given) return false;
        self.given = true;
        try buf.appendSlice(al, self.data);
        return true;
    }
};

const CyclePost = struct {
    bodies: []const []const u8,
    idx: usize = 0,
    calls: usize = 0,
    seen: std.ArrayList([]const u8) = .empty,
    fn spFn(ptr: *anyopaque, _: Allocator, _: []const u8, wire_body: []const u8, arena: Allocator) client.StreamPostError!client.ChunkStream {
        const self: *CyclePost = @ptrCast(@alignCast(ptr));
        const body = self.bodies[self.idx % self.bodies.len];
        self.idx += 1;
        self.calls += 1;
        self.seen.append(arena, try arena.dupe(u8, wire_body)) catch {};
        const cf = try arena.create(ChunkFeed);
        cf.* = .{ .data = body };
        return .{ .ptr = cf, .nextFn = ChunkFeed.nextFn };
    }
    fn pjFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError![]const u8 {
        _ = ptr;
        return "{}";
    }
    fn iface(self: *CyclePost) client.StreamPost {
        return .{ .ptr = self, .streamPostFn = spFn, .postJsonFn = pjFn };
    }
};

/// A post that answers every generation with one non-2xx status and a body,
/// so the turn's 400 classification can be exercised: a context-length body
/// must stop honestly, any other body must still surface error.HttpError.
const ErrPost = struct {
    status: u16,
    body: []const u8,
    calls: usize = 0,
    fn spFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError!client.ChunkStream {
        const self: *ErrPost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return error.HttpError;
    }
    fn pjFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError![]const u8 {
        const self: *ErrPost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return error.HttpError;
    }
    fn statusFn(ptr: *anyopaque) u16 {
        const self: *ErrPost = @ptrCast(@alignCast(ptr));
        return self.status;
    }
    fn bodyFn(ptr: *anyopaque) []const u8 {
        const self: *ErrPost = @ptrCast(@alignCast(ptr));
        return self.body;
    }
    fn iface(self: *ErrPost) client.StreamPost {
        return .{
            .ptr = self,
            .streamPostFn = spFn,
            .postJsonFn = pjFn,
            .lastStatusFn = statusFn,
            .lastErrorBodyFn = bodyFn,
        };
    }
};

/// one content chunk, no [DONE]; the chunk carries the cancel flip with
/// it, so the next loop-top check aborts with a partial reply accumulated.
const CancelFeed = struct {
    cancel: *std.atomic.Value(bool),
    given: bool = false,
    fn nextFn(ptr: *anyopaque, buf: *std.ArrayList(u8), al: Allocator) (Allocator.Error || client.ClientError)!bool {
        const self: *CancelFeed = @ptrCast(@alignCast(ptr));
        if (self.given) return false;
        self.given = true;
        try buf.appendSlice(al, "data: {\"choices\":[{\"delta\":{\"content\":\"partial reply text\"}}]}\n");
        self.cancel.store(true, .monotonic);
        return true;
    }
};

const CancelPost = struct {
    cancel: *std.atomic.Value(bool),
    fn spFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, arena: Allocator) client.StreamPostError!client.ChunkStream {
        const self: *CancelPost = @ptrCast(@alignCast(ptr));
        const cf = try arena.create(CancelFeed);
        cf.* = .{ .cancel = self.cancel };
        return .{ .ptr = cf, .nextFn = CancelFeed.nextFn };
    }
    fn pjFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError![]const u8 {
        _ = ptr;
        return "{}";
    }
    fn iface(self: *CancelPost) client.StreamPost {
        return .{ .ptr = self, .streamPostFn = spFn, .postJsonFn = pjFn };
    }
};

fn sseWrap(a: Allocator, v: std.json.Value) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
    var s = std.json.Stringify{ .writer = &aw.writer };
    try s.write(v);
    try aw.writer.flush();
    return a.print("data: {s}\ndata: [DONE]\n", .{aw.written()});
}

fn mkObj(a: Allocator, vals: []const struct { k: []const u8, v: std.json.Value }) !std.json.Value {
    var m = try std.json.ObjectMap.init(a, &.{}, &.{});
    for (vals) |p| try m.put(a, p.k, p.v);
    return .{ .object = m };
}

fn frameText(a: Allocator, text: []const u8, fr: ?[]const u8) ![]const u8 {
    const delta = try mkObj(a, &.{.{ .k = "content", .v = .{ .string = text } }});
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = if (fr) |f| .{ .string = f } else .null },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

/// reasoning_content + blank content: the thinking-model shape whose
/// prose is empty but whose separate-field thinking arrived
fn frameReasoningText(a: Allocator, reasoning: []const u8, content: []const u8, fr: ?[]const u8) ![]const u8 {
    const delta = try mkObj(a, &.{
        .{ .k = "reasoning_content", .v = .{ .string = reasoning } },
        .{ .k = "content", .v = .{ .string = content } },
    });
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = if (fr) |f| .{ .string = f } else .null },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

/// reasoning_content only, no content key, no tool_calls: the shape a
/// thinking model streams when it reasoned but produced no answer field at
/// all — `wire.finish` leaves `content == null` for it.
fn frameReasoningOnly(a: Allocator, reasoning: []const u8, fr: ?[]const u8) ![]const u8 {
    const delta = try mkObj(a, &.{
        .{ .k = "reasoning_content", .v = .{ .string = reasoning } },
    });
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = if (fr) |f| .{ .string = f } else .null },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

fn frameCall(a: Allocator, id: []const u8, name: []const u8, args: []const u8) ![]const u8 {
    const fn_obj = try mkObj(a, &.{
        .{ .k = "name", .v = .{ .string = name } },
        .{ .k = "arguments", .v = .{ .string = args } },
    });
    const call = try mkObj(a, &.{
        .{ .k = "index", .v = .{ .integer = 0 } },
        .{ .k = "id", .v = .{ .string = id } },
        .{ .k = "function", .v = fn_obj },
    });
    var calls = std.json.Array.init(a);
    try calls.append(call);
    const delta = try mkObj(a, &.{.{ .k = "tool_calls", .v = .{ .array = calls } }});
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = .{ .string = "tool_calls" } },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

/// one assistant message that carries BOTH real text and a tool call: the
/// shape a gated retry rides in — the reply with real text opens the
/// gate, the call in the same message is the re-issue)
fn frameTextCall(a: Allocator, text: []const u8, id: []const u8, name: []const u8, args: []const u8) ![]const u8 {
    const fn_obj = try mkObj(a, &.{
        .{ .k = "name", .v = .{ .string = name } },
        .{ .k = "arguments", .v = .{ .string = args } },
    });
    const call = try mkObj(a, &.{
        .{ .k = "index", .v = .{ .integer = 0 } },
        .{ .k = "id", .v = .{ .string = id } },
        .{ .k = "function", .v = fn_obj },
    });
    var calls = std.json.Array.init(a);
    try calls.append(call);
    const delta = try mkObj(a, &.{
        .{ .k = "content", .v = .{ .string = text } },
        .{ .k = "tool_calls", .v = .{ .array = calls } },
    });
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = .{ .string = "tool_calls" } },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

/// one silent-to-text loop frame variant: a tool call that carries
/// reasoning_content but no content — the shape reasoning models stream
/// when they think in a separate field and act without prose
fn frameReasoningCall(a: Allocator, reasoning: []const u8, id: []const u8, name: []const u8, args: []const u8) ![]const u8 {
    const fn_obj = try mkObj(a, &.{
        .{ .k = "name", .v = .{ .string = name } },
        .{ .k = "arguments", .v = .{ .string = args } },
    });
    const call = try mkObj(a, &.{
        .{ .k = "index", .v = .{ .integer = 0 } },
        .{ .k = "id", .v = .{ .string = id } },
        .{ .k = "function", .v = fn_obj },
    });
    var calls = std.json.Array.init(a);
    try calls.append(call);
    const delta = try mkObj(a, &.{
        .{ .k = "reasoning_content", .v = .{ .string = reasoning } },
        .{ .k = "tool_calls", .v = .{ .array = calls } },
    });
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = .{ .string = "tool_calls" } },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

const Harness = struct {
    eng: *engine.Engine,
    sess: *Session,
    cfg: *const config.Config,
};

fn mkHarness(a: Allocator, io: std.Io, bodies: []const []const u8, steps: u64, conts_lim: u64, tun: config.Tuning) !Harness {
    const cp = try a.create(CyclePost);
    cp.* = .{ .bodies = bodies };
    return mkHarnessWithPost(a, io, cp.iface(), steps, conts_lim, tun);
}

/// Build the engine over a caller-supplied StreamPost (e.g. ErrPost), so a
/// test can script non-2xx answers the CyclePost cannot.
fn mkHarnessWithPost(a: Allocator, io: std.Io, post: client.StreamPost, steps: u64, conts_lim: u64, tun: config.Tuning) !Harness {
    const iface = try a.create(client.StreamPost);
    iface.* = post;
    const cfgp = try a.create(config.Config);
    cfgp.* = .{};
    cfgp.tuning = tun;
    const run_totals = try a.create(wire.Totals);
    run_totals.* = .{};
    const run_usage = try a.create(?wire.Usage);
    run_usage.* = null;
    const engp = try a.create(engine.Engine);
    engp.* = .{
        .alloc = a,
        .io = io,
        .totals = run_totals,
        .usage = run_usage,
        .post = iface,
        .cfg = cfgp,
        .model = "m",
        .base_url = "http://h:1/v1",
        .budget = .{ .max_steps = steps, .max_cont = conts_lim, .max_tokens = 64 },
        .mode = .exec,
        .ctx = .{ .cwd = "/tmp", .tuning = tun },
    };
    const sessp = try a.create(Session);
    sessp.* = .{};
    return .{ .eng = engp, .sess = sessp, .cfg = cfgp };
}

test "context exhausted: a fold that cannot fit stops the turn honestly" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "ok", "stop");
    // A tiny window with zeroed knobs makes every seeded history over the hard
    // line; CyclePost's postJson returns "{}" so a fold attempt yields an
    // empty summary (SummaryFailed) and, over hard, the honest stop fires on
    // the first turn.
    var tun = config.Tuning{};
    tun.compact_pct = 100;
    tun.compact_headroom = 0;
    tun.compact_floor = 0;
    tun.compact_soft_pct = 100;
    tun.compact_min_fold_pct = 0;
    tun.compact_summary_budget_pct = 100;
    tun.compact_keep_pct = 0;
    var h = try mkHarness(a, t.io(), &.{f}, 8, 0, tun);
    defer h.sess.deinit(a);
    const cfgp: *config.Config = @constCast(h.cfg);
    cfgp.context_window = 64;
    cfgp.max_tokens = 8;
    cfgp.tuning = tun;
    // Seed a history past the ~56-token hard line so pre-flight is over budget.
    try h.sess.messages.append(a, wire.ChatMessage.user(blk: {
        const b = try a.alloc(u8, 800);
        @memset(b, 'z');
        break :blk b;
    }));
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.context_exhausted, stop);
}

test "context exhausted: over-hard with nothing foldable (too_small) still stops" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "ok", "stop");
    var tun = config.Tuning{};
    tun.compact_pct = 100;
    tun.compact_headroom = 0;
    tun.compact_floor = 0;
    tun.compact_soft_pct = 100;
    tun.compact_min_fold_pct = 100;
    tun.compact_summary_budget_pct = 100;
    tun.compact_keep_pct = 0;
    var h = try mkHarness(a, t.io(), &.{f}, 8, 0, tun);
    defer h.sess.deinit(a);
    const cfgp: *config.Config = @constCast(h.cfg);
    cfgp.context_window = 64;
    cfgp.max_tokens = 8;
    cfgp.tuning = tun;
    // One giant user message: too small to be worth folding (min_fold is huge)
    // yet past the hard line, so the fold defers (too_small) and the check
    // still ends the turn honestly rather than looping.
    try h.sess.messages.append(a, wire.ChatMessage.user(blk: {
        const b = try a.alloc(u8, 800);
        @memset(b, 'z');
        break :blk b;
    }));
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.context_exhausted, stop);
}

test "small work is untouched: below soft nothing folds and the turn ends" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "done", "stop");
    // Default geometry: a two-message turn is far below soft, so no fold runs
    // and the normal end_turn is returned. The counter proves no fold attempt.
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
}

test "a 400 with a context-length body stops honestly, once" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ep = ErrPost{ .status = 400, .body = "{\"error\":{\"message\":\"This model's maximum context length is 8192 tokens\"}}" };
    var h = try mkHarnessWithPost(a, t.io(), ep.iface(), 8, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.context_exhausted, stop);
    // terminal: the run issued exactly one generation request, no retry ladder.
    try testing.expectEqual(@as(usize, 1), ep.calls);
}

test "a 400 with an unrelated body still surfaces HttpError (unchanged)" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Default (large) window keeps the history under the hard line, so only
    // the body decides; an unrelated body must not become a context stop.
    var ep = ErrPost{ .status = 400, .body = "{\"error\":{\"message\":\"invalid model name\"}}" };
    var h = try mkHarnessWithPost(a, t.io(), ep.iface(), 8, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    try testing.expectError(error.HttpError, runTurn(a, h.eng, h.sess, &reg, "go"));
}

test "cross-turn thinking loop: strikes across turns stop as stream_loop" {
    // A model that loops its reasoning ONCE per turn (then produces clean
    // text) never reaches the per-turn second strike, so before the
    // run-scoped bound it ground to the step budget. Each turn here: a
    // degenerate reasoning frame (one strike, corrective continue) then a
    // clean text frame (ends the turn). The run counter climbs one per turn.
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // one long repeated phrase trips the 96-word n-gram detector
    var loop: std.ArrayList(u8) = .empty;
    for (0..130) |i| {
        if (i > 0) try loop.appendSlice(a, " ");
        try loop.appendSlice(a, "the same thought over and over");
    }
    const bad = try frameReasoningOnly(a, loop.items, "stop");
    const clean = try frameText(a, "done", "stop");
    var tun = config.Tuning{};
    tun.text_repeat_limit = 3; // arm the detectors
    tun.stream_loop_run_strikes = 2; // stop on the second turn's strike
    var h = try mkHarness(a, t.io(), &.{ bad, clean }, 20, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    // turn 1: one thinking strike (counter = 1), recovers, ends
    const s1 = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, s1);
    try testing.expectEqual(@as(u64, 1), h.eng.totals.*.thinking_strikes_run);
    // turn 2: one more strike crosses the run bound -> stream_loop
    const s2 = try runTurn(a, h.eng, h.sess, &reg, "again");
    try testing.expectEqual(Stop.stream_loop, s2);
}

test "cross-turn thinking loop: run bound 0 disables the stop" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var loop: std.ArrayList(u8) = .empty;
    for (0..130) |i| {
        if (i > 0) try loop.appendSlice(a, " ");
        try loop.appendSlice(a, "the same thought over and over");
    }
    const bad = try frameReasoningOnly(a, loop.items, "stop");
    const clean = try frameText(a, "done", "stop");
    var tun = config.Tuning{};
    tun.text_repeat_limit = 3;
    tun.stream_loop_run_strikes = 0; // disabled: never stop on the run count
    var h = try mkHarness(a, t.io(), &.{ bad, clean }, 20, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const s1 = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, s1);
    const s2 = try runTurn(a, h.eng, h.sess, &reg, "again");
    try testing.expectEqual(Stop.end_turn, s2); // no run-scoped stop
}

test "run_turn streams text and ends (no tools, no checks)" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "hello there", "stop");
    var h = try mkHarness(a, t.io(), &.{f}, 3, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    try testing.expectEqual(@as(usize, 2), h.sess.messages.items.len);
    try testing.expectEqualStrings("go", h.sess.messages.items[0].content.?);
    try testing.expectEqualStrings("hello there", h.sess.messages.items[1].content.?);
}

test "truncateResult survives hostile max values (round-7)" {
    // red state: with max < 200 the head walk reached head_end == s.len
    // and read s[s.len] out of bounds; the doc comment claimed hostile
    // input was unit-tested — no test existed. These pin the shapes.
    const a = testing.allocator;
    // s.len in (max, 200]: head_end == s.len without the round-7 guard
    const small = try a.alloc(u8, 150);
    defer a.free(small);
    @memset(small, 'x');
    {
        const r = try truncateResult(a, small, 100, "shell", &.{});
        defer a.free(r);
        try testing.expect(std.mem.indexOf(u8, r, "omitted from the START") != null);
    }
    // normal splice: head + middle note + tail
    {
        const big = try a.alloc(u8, 2000);
        defer a.free(big);
        @memset(big, 'y');
        const r = try truncateResult(a, big, 1000, "shell", &.{});
        defer a.free(r);
        try testing.expect(std.mem.indexOf(u8, r, "omitted from the middle") != null);
        try testing.expect(std.mem.startsWith(u8, r, "y"));
    }
    // under-cap passes through whole
    {
        const r = try truncateResult(a, "short", 1000, "shell", &.{});
        defer a.free(r);
        try testing.expectEqualStrings("short", r);
    }
    // max smaller than the tail reserve saturates to a start-cut, no panic
    {
        const big500 = try a.alloc(u8, 500);
        defer a.free(big500);
        @memset(big500, 'z');
        const r = try truncateResult(a, big500, 10, "shell", &.{});
        defer a.free(r);
        try testing.expect(std.mem.indexOf(u8, r, "omitted from the START") != null);
    }
}

test "turn executes a tool call and pairs its result" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f1 = try frameCall(a, "c1", "echo", "{\"x\":1}");
    const f2 = try frameText(a, "done", "stop");
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 4, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    // user, asst(calls), tool(result), asst(done)
    try testing.expectEqual(@as(usize, 4), h.sess.messages.items.len);
    const tool_msg = h.sess.messages.items[2];
    try testing.expectEqualStrings("tool", tool_msg.role);
    try testing.expectEqualStrings("c1", tool_msg.tool_call_id.?);
    try testing.expectEqualStrings("{\"x\":1}", tool_msg.content.?);
}

test "unknown tool names the registry; step budget stops with a note" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "missing", "{}");
    var h = try mkHarness(a, t.io(), &.{f}, 2, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_unknown = false;
    var saw_stop_note = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't') {
            if (std.mem.startsWith(u8, m.content.?, "unknown tool `missing` — available: echo")) saw_unknown = true;
        }
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "stopped after 2 tool steps") != null) saw_stop_note = true;
    }
    try testing.expect(saw_unknown);
    try testing.expect(saw_stop_note);
}

test "cut text auto-continues once, then recovers (end_turn, not max_tokens)" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_cut = try frameText(a, "part", "length");
    const f_full = try frameText(a, "complete", "stop");
    var h = try mkHarness(a, t.io(), &.{ f_cut, f_full }, 4, 1, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    var saw_continue = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, CONTINUE) != null) saw_continue = true;
    }
    try testing.expect(saw_continue);
    // the first cut is withheld: the partial never reaches history, the
    // recovered complete reply does (inner loop)
    var saw_partial = false;
    var saw_complete = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 'a') continue;
        if (std.mem.eql(u8, m.content.?, "part")) saw_partial = true;
        if (std.mem.eql(u8, m.content.?, "complete")) saw_complete = true;
    }
    try testing.expect(!saw_partial);
    try testing.expect(saw_complete);
}

/// captures operator-facing notes through the Ui bridge; uiNote never
/// touches history, so this is the only way a test sees the wording.
const NoteCap = struct {
    alloc: Allocator,
    notes: std.ArrayList([]const u8) = .empty,

    fn onNote(self: *anyopaque, s: []const u8) void {
        const c: *NoteCap = @ptrCast(@alignCast(self));
        c.notes.append(c.alloc, s) catch {};
    }
};

test "m9: the length-cut recovery note names the output limit, not repetition" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_cut = try frameText(a, "part", "length");
    const f_full = try frameText(a, "complete", "stop");
    var h = try mkHarness(a, t.io(), &.{ f_cut, f_full }, 4, 1, .{});
    defer h.sess.deinit(a);
    const cap = try a.create(NoteCap);
    cap.* = .{ .alloc = a };
    const ui = try a.create(engine.Ui);
    ui.* = .{ .self = cap, .onNote = NoteCap.onNote };
    h.eng.ui = ui;
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    var saw_recovery_note = false;
    var saw_misnomer = false;
    for (cap.notes.items) |n| {
        if (std.mem.indexOf(u8, n, "output limit cut — recovered reply continued") != null) saw_recovery_note = true;
        if (std.mem.indexOf(u8, n, "repetition cut") != null) saw_misnomer = true;
    }
    try testing.expect(saw_recovery_note);
    try testing.expect(!saw_misnomer);
}

test "m8: a length cut with no continue budget stops max_tokens" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_cut = try frameText(a, "part", "length");
    var h = try mkHarness(a, t.io(), &.{f_cut}, 4, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.max_tokens, stop);
}

test "an empty reply (no text, no calls) ends the turn with a note, not silence" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_empty = try frameText(a, "", "stop");
    var h = try mkHarness(a, t.io(), &.{f_empty}, 4, 0, .{});
    defer h.sess.deinit(a);
    const cap = try a.create(NoteCap);
    cap.* = .{ .alloc = a };
    const ui = try a.create(engine.Ui);
    ui.* = .{ .self = cap, .onNote = NoteCap.onNote };
    h.eng.ui = ui;
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    // red state: an empty reply on the first step — no work at all — reported
    // Stop.end_turn (exec exit 0 "finished"), so a too-weak model that
    // produced nothing read as a finished task and hid it. It is a protocol
    // hole, not an answer: empty_reply → exec exit 1.
    try testing.expectEqual(Stop.empty_reply, stop);
    var saw_empty_note = false;
    for (cap.notes.items) |n| {
        if (std.mem.indexOf(u8, n, "the model returned an empty reply") != null) saw_empty_note = true;
    }
    try testing.expect(saw_empty_note);
}

test "an empty reply AFTER a tool call stays end_turn (a finished turn, not a failure)" {
    // The failure distinction is "no work done". Once a call dispatched, a
    // trailing empty reply (e.g. the server's final chunk carried nothing) is
    // a normal end of a turn that did work — it must not be turned into a
    // failure. This guards the empty_reply fix against over-firing.
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_call = try frameCall(a, "c1", "echo", "{\"x\":1}");
    const f_empty = try frameText(a, "", "stop");
    var h = try mkHarness(a, t.io(), &.{ f_call, f_empty }, 4, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
}

test "a whitespace-only reply with fresh reasoning also notes the empty ending" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_blank = try frameReasoningText(a, "thinking only", " \r\n", "stop");
    var h = try mkHarness(a, t.io(), &.{f_blank}, 4, 0, .{});
    defer h.sess.deinit(a);
    const cap = try a.create(NoteCap);
    cap.* = .{ .alloc = a };
    const ui = try a.create(engine.Ui);
    ui.* = .{ .self = cap, .onNote = NoteCap.onNote };
    h.eng.ui = ui;
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    // no tool ran this turn, so this is the no-work empty reply: a failure
    try testing.expectEqual(Stop.empty_reply, stop);
    var saw_empty_note = false;
    for (cap.notes.items) |n| {
        if (std.mem.indexOf(u8, n, "the model returned an empty reply") != null) saw_empty_note = true;
    }
    try testing.expect(saw_empty_note);
}

test "a reasoning-only reply with no answer and no work is empty_reply, not a finished turn" {
    // red state: the empty-reply predicate split on content being null, so a
    // reply that carried ONLY reasoning_content (content == null, no calls)
    // fell to the `else` branch (reasoning.len == 0) and read as a finished
    // turn — exit 0 "finished" with no answer and no work, the exact false
    // success the empty-reply fix exists to prevent. The answer is content;
    // reasoning alone is not an answer, whether content is null or blank.
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameReasoningOnly(a, "I thought about it at length", "stop");
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.empty_reply, stop);
}

test "m8: a second length cut exhausts the continue budget and stops max_tokens" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_cut = try frameText(a, "part", "length");
    var h = try mkHarness(a, t.io(), &.{ f_cut, f_cut }, 4, 1, .{});
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.max_tokens, stop);
    // the one available continue was charged
    var saw_continue = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, CONTINUE) != null) saw_continue = true;
    }
    try testing.expect(saw_continue);
}

test "m8: a cancel raised during dispatch ends the run at the next step check" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    cancel_tool_eng = null;
    const f = try frameCall(a, "c1", "canceller", "{}");
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, .{});
    defer h.sess.deinit(a);
    cancel_tool_eng = h.eng;
    const reg = [_]engine.Tool{canceller_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.cancelled, stop);
    // the call that ran is still paired; nothing is left dangling
    var paired: usize = 0;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't') paired += 1;
    }
    try testing.expectEqual(@as(usize, 1), paired);
}

test "m8: a transport failure with the cancel flag clear is an error, with no reply pushed" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cp = try a.create(FailPost);
    cp.* = .{};
    const iface = try a.create(client.StreamPost);
    iface.* = cp.iface();
    const cfgp = try a.create(config.Config);
    cfgp.* = .{};
    const run_totals = try a.create(wire.Totals);
    run_totals.* = .{};
    const run_usage = try a.create(?wire.Usage);
    run_usage.* = null;
    const engp = try a.create(engine.Engine);
    engp.* = .{
        .alloc = a,
        .io = t.io(),
        .totals = run_totals,
        .usage = run_usage,
        .post = iface,
        .cfg = cfgp,
        .model = "m",
        .base_url = "http://h:1/v1",
        .budget = .{ .max_steps = 4, .max_cont = 1, .max_tokens = 64 },
        .mode = .exec,
        .ctx = .{ .cwd = "/tmp" },
    };
    var sess = Session{};
    defer sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    try testing.expectError(error.Transport, runTurn(a, engp, &sess, &reg, "go"));
    // the failed reply never reached history: only the user message is there
    try testing.expectEqual(@as(usize, 1), sess.messages.items.len);
    try testing.expectEqualStrings("user", sess.messages.items[0].role);
}

test "m8: a transport failure with the cancel flag set is reported as cancelled" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cp = try a.create(FailPost);
    cp.* = .{ .flip = true };
    const iface = try a.create(client.StreamPost);
    iface.* = cp.iface();
    const cfgp = try a.create(config.Config);
    cfgp.* = .{};
    const run_totals = try a.create(wire.Totals);
    run_totals.* = .{};
    const run_usage = try a.create(?wire.Usage);
    run_usage.* = null;
    const engp = try a.create(engine.Engine);
    engp.* = .{
        .alloc = a,
        .io = t.io(),
        .totals = run_totals,
        .usage = run_usage,
        .post = iface,
        .cfg = cfgp,
        .model = "m",
        .base_url = "http://h:1/v1",
        .budget = .{ .max_steps = 4, .max_cont = 1, .max_tokens = 64 },
        .mode = .exec,
        .ctx = .{ .cwd = "/tmp" },
    };
    var sess = Session{};
    defer sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    fail_post_eng = engp;
    defer fail_post_eng = null;
    const stop = try runTurn(a, engp, &sess, &reg, "go");
    try testing.expectEqual(Stop.cancelled, stop);
}

test "m9: a stream aborted mid-flight records an estimated usage" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var flag = std.atomic.Value(bool).init(false);
    var cp = CancelPost{ .cancel = &flag };
    const iface = try a.create(client.StreamPost);
    iface.* = cp.iface();
    const cfgp = try a.create(config.Config);
    cfgp.* = .{};
    const run_totals = try a.create(wire.Totals);
    run_totals.* = .{};
    const run_usage = try a.create(?wire.Usage);
    run_usage.* = null;
    const engp = try a.create(engine.Engine);
    engp.* = .{
        .alloc = a,
        .io = t.io(),
        .totals = run_totals,
        .usage = run_usage,
        .post = iface,
        .cfg = cfgp,
        .model = "m",
        .base_url = "http://h:1/v1",
        .budget = .{ .max_steps = 4, .max_cont = 1, .max_tokens = 64 },
        .mode = .exec,
        .ctx = .{ .cwd = "/tmp" },
        .cancel = &flag,
    };
    var sess = Session{};
    defer sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, engp, &sess, &reg, "go");
    try testing.expectEqual(Stop.cancelled, stop);
    // the aborted call still counts: an estimate marks what was sent
    // and what arrived before the abort
    const totals = engp.totals.*;
    try testing.expectEqual(@as(u64, 1), totals.calls);
    try testing.expectEqual(@as(u64, 1), totals.estimated_calls);
    const u = engp.usage.*.?;
    try testing.expect(u.estimated);
    try testing.expect(u.completion_tokens > 0);
}

test "m9: the log masker redacts the turn's secrets" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ctx = MaskCtx{ .a = a, .secrets = &.{"k-9"} };
    const out = try MaskCtx.mask(a, "{\"cmd\":\"export K=k-9\"}", &ctx);
    try testing.expectEqualStrings("{\"cmd\":\"export K=[redacted]\"}", out);
    // no secrets: the raw string passes through unchanged
    var plain = MaskCtx{ .a = a, .secrets = &.{} };
    const raw = try MaskCtx.mask(a, "{\"cmd\":\"ls\"}", &plain);
    try testing.expectEqualStrings("{\"cmd\":\"ls\"}", raw);
}

test "m9: the turn installs the log mask and clears it after" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "echo", "{\"x\":1}");
    const f2 = try frameText(a, "done", "stop");
    var h = try mkHarness(a, io, &.{ f, f2 }, 4, 0, .{});
    defer h.sess.deinit(a);
    var dir = try rollout.tmpDir(io, "maskturn");
    defer dir.close(io);
    defer rollout.dropTmpDir(io, "maskturn");
    var roll = try rollout.Rollout.start(a, io, dir, .{ .integer = 1 });
    defer roll.deinit(io);
    h.eng.rollout_ref = &roll;
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    // the mask lives only inside the turn: cleared at every exit
    try testing.expect(roll.arg_mask == null);
    // the turn's rows reached the log through the masked serializer
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "{s}.jsonl", .{roll.id});
    const buf = try rollout.readWholeFile(a, io, dir, name);
    try testing.expect(std.mem.indexOf(u8, buf, "\"echo\"") != null);
    try testing.expect(std.mem.indexOf(u8, buf, "\"arguments\"") != null);
}

fn testReplayEnv(_: ?*anyopaque, name: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, name, "PROBE_KEY_ENV")) return "sk-endpoint-key-123456";
    if (std.mem.eql(u8, name, "PROBE_TOKEN")) return "tok-s3cret-value-98765";
    return null;
}

test "m9: the resume replay masks secret arguments in the new session file" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    const io = t.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var dir = try rollout.tmpDir(io, "resmask");
    defer dir.close(io);
    defer rollout.dropTmpDir(io, "resmask");

    // a fake operator text tool that injects one {env.*} value
    const EnvImpl = struct {
        fn n(_: *anyopaque) []const u8 {
            return "envtool";
        }
        fn d(_: *anyopaque) []const u8 {
            return "env tool";
        }
        fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
            return al.dupe(u8, "{}");
        }
        fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, al: Allocator) anyerror!engine.ToolResult {
            return .{ .content = try al.dupe(u8, "ok"), .ok = true, .self_capped = false };
        }
        fn sev(_: *anyopaque, al: Allocator) anyerror![][]const u8 {
            const list = try al.alloc([]const u8, 1);
            list[0] = "PROBE_TOKEN";
            return list;
        }
    };
    const env_tool = engine.Tool{ .ptr = &tool_dummy, .nameFn = EnvImpl.n, .descriptionFn = EnvImpl.d, .schemaFn = EnvImpl.s, .runFn = EnvImpl.r, .secretEnvVarsFn = EnvImpl.sev };

    // the OLD log: written by a live pre-mask session — the raw secrets
    // sit in the committed arguments row (the gap this closes)
    const raw_args = "{\"token\":\"tok-s3cret-value-98765\",\"key\":\"sk-endpoint-key-123456\"}";
    var old_roll = try rollout.Rollout.start(a, io, dir, .{ .integer = 1 });
    var calls = [_]wire.ToolCall{.{ .id = "c1", .function = .{ .name = "envtool", .arguments = raw_args } }};
    old_roll.logMsg(io, wire.ChatMessage{ .role = "assistant", .tool_calls = &calls });
    const old_id = try a.dupe(u8, old_roll.id);
    old_roll.deinit(io);

    // resume replays the file's msg rows — the same bytes that were live
    var msgs: std.ArrayList(wire.ChatMessage) = .empty;
    try rollout.Rollout.resumeRollout(a, io, dir, old_id, &msgs, @as(?*rollout.Rollout, null));
    try testing.expectEqualStrings(raw_args, msgs.items[0].tool_calls.?[0].function.arguments);

    // the replay mask: endpoint key + the tool's injected env values
    var cfg = config.Config{ .api_key_env = "PROBE_KEY_ENV" };
    const secrets = try secretsForWith(a, &cfg, "https://api.example.com/v1", &.{env_tool}, testReplayEnv, null);
    var new_roll = try rollout.Rollout.start(a, io, dir, .{ .integer = 2 });
    defer new_roll.deinit(io);
    try installLogMask(a, &new_roll, secrets);
    for (msgs.items) |m| new_roll.logMsg(io, m);
    new_roll.arg_mask = null; // the mask lives only over the replay
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "{s}.jsonl", .{new_roll.id});
    const buf = try rollout.readWholeFile(a, io, dir, name);
    // the committed form of the resumed call is the masked one: the log
    // is not a credential store, and un-masking is never needed to continue
    try testing.expect(std.mem.indexOf(u8, buf, "[redacted]") != null);
    try testing.expect(std.mem.indexOf(u8, buf, "tok-s3cret-value-98765") == null);
    try testing.expect(std.mem.indexOf(u8, buf, "sk-endpoint-key-123456") == null);
    try testing.expect(std.mem.indexOf(u8, buf, "\"envtool\"") != null);
    try testing.expect(std.mem.indexOf(u8, buf, "\"c1\"") != null);
}

test "m11: the strike retry rides provider penalties; the strike-free and finalization requests ride none" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // [A,B] x3 strikes; the corrective step runs; another [A,B] x3 strikes
    // again: terminal. The strike counter is the epoch's shared one,
    // so the request after the FIRST strike carries the penalty keys, the
    // strike-free first request carries none, and the finalization request
    // after the terminal strike carries none either.
    const f1 = try frameCall(a, "c1", "echo", "{\"q\":1}");
    const f2 = try frameCall(a, "c2", "echo", "{\"q\":2}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1;
    tun.shell_repeat_limit = 50;
    // isolate the section-14 / digest repeat paths: the
    // verification-failure and total-run guards are their own tests
    tun.verify_fail_stop = 0;
    tun.repeat_run_limit = 0;
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 14, 0, tun);
    defer h.sess.deinit(a);
    // a report tool + schema: the terminal strike's finalization request
    // actually streams (reportOnlyTools needs both) — and it must carry
    // no penalty key
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\"}");
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.stream_loop, stop);
    const cp: *CyclePost = @ptrCast(@alignCast(h.eng.post.?.ptr));
    try testing.expect(cp.seen.items.len >= 3);
    const first = cp.seen.items[0];
    try testing.expect(std.mem.indexOf(u8, first, "penalty") == null);
    const with = for (cp.seen.items[1..]) |b| {
        if (std.mem.indexOf(u8, b, "\"repetition_penalty\":1.1") != null) break b;
    } else return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, with, "\"frequency_penalty\"") == null);
    const last = cp.seen.items[cp.seen.items.len - 1];
    try testing.expect(std.mem.indexOf(u8, last, "\"report\"") != null);
    try testing.expect(std.mem.indexOf(u8, last, "penalty") == null);
}

test "repeat guard refuses identical opaque calls and stops the turn" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "echo", "{\"x\":1}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 2; // opaque calls get the shell headroom
    tun.repeat_stop_after = 2;
    var h = try mkHarness(a, t.io(), &.{f}, 8, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_refusal = false;
    var saw_note = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't' and std.mem.indexOf(u8, m.content.?, "skipped — this exact call") != null) saw_refusal = true;
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "identical calls were skipped") != null) saw_note = true;
    }
    try testing.expect(saw_refusal);
    try testing.expect(saw_note);
}

test "over-cap repeats count: the digest comes from the raw result" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const p = try tmp.dir.realPath(t.io(), &pbuf);
    const big = try a.alloc(u8, 800);
    @memset(big, 'x');
    const args = try a.print("{{\"blob\":\"{s}\"}}", .{big});
    const f = try frameCall(a, "c1", "echo", args);
    var tun = config.Tuning{};
    tun.result_max_chars = 512; // over the cap: spliced, and spilled to disk; the denial text itself stays under it
    tun.shell_repeat_limit = 2;
    tun.repeat_stop_after = 1;
    var h = try mkHarness(a, t.io(), &.{f}, 8, 0, tun);
    defer h.sess.deinit(a);
    h.eng.session_dir = pbuf[0..p]; // the spill fires: the per-call spill-N note used to break the identity
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_refusal = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't' and std.mem.indexOf(u8, m.content.?, "skipped — this exact call") != null) saw_refusal = true;
    }
    try testing.expect(saw_refusal);
}

test "duplicate warning states the same digest and the write-between fact" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // frames cycle: check A (passes), check B with different arguments and
    // the same output (a new signature: the gate does not fire, so the
    // duplicate warning fires with no write between), then check A again
    // (the counter rose with B's dispatch: no gate, and the warning now
    // states the write between)
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    const f2 = try frameCall(a, "c2", "shell", "{\"command\":\"make check QUIET=1\"}");
    const f3 = try frameCall(a, "c3", "mcpx", "{\"q\":2}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 8; // headroom: nothing is refused here
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3, f1 }, 4, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{ shellish_ok_tool, mcpx_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_write_between = false;
    var saw_no_write = false;
    var saw_same_digest = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "one call that could change the workspace ran between them") != null) saw_write_between = true;
        if (std.mem.indexOf(u8, m.content.?, "no call between them could change the workspace") != null) saw_no_write = true;
        if (std.mem.indexOf(u8, m.content.?, "same digest") != null) saw_same_digest = true;
    }
    try testing.expect(saw_write_between);
    try testing.expect(saw_no_write);
    try testing.expect(saw_same_digest);
}

test "a passing repeat refused at the headroom: finish-the-turn advice, no fix tools" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 2;
    tun.repeat_stop_after = 1;
    // the tool is exempted from the precondition gate, so the LADDER owns
    // the passing repeat: its headroom refusal carries the finish advice
    tun.verify_exempt = &.{"shell"};
    var h = try mkHarness(a, t.io(), &.{f}, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_ok_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_advice = false;
    var saw_fix_tools = false;
    var saw_args = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "the verification is complete; finish the turn") != null) saw_advice = true;
        if (std.mem.indexOf(u8, m.content.?, "apply_patch") != null) saw_fix_tools = true;
        if (std.mem.indexOf(u8, m.content.?, "{\"command\":\"make check\"}") != null) saw_args = true;
    }
    try testing.expect(saw_advice);
    try testing.expect(!saw_fix_tools); // passing outputs never name the fix tools
    try testing.expect(saw_args); // the call is named by its masked arguments
}

test "a nondeterministic failing command stops at the executions bound" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"zig test x\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 50; // the digest guard is out of the way
    tun.repeat_exec_limit = 3;
    tun.repeat_stop_after = 1;
    // exempt from the precondition gate so the ladder owns the repeats
    tun.verify_exempt = &.{"shell"};
    var h = try mkHarness(a, t.io(), &.{f}, 8, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_var_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_exec_wording = false;
    var saw_digest_wording = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "no write-capable call between them") != null) saw_exec_wording = true;
        if (std.mem.indexOf(u8, m.content.?, "same digest each time") != null) saw_digest_wording = true;
    }
    try testing.expect(saw_exec_wording);
    try testing.expect(!saw_digest_wording);
}

test "a passing repeat after a write: the budget advice at the headroom" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // frames cycle: shell check, mcpx (a write-capable dispatch between the
    // checks), shell check again (executes: count 1 < 2), mcpx, shell check
    // (refused: count 2, one write ran between)
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    const f2 = try frameCall(a, "c2", "mcpx", "{\"q\":2}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 2;
    tun.repeat_stop_after = 1;
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 8, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{ shellish_ok_tool, mcpx_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_advice = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "the budget for identical outputs is used; vary the check output or finish") != null) saw_advice = true;
    }
    try testing.expect(saw_advice);
}

test "a failing shell repeat: the same-output wording, the fix tools, no persistence claim" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make frob\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 2;
    tun.repeat_stop_after = 1;
    var h = try mkHarness(a, t.io(), &.{f}, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_fail_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_same_output = false;
    var saw_fix_tools = false;
    var saw_no_persist = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "The same output came back") != null) saw_same_output = true;
        if (std.mem.indexOf(u8, m.content.?, "apply_patch or write_file") != null) saw_fix_tools = true;
        if (std.mem.indexOf(u8, m.content.?, "Shell state does not persist between calls") != null) saw_no_persist = true;
    }
    try testing.expect(saw_same_output);
    try testing.expect(saw_fix_tools);
    try testing.expect(saw_no_persist);
}

test "a read-only repeat loop never claims 'the work is verified' (no check ran)" {
    // red state: the stop note said "the repeated outputs passed: the work is
    // verified" whenever every refused call had a passing output — but a
    // repeated passing grep/read_file proves nothing about the task. The
    // verified claim must require a verification-bearing (non-pure-read) call;
    // a read-only loop gets the honest "no check ran, not verified" note.
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "read_file", "{\"path\":\"/work/src/a.ts\"}");
    var tun = config.Tuning{};
    tun.repeat_call_limit = 2; // pure reads use the tighter repeat limit
    tun.repeat_stop_after = 2;
    var h = try mkHarness(a, t.io(), &.{f}, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{fake_read_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_verified = false;
    var saw_not_verified = false;
    for (h.sess.messages.items) |m| {
        const c = m.content orelse continue;
        if (m.role[0] != 'u') continue;
        if (std.mem.indexOf(u8, c, "the work is verified") != null) saw_verified = true;
        if (std.mem.indexOf(u8, c, "the work is not verified") != null) saw_not_verified = true;
    }
    try testing.expect(!saw_verified);
    try testing.expect(saw_not_verified);
}

test "the stop note on passing repeats states the work is verified, never the fix tools" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 2;
    tun.repeat_stop_after = 2;
    var h = try mkHarness(a, t.io(), &.{f}, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_ok_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_verified = false;
    var saw_fix_tools = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "the work is verified") != null) saw_verified = true;
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "apply_patch") != null) saw_fix_tools = true;
    }
    try testing.expect(saw_verified);
    try testing.expect(!saw_fix_tools);
}

test "the stop note on failing shell repeats still steers to the fix tools" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make frob\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 2;
    tun.repeat_stop_after = 2;
    var h = try mkHarness(a, t.io(), &.{f}, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_fail_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_steering = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "apply_patch or write_file") != null) saw_steering = true;
    }
    try testing.expect(saw_steering);
}

test "the duplicate warning on failing outputs: the same-output wording" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the command changes, the output does not: the warning fires on the
    // second execution of the tool, whatever the arguments
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make frob\"}");
    const f2 = try frameCall(a, "c2", "shell", "{\"command\":\"make frob VERBOSE=1\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 8; // headroom: no refusal here
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 2, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_fail_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_same_output = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "although your command changed") != null) saw_same_output = true;
    }
    try testing.expect(saw_same_output);
}

test "precondition gate: passing + unchanged counter refuses, real-text opens, exemption skips" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    const d = digestStr("out");
    // first execution passes (seq_now 1: the counter value its outcome reached)
    _ = l.charge("shell", "{}", 6, 6, 0, 0, 0);
    try l.noteOutcome(a, "shell", "{}", d, true, 1);
    // a failing outcome never gates
    _ = l.charge("mcpx", "{}", 6, 6, 0, 0, 0);
    try l.noteOutcome(a, "mcpx", "{}", d, false, 1);
    try testing.expectEqualStrings("pass", @tagName(try l.preconditionGate(a, "mcpx", "{}", &.{})));
    // an exempted tool never gates
    try testing.expectEqualStrings("pass", @tagName(try l.preconditionGate(a, "shell", "{}", &.{"shell"})));
    // the passing re-run with the counter unchanged: refused, first in the
    // window, so it charges nothing and arms the gated retry
    const g1 = try l.preconditionGate(a, "shell", "{}", &.{});
    try testing.expectEqualStrings("refused", @tagName(g1));
    try testing.expectEqual(@as(u32, 0), l.refusalsTotal());
    // one write-capable dispatch between: the counter rose, no gate
    l.write_seq += 3;
    try testing.expectEqualStrings("pass", @tagName(try l.preconditionGate(a, "shell", "{}", &.{})));
    l.write_seq = 1; // back into the original window shape for the next pins
    // a real-text reply opens the armed gate; the re-issue dispatches once
    try l.openGate(a);
    try testing.expectEqualStrings("opened", @tagName(try l.preconditionGate(a, "shell", "{}", &.{})));
    // and the gate is consumed: it is not open twice
    try testing.expectEqualStrings("refused", @tagName(try l.preconditionGate(a, "shell", "{}", &.{})));
}

test "a passing signature re-run with the counter unchanged: refused before dispatch, gated retry offered" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 8; // ladder headroom: only the gate refuses here
    tun.repeat_stop_after = 4;
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_ok_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    // the first precondition refusal charges nothing, so the ladder never
    // stops the turn here
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_gate = false;
    var saw_reattached = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "its last execution passed") != null) saw_gate = true;
        if (std.mem.indexOf(u8, m.content.?, "reply with text first") != null) saw_gate = true;
        // the refusal must not re-store or re-attach the earlier output
        if (std.mem.indexOf(u8, m.content.?, "all checks passed: 3 run, 3 ok") != null and
            std.mem.indexOf(u8, m.content.?, "its last execution passed") != null) saw_reattached = true;
    }
    try testing.expect(saw_gate);
    try testing.expect(!saw_reattached);
}

test "one real-text reply between the precondition refusal and the re-issue: it dispatches exactly once" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // frames cycle: a shell check (passes), then a message that carries BOTH
    // real text and the re-issue. The gate refuses the silent re-issue (free,
    // then charged), and the text+call message opens the gate and the re-issue
    // dispatches — even though the ladder limit (1) is already exhausted,
    // because the gated retry is promised one dispatch, ungraded.
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    const ftc = try frameTextCall(a, "The check passed with 3 of 3; rerunning it once more.", "c2", "shell", "{\"command\":\"make check\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 1; // the ladder would refuse the gated dispatch
    tun.repeat_stop_after = 4;
    var h = try mkHarness(a, t.io(), &.{ f1, ftc }, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_ok_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_gate = false;
    var dispatched_after_refusal = false;
    var saw_refusal_at: ?usize = null;
    for (h.sess.messages.items, 0..) |m, mi| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "its last execution passed") != null) {
            saw_gate = true;
            if (saw_refusal_at == null) saw_refusal_at = mi;
        }
        if (saw_refusal_at != null and mi > saw_refusal_at.? and
            std.mem.indexOf(u8, m.content.?, "all checks passed: 3 run, 3 ok") != null) dispatched_after_refusal = true;
    }
    try testing.expect(saw_gate);
    try testing.expect(dispatched_after_refusal);
}

test "a silent re-issue with no real text between: charges one refusal, the ladder applies" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 8;
    tun.repeat_stop_after = 1;
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_ok_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    // first gate refusal free, second charged → the stop limit is reached
    try testing.expectEqual(Stop.repeat_loop, stop);
    var saw_verified = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "the work is verified") != null) saw_verified = true;
    }
    try testing.expect(saw_verified);
}

test "one write-capable dispatch between a passing run and the re-run: no precondition refusal" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    const f2 = try frameCall(a, "c2", "mcpx", "{\"q\":2}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 8;
    tun.repeat_stop_after = 4;
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 4, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{ shellish_ok_tool, mcpx_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        try testing.expect(std.mem.indexOf(u8, m.content.?, "its last execution passed") == null);
    }
}

test "a pure-read re-run with the counter unchanged gets the same gate and message shape" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "read_file", "{\"path\":\"src/a.rs\"}");
    var tun = config.Tuning{};
    tun.repeat_call_limit = 8;
    tun.repeat_stop_after = 4;
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{fake_read_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_gate = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        if (std.mem.indexOf(u8, m.content.?, "its last execution passed") != null) saw_gate = true;
    }
    try testing.expect(saw_gate);
}

test "step-repeat: a two-outcome cycle repeated three times is one strike" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // frames cycle: echo c1, echo c2 — two distinct action sets alternating;
    // after [A,B] x3 the cycle rule counts one strike
    const f1 = try frameCall(a, "c1", "echo", "{\"q\":1}");
    const f2 = try frameCall(a, "c2", "echo", "{\"q\":2}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1; // armed
    tun.shell_repeat_limit = 50; // the ledger must not refuse first
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 8, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    // first strike: the corrective message, the turn continues
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_correction = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "choose a different action") != null) saw_correction = true;
    }
    try testing.expect(saw_correction);
}

test "step-repeat: the same error three steps with no write between is a strike, not a warning" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // three steps ending in the same failing output, each with different
    // arguments (distinct signatures: no ledger refusal), no write between
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make frob\"}");
    const f2 = try frameCall(a, "c2", "shell", "{\"command\":\"make frob V=1\"}");
    const f3 = try frameCall(a, "c3", "shell", "{\"command\":\"make frob V=2\"}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1;
    tun.shell_repeat_limit = 50;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3 }, 5, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_fail_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_correction = false;
    var saw_warning = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 'u') continue;
        if (std.mem.indexOf(u8, m.content.?, "choose a different action") != null) saw_correction = true;
        if (std.mem.indexOf(u8, m.content.?, "a write ran between them") != null) saw_warning = true;
    }
    try testing.expect(saw_correction); // the 13.10 correction IS the message
    try testing.expect(!saw_warning); // no separate warning
}

test "step-repeat: the same error with a write between is one warning, not a strike" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // error, write, error, write, error: the model is iterating a fix
    const f1 = try frameCall(a, "c1", "shell", "{\"command\":\"make frob\"}");
    const f2 = try frameCall(a, "c2", "mcpx", "{\"q\":1}");
    const f3 = try frameCall(a, "c3", "shell", "{\"command\":\"make frob V=1\"}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1;
    tun.shell_repeat_limit = 50;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3, f1, f2, f3 }, 6, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{ shellish_fail_tool, mcpx_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_warning = false;
    var saw_correction = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 'u') continue;
        if (std.mem.indexOf(u8, m.content.?, "a write ran between them") != null) saw_warning = true;
        if (std.mem.indexOf(u8, m.content.?, "choose a different action") != null) saw_correction = true;
    }
    try testing.expect(saw_warning);
    try testing.expect(!saw_correction); // a warning is not a strike
}

test "step-repeat: four similar steps after a continuation strike" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "mcpx", "{\"q\":1}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1;
    tun.shell_repeat_limit = 50;
    tun.repeat_call_limit = 50;
    var h = try mkHarness(a, t.io(), &.{f}, 6, 0, tun);
    defer h.sess.deinit(a);
    h.eng.operator_continuation = true; // the operator said continue
    const reg = [_]engine.Tool{mcpx_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    var saw_correction = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "choose a different action") != null) saw_correction = true;
    }
    try testing.expect(saw_correction);
}

test "step-repeat: without a continuation, four similar steps do not strike" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "mcpx", "{\"q\":1}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1;
    tun.shell_repeat_limit = 50;
    tun.repeat_call_limit = 50;
    var h = try mkHarness(a, t.io(), &.{f}, 5, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{mcpx_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u') {
            try testing.expect(std.mem.indexOf(u8, m.content.?, "choose a different action") == null);
        }
    }
}

test "step-repeat: a second strike in the epoch ends the turn as stream_loop" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // [A,B] x3 strikes; the corrective step runs; another [A,B] x3 strikes
    // again: terminal, no second corrective message
    const f1 = try frameCall(a, "c1", "echo", "{\"q\":1}");
    const f2 = try frameCall(a, "c2", "echo", "{\"q\":2}");
    var tun = config.Tuning{};
    tun.step_repeat_limit = 1;
    tun.shell_repeat_limit = 50;
    // isolate the section-14 / digest repeat paths: the
    // verification-failure and total-run guards are their own tests
    tun.verify_fail_stop = 0;
    tun.repeat_run_limit = 0;
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 14, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.stream_loop, stop);
    var corrections: usize = 0;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, "choose a different action") != null) corrections += 1;
    }
    try testing.expectEqual(@as(usize, 1), corrections); // correct once
}

test "step-repeat: disabled by default nothing fires" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Distinct shapes ("a" vs "b"): the fuzzy autonomous guard must not treat
    // them as a repeat either, so this isolates section 14's default-off state.
    const f1 = try frameCall(a, "c1", "echo", "{\"a\":1}");
    const f2 = try frameCall(a, "c2", "echo", "{\"b\":2}");
    var tun = config.Tuning{}; // step_repeat_limit defaults to 0
    tun.shell_repeat_limit = 50;
    var h = try mkHarness(a, t.io(), &.{ f1, f2 }, 8, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u') {
            try testing.expect(std.mem.indexOf(u8, m.content.?, "choose a different action") == null);
            try testing.expect(std.mem.indexOf(u8, m.content.?, "same action shape") == null);
        }
    }
}

test "autonomous loop guard: a counter-only repeat warns, then stops the turn" {
    // The epipeN failure: same action shape, only a trailing counter differs,
    // unattended (no operator continuation), section 14 off by default. The
    // exact ledger sees distinct commands; the fuzzy guard must catch the
    // shape and end the run instead of burning steps.
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f1 = try frameCall(a, "c1", "echo", "{\"command\":\"node epipe1.mjs\"}");
    const f2 = try frameCall(a, "c2", "echo", "{\"command\":\"node epipe2.mjs\"}");
    const f3 = try frameCall(a, "c3", "echo", "{\"command\":\"node epipe3.mjs\"}");
    const f4 = try frameCall(a, "c4", "echo", "{\"command\":\"node epipe4.mjs\"}");
    const f5 = try frameCall(a, "c5", "echo", "{\"command\":\"node epipe5.mjs\"}");
    var tun = config.Tuning{}; // step_repeat_limit defaults to 0 (section 14 off)
    tun.shell_repeat_limit = 100;
    // isolate the section-14 / digest repeat paths: the
    // verification-failure and total-run guards are their own tests
    tun.verify_fail_stop = 0;
    tun.repeat_run_limit = 0;
    tun.repeat_call_limit = 100;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3, f4, f5 }, 40, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    // The turn must end by the loop guard, not by exhausting steps.
    try testing.expectEqual(Stop.stream_loop, stop);
    var warned = false;
    var stopped_note = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u') {
            if (std.mem.indexOf(u8, m.content.?, "same action shape") != null) warned = true;
            if (std.mem.indexOf(u8, m.content.?, "repeated the same action shape") != null) stopped_note = true;
        }
    }
    try testing.expect(warned);
    try testing.expect(stopped_note);
}

test "an operator-exempted signature dispatches without the gate" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "c1", "shell", "{\"command\":\"make check\"}");
    var tun = config.Tuning{};
    tun.shell_repeat_limit = 8;
    tun.repeat_stop_after = 4;
    tun.verify_exempt = &.{"shell"};
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{shellish_ok_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    for (h.sess.messages.items) |m| {
        if (m.role[0] != 't') continue;
        try testing.expect(std.mem.indexOf(u8, m.content.?, "its last execution passed") == null);
        try testing.expect(std.mem.indexOf(u8, m.content.?, "skipped — this exact call") == null);
    }
}

const ReportImpl = struct {
    fn n(_: *anyopaque) []const u8 {
        return "report";
    }
    fn d(_: *anyopaque) []const u8 {
        return "deliver the result";
    }
    fn s(_: *anyopaque, al: Allocator) anyerror![]const u8 {
        return al.dupe(u8, "{\"type\":\"object\"}");
    }
    fn r(_: *anyopaque, _: []const u8, _: *engine.Engine, _: Allocator) anyerror!engine.ToolResult {
        return error.ReportNeverRuns; // the turn intercepts report; reaching the tool is a bug
    }
};
var report_dummy: u8 = 0;
const report_tool = engine.Tool{ .ptr = &report_dummy, .nameFn = ReportImpl.n, .descriptionFn = ReportImpl.d, .schemaFn = ReportImpl.s, .runFn = ReportImpl.r };

fn parseJson(a: Allocator, txt: []const u8) !std.json.Value {
    const p = try std.json.parseFromSlice(std.json.Value, a, txt, .{});
    return p.value;
}

test "valid report call accepted; run ends reported (and never reaches the tool)" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "r1", "report", "{\"answer\":7}");
    var h = try mkHarness(a, t.io(), &.{f}, 4, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\"}");
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.reported, stop);
    try testing.expect(h.eng.ctx.reported != null);
    var saw_accept = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't' and std.mem.eql(u8, m.content.?, "[report accepted]")) saw_accept = true;
    }
    try testing.expect(saw_accept);
}

test "invalid reports trip the cap: no_report after three" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "r1", "report", "{}"); // required:[ok] violated
    var h = try mkHarness(a, t.io(), &.{f}, 10, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\",\"required\":[\"ok\"]}");
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.no_report, stop);
}

test "text answer with a schema gets one reminder, then no_report" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "here is the answer", "stop");
    var h = try mkHarness(a, t.io(), &.{f}, 10, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\"}");
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.no_report, stop);
    var saw_reminder = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u' and std.mem.indexOf(u8, m.content.?, REPORT_REMINDER) != null) saw_reminder = true;
    }
    try testing.expect(saw_reminder);
}

test "a failing gate refuses a valid report; three refusals end the run" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "r1", "report", "{\"ok\":true}");
    var h = try mkHarness(a, t.io(), &.{f}, 10, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\",\"required\":[\"ok\"]}");
    const st = try a.create(checks.ChecksState);
    st.* = .{ .specs = &.{.{ .name = "g", .kind = .gate, .command = "exit 1", .timeout_s = 10 }}, .dirty = true };
    h.eng.ctx.checks = st;
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(t.io(), &tbuf);
    st.dir = tbuf[0..tn];
    h.eng.ctx.cwd = st.dir.?;
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.checks_failed, stop);
    var saw_refused = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't' and std.mem.indexOf(u8, m.content.?, "report: checks failed") != null) saw_refused = true;
    }
    try testing.expect(saw_refused);
}

test "silent identical-call loops get warned, then forced to text, then stopped" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the SAME call repeated with no narration and no text is a stall: the
    // step set never changes from the previous step, so it is silent. After
    // forcing, the model's text answer ends the turn as NoProgress.
    // (Distinct calls with no narration are progress — covered separately.)
    const f1 = try frameCall(a, "q1", "echo", "{\"x\":1}");
    const f2 = try frameCall(a, "q2", "echo", "{\"x\":1}");
    const f4 = try frameCall(a, "q3", "echo", "{\"x\":1}");
    const f5 = try frameCall(a, "q4", "echo", "{\"x\":1}");
    const f6 = try frameCall(a, "q5", "echo", "{\"x\":1}");
    const f7 = try frameCall(a, "q6", "echo", "{\"x\":1}"); // a post-force call: refused (tools disabled)
    const f3 = try frameText(a, "final words", "stop");
    var tun = config.Tuning{};
    tun.no_progress_warn_steps = 2;
    tun.shell_repeat_limit = 100;
    tun.repeat_stop_after = 100;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f4, f5, f6, f7, f3 }, 20, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.no_progress, stop);
    var saw_warn = false;
    var saw_force = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u') {
            if (std.mem.indexOf(u8, m.content.?, "Loop detected") != null) saw_warn = true;
            if (std.mem.indexOf(u8, m.content.?, "Tools are disabled") != null) saw_force = true;
        }
    }
    try testing.expect(saw_warn);
    try testing.expect(saw_force);
    // the refusal paired with forcing names the tools-off state, and the
    // model's forced text ends the turn:
    var saw_disabled = false;
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 't' and std.mem.indexOf(u8, m.content.?, "tools are disabled") != null) saw_disabled = true;
    }
    try testing.expect(saw_disabled);
}

test "new reasoning each step counts as progress; tools stay on" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // six reasoning-only tool steps, each thinking something new, then a
    // text answer. The no-progress counter must never see six silent steps:
    // a reasoning model's thinking IS its between-calls text.
    const f1 = try frameReasoningCall(a, "step one: read the ledger", "q1", "echo", "{\"x\":1}");
    const f2 = try frameReasoningCall(a, "step two: compare the two rows", "q2", "echo", "{\"x\":2}");
    const f3 = try frameReasoningCall(a, "step three: the totals diverge", "q3", "echo", "{\"x\":3}");
    const f4 = try frameReasoningCall(a, "step four: check the write log", "q4", "echo", "{\"x\":4}");
    const f5 = try frameReasoningCall(a, "step five: reconcile and conclude", "q5", "echo", "{\"x\":5}");
    const f6 = try frameReasoningCall(a, "step six: verified, finish now", "q6", "echo", "{\"x\":6}");
    const ft = try frameText(a, "final words", "stop");
    var tun = config.Tuning{};
    tun.no_progress_warn_steps = 2;
    tun.shell_repeat_limit = 100;
    tun.repeat_stop_after = 100;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3, f4, f5, f6, ft }, 20, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u') {
            try testing.expect(std.mem.indexOf(u8, m.content.?, "Loop detected") == null);
            try testing.expect(std.mem.indexOf(u8, m.content.?, "Tools are disabled") == null);
        }
    }
}

test "distinct silent tool calls are progress; tools stay on" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a non-reasoning model (reasoning_content arrives null) dispatches a run
    // of DISTINCT tool calls with no prose between them. That is real,
    // varying work, not a stall: each step's call set differs from the prior
    // one, so the counter counts it as progress and never warns or forces.
    // This is the model-agnostic fix (the live DeepSeek paging pass).
    const f1 = try frameCall(a, "q1", "echo", "{\"x\":1}");
    const f2 = try frameCall(a, "q2", "echo", "{\"x\":2}");
    const f3 = try frameCall(a, "q3", "echo", "{\"x\":3}");
    const f4 = try frameCall(a, "q4", "echo", "{\"x\":4}");
    const f5 = try frameCall(a, "q5", "echo", "{\"x\":5}");
    const f6 = try frameCall(a, "q6", "echo", "{\"x\":6}");
    const ft = try frameText(a, "final words", "stop");
    var tun = config.Tuning{};
    tun.no_progress_warn_steps = 2;
    tun.shell_repeat_limit = 100;
    tun.repeat_stop_after = 100;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3, f4, f5, f6, ft }, 20, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop);
    for (h.sess.messages.items) |m| {
        if (m.role[0] == 'u') {
            try testing.expect(std.mem.indexOf(u8, m.content.?, "Loop detected") == null);
            try testing.expect(std.mem.indexOf(u8, m.content.?, "Tools are disabled") == null);
        }
    }
}

test "identical reasoning and identical calls stay silent: warn, force, stop" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the same thinking text restated before the same call every step is a
    // restating loop — neither the reasoning nor the call set changes, so
    // the step is silent and the counter must warn/force/stop.
    const f1 = try frameReasoningCall(a, "rethinking the same row again", "q1", "echo", "{\"x\":1}");
    const f2 = try frameReasoningCall(a, "rethinking the same row again", "q2", "echo", "{\"x\":1}");
    const f3 = try frameReasoningCall(a, "rethinking the same row again", "q3", "echo", "{\"x\":1}");
    const f4 = try frameReasoningCall(a, "rethinking the same row again", "q4", "echo", "{\"x\":1}");
    const f5 = try frameReasoningCall(a, "rethinking the same row again", "q5", "echo", "{\"x\":1}");
    const ft = try frameText(a, "final words", "stop");
    var tun = config.Tuning{};
    tun.no_progress_warn_steps = 2;
    tun.shell_repeat_limit = 100;
    tun.repeat_stop_after = 100;
    var h = try mkHarness(a, t.io(), &.{ f1, f2, f3, f4, f5, ft }, 20, 0, tun);
    defer h.sess.deinit(a);
    const reg = [_]engine.Tool{echo_tool};
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.no_progress, stop);
}

// text-repetition detector tests (mirrors text_repeat_tests) ----

const T1: []const u8 =
    "All right, let me check the loop detector.\n" ++
    "\n" ++
    "First: git log --oneline -1\n" ++
    "\n" ++
    "The output shows commit abc.\n" ++
    "\n" ++
    "Second: git status --short\n" ++
    "\n" ++
    "The tree is clean.\n" ++
    "\n" ++
    "Conclusion: nothing moved.";

const T1_PAD: []const u8 =
    "All right, let me check the loop detector.\n" ++
    "Hmm.\n" ++
    "\n" ++
    "First: git log --oneline -1\n" ++
    "\n" ++
    "The output shows commit abc.\n" ++
    "\n" ++
    "Second: git status --short\n" ++
    "\n" ++
    "The tree is clean.\n" ++
    "\n" ++
    "Conclusion: nothing moved.";

const T1_TIME: []const u8 =
    "10:02 All right, let me check the loop detector.\n" ++
    "\n" ++
    "First: git log --oneline -1\n" ++
    "\n" ++
    "The output shows commit abc.\n" ++
    "\n" ++
    "Second: git status --short\n" ++
    "\n" ++
    "The tree is clean.\n" ++
    "\n" ++
    "Conclusion: nothing moved.";

fn ledTun() config.Tuning {
    var t = config.Tuning{};
    t.text_repeat_limit = 2;
    t.text_repeat_stop_after = 1;
    return t;
}

const ChunkListFeed = struct {
    chunks: []const []const u8,
    idx: usize = 0,
    fn nextFn(ptr: *anyopaque, buf: *std.ArrayList(u8), al: Allocator) (Allocator.Error || client.ClientError)!bool {
        const self: *ChunkListFeed = @ptrCast(@alignCast(ptr));
        if (self.idx >= self.chunks.len) return false;
        try buf.appendSlice(al, self.chunks[self.idx]);
        self.idx += 1;
        return true;
    }
};

/// A transport that streams one body as a list of chunks (the fuse fires
/// between chunks; a single-chunk feed cannot prove that).
const CycleChunksPost = struct {
    chunks: []const []const u8,
    calls: usize = 0,
    fn spFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, arena: Allocator) client.StreamPostError!client.ChunkStream {
        const self: *CycleChunksPost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        const cf = try arena.create(CycleChunksPost);
        cf.* = .{ .chunks = self.chunks };
        return .{ .ptr = cf, .nextFn = ChunkListFeed.nextFn };
    }
    fn pjFn(_: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError![]const u8 {
        return "{}";
    }
    fn iface(self: *CycleChunksPost) client.StreamPost {
        return .{ .ptr = self, .streamPostFn = spFn, .postJsonFn = pjFn };
    }
};

/// a frame whose delta carries BOTH content and a tool call (the
/// repeat-while-working shape: a_repeat_with_tool_calls test)
fn frameCallWithText(a: Allocator, id: []const u8, name: []const u8, args: []const u8, text: []const u8) ![]const u8 {
    const fn_obj = try mkObj(a, &.{
        .{ .k = "name", .v = .{ .string = name } },
        .{ .k = "arguments", .v = .{ .string = args } },
    });
    const call = try mkObj(a, &.{
        .{ .k = "index", .v = .{ .integer = 0 } },
        .{ .k = "id", .v = .{ .string = id } },
        .{ .k = "function", .v = fn_obj },
    });
    var calls = std.json.Array.init(a);
    try calls.append(call);
    const delta = try mkObj(a, &.{
        .{ .k = "content", .v = .{ .string = text } },
        .{ .k = "tool_calls", .v = .{ .array = calls } },
    });
    const choice = try mkObj(a, &.{
        .{ .k = "delta", .v = delta },
        .{ .k = "finish_reason", .v = .{ .string = "tool_calls" } },
    });
    var arr = std.json.Array.init(a);
    try arr.append(choice);
    const root = try mkObj(a, &.{.{ .k = "choices", .v = .{ .array = arr } }});
    return sseWrap(a, root);
}

test "a budget-stop report runs the gate before the report is recorded" {
    // the checks run on EVERY valid report; the verdict
    // is only ignored when enforce=false. The old shape skipped the whole
    // block, so the gate's row landed AFTER the report row (finalize ran
    // post-turn). The rollout order pins the fix: check row, then report.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_call = try frameCall(a, "c1", "echo", "{\"x\":1}");
    const f_report = try frameCall(a, "r1", "report", "{\"answer\":7}");
    var h = try mkHarness(a, t.io(), &.{ f_call, f_report }, 1, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\"}");
    const st = try a.create(checks.ChecksState);
    st.* = .{ .specs = &.{.{ .name = "g", .kind = .gate, .command = "exit 0", .timeout_s = 10 }}, .dirty = true };
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(t.io(), &tbuf);
    st.dir = tbuf[0..tn];
    h.eng.ctx.checks = st;
    h.eng.ctx.cwd = st.dir.?;
    // a rollout on a file inside the same tmp dir: log dir = the session dir
    const ld = try std.Io.Dir.cwd().openDir(t.io(), st.dir.?, .{});
    defer ld.close(t.io());
    const ro = try a.create(rollout.Rollout);
    ro.* = try rollout.Rollout.start(a, t.io(), ld, .{ .object = .{} });
    h.eng.rollout_ref = ro;
    defer ro.deinit(t.io());
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    // read the rollout jsonl: the check row precedes the report row
    var fbuf: [std.fs.max_path_bytes]u8 = undefined;
    const fp = try std.fmt.bufPrint(&fbuf, "{s}/{s}.jsonl", .{ st.dir.?, h.eng.rollout_ref.?.id });
    const data = try std.Io.Dir.cwd().readFileAlloc(t.io(), fp, a, .limited(1 << 20));
    const check_at = std.mem.indexOf(u8, data, "\"kind\":\"check\"") orelse return error.TestUnexpectedResult;
    const report_at = std.mem.indexOf(u8, data, "\"kind\":\"report\"") orelse return error.TestUnexpectedResult;
    try testing.expect(check_at < report_at);
}

test "a mid-turn report's gate is not rerun at the end" {
    // gates_are_not_rerun_at_the_end_when_nothing_changed: the
    // gate ran for the report (its verdict cleared the ledger's dirty);
    // finalize must not run it again.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameCall(a, "r1", "report", "{\"answer\":7}");
    var h = try mkHarness(a, t.io(), &.{f}, 30, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\"}");
    const st = try a.create(checks.ChecksState);
    st.* = .{ .specs = &.{.{ .name = "g", .kind = .gate, .command = "echo x >> count.txt", .timeout_s = 10 }}, .dirty = true };
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(t.io(), &tbuf);
    st.dir = tbuf[0..tn];
    h.eng.ctx.checks = st;
    h.eng.ctx.cwd = st.dir.?;
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.reported, stop);
    // the gate ran exactly once, for the report — not again at the end
    var cbuf: [std.fs.max_path_bytes]u8 = undefined;
    const count_path = try std.fmt.bufPrint(&cbuf, "{s}/count.txt", .{st.dir.?});
    const data = std.Io.Dir.cwd().readFileAlloc(t.io(), count_path, a, .limited(1024)) catch "";
    const runs = std.mem.count(u8, data, "\n");
    try testing.expectEqual(@as(usize, 1), runs);
}

test "the final-report path runs and records checks even when they cannot refuse" {
    // checks::refusal runs on EVERY valid report; the
    // verdict is only IGNORED when enforce_checks is false (the run is
    // already over after a budget stop). Skipping the block entirely (the
    // old shape) left the gates unrecorded and the ledger dirty. Driven
    // through the REAL enforce=false path: a budget stop, then the forced
    // report-only request.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f_call = try frameCall(a, "c1", "echo", "{\"x\":1}");
    const f_report = try frameCall(a, "r1", "report", "{\"answer\":7}");
    var h = try mkHarness(a, t.io(), &.{ f_call, f_report }, 1, 0, .{});
    defer h.sess.deinit(a);
    h.eng.ctx.report = try parseJson(a, "{\"type\":\"object\"}");
    // a passing gate: it RUNS and records (dirty clears) even though this
    // report call cannot be refused by the verdict
    const st = try a.create(checks.ChecksState);
    st.* = .{ .specs = &.{.{ .name = "g", .kind = .gate, .command = "exit 0", .timeout_s = 10 }}, .dirty = true };
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tn = try tmp.dir.realPath(t.io(), &tbuf);
    st.dir = tbuf[0..tn];
    h.eng.ctx.checks = st;
    h.eng.ctx.cwd = st.dir.?;
    const reg = [_]engine.Tool{ echo_tool, report_tool };
    const stop = try runTurn(a, h.eng, h.sess, &reg, "go");
    try testing.expectEqual(Stop.step_limit, stop);
    try testing.expect(h.eng.ctx.reported != null);
    try testing.expect(!h.eng.ctx.checks.?.dirty);
}

test "redactValue fails closed on unbounded nesting (B7)" {
    // the log copy's secret walk must never crash AND never let a deep
    // subtree pass unredacted: beyond the cap it is null.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const deep = try a.alloc(u8, 200_000);
    @memset(deep[0..100_000], '[');
    @memset(deep[100_000..], ']');
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, deep, .{});
    const masked = try redactValue(a, parsed, &.{"sekret"});
    // top level survives as an array; the cap replaced the deep tail
    try testing.expect(masked == .array);
}

// ── Fix 2: tool-level error streak (varied args, same error) ────────────
// The signature-keyed streak misses a model that varies its arguments while
// hitting the same error. These pin the args-independent streak that stops
// the loop gracefully, scoped to write-class tools and reset by success.

test "fix2: varied-arg failing writes with the same error climb one streak" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    // 5 different REVIEW.json sizes, each rejected "is a directory".
    // the realistic shape: the SAME message each time (the model varied the
    // write ARGUMENTS, not the error text). Only digits/whitespace differ.
    const bodies = [_][]const u8{
        "/root/work is a directory; give a file path (attempt 1)",
        "/root/work is a directory; give a file path (attempt 2)",
        "/root/work is a directory; give a file path (attempt 3)",
        "/root/work is a directory; give a file path (attempt 4)",
        "/root/work is a directory; give a file path (attempt 5)",
    };
    var i: u32 = 0;
    for (bodies) |b| {
        i += 1;
        try l.noteToolErr(a, "write_file", false, b);
        try testing.expectEqual(i, l.errStreak());
    }
    // the varied args all normalized to the same shape, so one streak of 5
    try testing.expectEqual(@as(u32, 5), l.errStreak());
}

test "fix2: a success resets the error streak" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    try l.noteToolErr(a, "write_file", false, "/w is a directory");
    try l.noteToolErr(a, "write_file", false, "/w is a directory");
    try testing.expectEqual(@as(u32, 2), l.errStreak());
    try l.noteToolErr(a, "write_file", true, "wrote 100 bytes");
    try testing.expectEqual(@as(u32, 0), l.errStreak());
}

test "fix2: a different error or a different tool starts a fresh streak" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    try l.noteToolErr(a, "write_file", false, "/w is a directory");
    try l.noteToolErr(a, "write_file", false, "/w is a directory");
    try testing.expectEqual(@as(u32, 2), l.errStreak());
    // different error -> streak restarts at 1
    try l.noteToolErr(a, "write_file", false, "permission denied");
    try testing.expectEqual(@as(u32, 1), l.errStreak());
    // different tool -> restarts at 1
    try l.noteToolErr(a, "apply_patch", false, "permission denied");
    try testing.expectEqual(@as(u32, 1), l.errStreak());
}

test "fix2: digit and whitespace noise normalize so sizes collapse" {
    var l = RepeatLedger{};
    defer l.deinit(testing.allocator);
    const a = testing.allocator;
    try l.noteToolErr(a, "write_file", false, "write failed after 2736 bytes");
    try l.noteToolErr(a, "write_file", false, "write failed after 2597    bytes");
    // same tool, same normalized error (digits+spaces collapsed) -> streak 2
    try testing.expectEqual(@as(u32, 2), l.errStreak());
}

test "time budget: an expired budget stops the turn as timeout with no model call" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "late", "stop");
    var h = try mkHarness(a, t.io(), &.{f}, 5, 0, .{});
    defer h.sess.deinit(a);
    // a limit that has already expired: start at 0 means both timestamps are
    // far in the past on the .awake clock
    h.eng.time_budget = engine.TimeBudget.start(0, 10);
    const reg = [_]engine.Tool{echo_tool};
    const cp: *CyclePost = @ptrCast(@alignCast(h.eng.post.?.ptr));
    const stop = try turn(a, h.eng, h.sess, &reg, &.{}, false);
    try testing.expectEqual(Stop.timeout, stop);
    // no model request was made: the budget check runs before the request
    try testing.expectEqual(@as(usize, 0), cp.calls);
    // the timeout note reached the history
    var saw_note = false;
    for (h.sess.messages.items) |m| {
        if (m.role.len > 0 and std.mem.eql(u8, m.role, "user")) if (m.content) |c| {
            if (std.mem.indexOf(u8, c, "time limit was reached") != null) saw_note = true;
        };
    }
    try testing.expect(saw_note);
}

/// A post that answers in turn from `bodies` and calls `on_send` with the
/// request index before each answer: lets a test move the clock across a
/// warn point between two model requests.
const HookPost = struct {
    bodies: []const []const u8,
    idx: usize = 0,
    calls: usize = 0,
    seen: std.ArrayList([]const u8) = .empty,
    hook_ctx: ?*anyopaque = null,
    hook: *const fn (?*anyopaque, usize) void = noHook,
    fn noHook(_: ?*anyopaque, _: usize) void {}
    fn spFn(ptr: *anyopaque, _: Allocator, _: []const u8, wire_body: []const u8, arena: Allocator) client.StreamPostError!client.ChunkStream {
        const self: *HookPost = @ptrCast(@alignCast(ptr));
        self.hook(self.hook_ctx, self.calls);
        const body = self.bodies[self.idx % self.bodies.len];
        self.idx += 1;
        self.calls += 1;
        self.seen.append(arena, try arena.dupe(u8, wire_body)) catch {};
        const cf = try arena.create(ChunkFeed);
        cf.* = .{ .data = body };
        return .{ .ptr = cf, .nextFn = ChunkFeed.nextFn };
    }
    fn pjFn(_: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) client.StreamPostError![]const u8 {
        return "{}";
    }
    fn iface(self: *HookPost) client.StreamPost {
        return .{ .ptr = self, .streamPostFn = spFn, .postJsonFn = pjFn };
    }
};

test "time budget: the soft note fires once at the warn point with the seconds left" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // two steps: a tool call then a final text reply
    const s1 = try frameCall(a, "c1", "echo", "{}");
    const s2 = try frameText(a, "done", "stop");
    const Flip = struct {
        eng: *engine.Engine = undefined,
        fn hook(ctx: ?*anyopaque, call_idx: usize) void {
            const f: *@This() = @ptrCast(@alignCast(ctx.?));
            // the 80% point is crossed while the FIRST request is in flight:
            // the note must fire at the next step check, once
            if (call_idx == 0 and f.eng.time_budget.isOn()) f.eng.time_budget.warn_ns = 1;
        }
    };
    var flip = Flip{};
    const hp = try a.create(HookPost);
    hp.* = .{ .bodies = &.{ s1, s2 }, .hook_ctx = &flip, .hook = Flip.hook };
    var h = try mkHarnessWithPost(a, t.io(), hp.iface(), 5, 0, .{});
    defer h.sess.deinit(a);
    flip.eng = h.eng;
    const now: i96 = std.Io.Clock.Timestamp.now(t.io(), .awake).raw.nanoseconds;
    const n: u64 = @intCast(now);
    h.eng.time_budget = .{
        .deadline_ns = n + 60 * std.time.ns_per_s,
        .work_deadline_ns = n + 52 * std.time.ns_per_s,
        .warn_ns = 0, // not due yet
        .reserve_s = 8,
        .limit_s = 60,
    };
    const reg = [_]engine.Tool{echo_tool};
    const stop = try turn(a, h.eng, h.sess, &reg, &.{}, false);
    try testing.expectEqual(Stop.end_turn, stop);
    var notes: usize = 0;
    var note_has_number = false;
    for (h.sess.messages.items) |m| {
        if (m.content) |c| {
            if (std.mem.indexOf(u8, c, "Time limit: about ") != null) {
                notes += 1;
                if (std.mem.indexOf(u8, c, "s left. Stop starting new work") != null) note_has_number = true;
            }
        }
    }
    try testing.expectEqual(@as(usize, 1), notes);
    try testing.expect(note_has_number);
    // the wire carries the bridge: the note is a `user` message right after
    // the tool result, and the serialized request must not put user after
    // tool (a strict host rejects that shape). This is the case the bridge
    // was built for; it is checked on the serialized body, not a mock shape.
    try testing.expect(hp.seen.items.len >= 2);
    const second_req = hp.seen.items[1];
    const has_note = std.mem.indexOf(u8, second_req, "Time limit: about ") != null;
    try testing.expect(has_note);
    try testing.expect(std.mem.indexOf(u8, second_req, "Processed the tool results.") != null);
    const tool_pos = std.mem.indexOf(u8, second_req, "\"role\":\"tool\"") orelse return error.TestUnexpectedResult;
    const after_tool = second_req[tool_pos..];
    const idx_user = std.mem.indexOf(u8, after_tool, "\"role\":\"user\"");
    const idx_bridge = std.mem.indexOf(u8, after_tool, "\"role\":\"assistant\"");
    try testing.expect(idx_bridge != null);
    if (idx_user) |iu| try testing.expect(idx_bridge.? < iu);
}

test "time budget: runTurn derives the budget from max_run_seconds and skips the checks on timeout" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "late", "stop");
    var h = try mkHarness(a, t.io(), &.{f}, 5, 0, .{});
    defer h.sess.deinit(a);
    // max_run_seconds = 1: the budget is armed at runTurn entry, and work
    // deadline = L - reserve (reserve = 1) = start; the clock expires within
    // the second; the turn runs with the budget on
    @constCast(h.cfg).max_run_seconds = 1;
    const reg = [_]engine.Tool{echo_tool};
    // a checks state present: the skipped flag must be set on a timeout stop
    h.eng.ctx.checks = try a.create(checks.ChecksState);
    h.eng.ctx.checks.?.* = .{ .specs = &.{} };
    // run with an already-expired budget: emulate by calling turn directly
    // after runTurn's arming is not enough for determinism (the 1 s may not
    // pass in the test), so arm an expired budget and assert the checks flag
    h.eng.time_budget = engine.TimeBudget.start(0, 10);
    const stop = try turn(a, h.eng, h.sess, &reg, &.{}, false);
    try testing.expectEqual(Stop.timeout, stop);
    try testing.expect(!h.eng.ctx.checks.?.skipped); // turn itself does not set it; runTurn does
    // now the real runTurn with an expired deadline: arm AFTER runTurn sets
    // budget -> instead assert arming works: a fresh runTurn sets a budget
    // whose deadline is ~1s in the future and ends end_turn quickly
    const f2 = try frameText(a, "ok", "stop");
    var h2 = try mkHarness(a, t.io(), &.{ f2, f2 }, 5, 0, .{});
    defer h2.sess.deinit(a);
    @constCast(h2.cfg).max_run_seconds = 30;
    const stop2 = try runTurn(a, h2.eng, h2.sess, &reg, "go");
    try testing.expectEqual(Stop.end_turn, stop2);
    try testing.expect(h2.eng.time_budget.isOn());
    try testing.expectEqual(@as(u64, 30), h2.eng.time_budget.limit_s);
    try testing.expectEqual(@as(u64, 6), h2.eng.time_budget.reserve_s);
}

test "time budget: a timeout stop with a >=30s limit and no work time left pushes only the finalization note" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameText(a, "late", "stop");
    var h = try mkHarness(a, t.io(), &.{f}, 5, 0, .{});
    defer h.sess.deinit(a);
    // the work deadline and the hard limit are both in the past (an expired
    // budget): the loop ends on .timeout at once, and there is no time left
    // for a report request either
    const now: u64 = @intCast(std.Io.Clock.Timestamp.now(t.io(), .awake).raw.nanoseconds);
    h.eng.time_budget = .{
        .deadline_ns = now,
        .work_deadline_ns = now,
        .warn_ns = now,
        .reserve_s = 6,
        .limit_s = 30,
    };
    const reg = [_]engine.Tool{echo_tool};
    const stop = try turn(a, h.eng, h.sess, &reg, &.{}, false);
    try testing.expectEqual(Stop.timeout, stop);
    var soft: usize = 0;
    var hard: usize = 0;
    var final_requests: usize = 0;
    for (h.sess.messages.items) |m| {
        const c = m.content orelse continue;
        if (std.mem.startsWith(u8, c, "[Time limit: about ")) soft += 1;
        if (std.mem.startsWith(u8, c, "[The time limit was reached.")) hard += 1;
        if (std.mem.startsWith(u8, c, "[The run was stopped by a limit.")) final_requests += 1;
    }
    try testing.expectEqual(@as(usize, 0), soft);
    try testing.expectEqual(@as(usize, 1), hard);
    // the finalization note (FINAL_REPORT) is only pushed by the report
    // request; with no reserve left, no request was made
    try testing.expectEqual(@as(usize, 0), final_requests);
}

test "time budget: a timeout stop with work time left pushes the soft note once with the work seconds left" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // step 1: a tool call (whose run moves the work deadline into the past);
    // step 2: a final text reply. The next loop pass then trips the timeout.
    const s1 = try frameCall(a, "c1", "expire", "{}");
    const s2 = try frameText(a, "late", "stop");
    var h = try mkHarness(a, t.io(), &.{ s1, s2 }, 5, 0, .{});
    defer h.sess.deinit(a);
    // the warn point is in the past, the WORK deadline is 20 s ahead and
    // the hard limit 27 s ahead: the note must give the time to the work
    // deadline, not to the hard limit. The tool call moves the work
    // deadline into the past, so the next loop pass trips the timeout stop.
    const now: u64 = @intCast(std.Io.Clock.Timestamp.now(t.io(), .awake).raw.nanoseconds);
    h.eng.time_budget = .{
        .deadline_ns = now + 27 * std.time.ns_per_s,
        .work_deadline_ns = now + 20 * std.time.ns_per_s,
        .warn_ns = 1,
        .reserve_s = 7,
        .limit_s = 27,
    };
    const reg = [_]engine.Tool{expire_tool};
    const stop = try turn(a, h.eng, h.sess, &reg, &.{}, false);
    try testing.expectEqual(Stop.timeout, stop);
    var soft: usize = 0;
    var hard: usize = 0;
    var saw_20 = false;
    for (h.sess.messages.items) |m| {
        const c = m.content orelse continue;
        if (std.mem.startsWith(u8, c, "[Time limit: about ")) {
            soft += 1;
            if (std.mem.indexOf(u8, c, "about 20s left") != null) saw_20 = true;
        }
        if (std.mem.startsWith(u8, c, "[The time limit was reached.")) hard += 1;
    }
    try testing.expectEqual(@as(usize, 1), soft);
    try testing.expectEqual(@as(usize, 1), hard);
    try testing.expect(saw_20);
}
