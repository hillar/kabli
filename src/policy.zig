//! blurb: Command and tool gating rules; the policy engine.
//! policy.zig — Rule/ToolRule/PolicyCfg,
//! Decision, ToolDeny/CmdDeny, ToolVerdict/CmdVerdict, SegVerdict, the
//! Policy core (grants, gates), protected paths, the symlink trap,
//! norm_lex/resolve_physical, the glob subset, the segment splitter, the
//! redirect classifier, and the substitution detector.

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config.zig");

const Allocator = std.mem.Allocator;
const PathBuf = std.ArrayList(u8);
const PathView = []const u8;

/// Owned path buffer: growable byte slice (UTF-8 paths).
pub const Path = PathBuf;

fn pathFromSlice(a: Allocator, s: PathView) Allocator.Error!PathBuf {
    var p: PathBuf = .empty;
    try p.appendSlice(a, s);
    return p;
}

fn pathEql(a: PathView, b: PathView) bool {
    return std.mem.eql(u8, a, b);
}

/// payload-less error union cannot carry the tool name; the exact
/// message is parked here for main's --how-to reporter (RenderFailed only)
pub var last_howto_render_err: []const u8 = "";

/// The process io handle, set once by main at startup (the gate
/// stats paths for the symlink trap; Policy cannot hold it because
/// config loads it before Threaded exists).
pub var proc_io: std.Io = if (@import("builtin").is_test) std.testing.io else undefined;

fn pathClone(a: Allocator, p: PathView) Allocator.Error!PathBuf {
    return pathFromSlice(a, p);
}

// config structs ------------------------------------------------------

/// One rule: a pattern list plus a decision.
pub const Rule = struct {
    pattern: []const []const u8 = &.{},
    decision: []const u8 = "",
};

/// One tool rule: tool, optional path pattern, decision.
pub const ToolRule = struct {
    tool: []const u8 = "",
    path: ?[]const u8 = null,
    decision: []const u8 = "",
};
/// Policy config: rules + tool_rules (zero-value init).
pub const PolicyCfg = struct {
    rules: []const Rule = &.{},
    tool_rules: []const ToolRule = &.{},
};

/// Decisions: allow, ask, deny.
pub const Decision = enum(u8) {
    allow,
    ask,
    deny,
};

/// Why a file-tool call was denied. Every deny site
/// names itself; `Decision` stays a 3-variant enum, the reason travels beside
/// it, never inside it. Owned strings are arena/allocator-owned; paths are
/// borrowed views into caller-owned text (verdicts are consumed immediately).
pub const ToolDeny = union(enum) {
    /// VCS internals or the kabli home dir: never writable by file tools
    protected_path: PathView,
    /// the api_key_file: never readable by file tools (the key kabli read)
    key_file: PathView,
    /// lexical spelling disagrees with the on-disk form; both spellings kept
    /// so the message can name the fix
    symlink_trap: struct { given: PathView, on_disk: PathView },
    /// round-5: an allocation failed while resolving or matching the path
    /// — the gate refuses rather than guess. The payload
    /// is a static description, never owned bytes.
    oom_deny: []const u8,
    /// the path could not be resolved because a directory on the way is not
    /// readable/searchable by the run's user (EACCES). The gate fails closed
    /// and says so; this is NOT an allocation failure.
    permission_denied: PathView,
    /// an explicit `decision = "deny"` tool_rule matched
    rule_deny: struct { tool: []const u8, path: ?[]const u8 },
    /// exec fail-closed: no rule matched and the opt-in is absent
    unmatched_in_exec: PathView,
    /// repeat guard: this exact call already ran this many times this turn
    /// with the same result — not a policy decision. The refusal names the
    /// call by its masked arguments and splits the remedy by whether the
    /// recorded outputs passed and whether a write-capable call ran between.
    repeat_loop: struct {
        tool: []const u8,
        count: u32,
        /// whether the tool's own pass flag said the repeated outputs passed
        ok: bool = false,
        /// whether one write-capable call ran between the executions
        wrote_between: bool = false,
        /// false when the executions bound fired instead: the outputs
        /// never repeated, so the message must not claim "same digest"
        same_digest: bool = true,
        /// the masked argument text, already boundary-truncated by the caller
        args: ?[]const u8 = null,
        /// true when this is the FAILURE-STREAK stop, not a digest repeat:
        /// the command keeps FAILING across writes (its output text varies,
        /// so the digest guard missed it) and the model keeps re-running it.
        /// The message then states the failure count and that the work is
        /// NOT verified, and names the one remedy (change approach).
        failed_loop: bool = false,
    },
};

pub const ToolVerdict = struct {
    decision: Decision,
    /// non-null exactly when `decision` is `.deny`
    reason: ?ToolDeny = null,

    pub fn ok(d: Decision) ToolVerdict {
        return .{ .decision = d, .reason = null };
    }
    pub fn deny(r: ToolDeny) ToolVerdict {
        return .{ .decision = .deny, .reason = r };
    }
};

/// Why a command was denied. Same doctrine as ToolDeny:
/// a redirect-to-file deny is not a rule deny and no flag lifts it.
pub const CmdDeny = union(enum) {
    /// an explicit `decision = "deny"` rule matched this segment
    rule_deny: struct { pattern: []const u8 },
    /// an allow-matched segment writes through the shell; exec denies it
    /// outright (yolo-immune — a matched deny, not an unmatched default)
    redirect_to_file: struct { seg: []const u8 },
    /// no rule matched; `subst` marks a segment hidden behind `$()` or
    /// backticks, which never rule-match and read as a separate mistake
    unmatched: struct { seg: []const u8, subst: bool },
};

pub const CmdVerdict = struct {
    decision: Decision,
    /// non-null exactly when `decision` is `.deny`
    reason: ?CmdDeny = null,

    pub fn ok(d: Decision) CmdVerdict {
        return .{ .decision = d, .reason = null };
    }
    pub fn deny(r: CmdDeny) CmdVerdict {
        return .{ .decision = .deny, .reason = r };
    }
};

/// The deny reason owns bytes allocated with the policy's allocator
/// (joinPattern's buffer, duped segments); the consumer releases them after
/// the message is built. The bytes move into the message; the sync
/// port owns them until the consumer is done.
pub fn freeCmdDeny(self: *const Policy, r: ?CmdDeny) void {
    const d = r orelse return;
    switch (d) {
        .rule_deny => |x| self.a.free(x.pattern),
        .redirect_to_file => |x| self.a.free(x.seg),
        .unmatched => |x| self.a.free(x.seg),
    }
}

/// Same for the file-tool deny: the symlink trap dupes both spellings.
pub fn freeToolDeny(self: *const Policy, r: ?ToolDeny) void {
    const d = r orelse return;
    switch (d) {
        .symlink_trap => |t| {
            self.a.free(t.given);
            self.a.free(t.on_disk);
        },
        .permission_denied => |p| self.a.free(p),
        else => {},
    }
}

/// Per-segment verdict inside decide: `.ask_rule` means an operator ask rule
/// matched (a human must approve in repl/acp; exec+yolo allows it unattended),
/// `.ask_redirect` means a matched allow carries a file redirect outside exec
/// (a question that open mode lifts; exec denies it unless open), `.unmatched`
/// means no rule matched at all (falls through to the exec/yolo context
/// default). The variants carry the deny reason so decide_verdict can report
/// which segment actually stopped it.
const SegVerdict = union(enum) {
    allow,
    ask_rule,
    ask_redirect,
    deny: CmdDeny,
    unmatched: struct { seg: []const u8, subst: bool },
};
// Policy ---------------------------------------------------------------

/// The policy core. Grants are owned by the allocator passed to init/deinit;
/// config slices are borrowed from the caller.
pub const Policy = struct {
    cfg: PolicyCfg,
    yolo: bool,
    /// true = unattended exec mode: fail closed on rule-less commands
    exec: bool = false,
    /// opt-in (only effective combined with yolo AND exec) to let
    /// rule-less commands through in exec mode
    exec_allow_unmatched: bool = false,
    /// shell gate mode: true = open (unmatched, redirect-to-file and command
    /// substitution are allowed; explicit deny rules, the key-file check, the
    /// file-tool gate and MCP stay binding). Set once at startup; never
    /// raised at runtime and never consulted by decideVerdictData (MCP).
    shell_open: bool = false,
    /// "Allow for session" grants, in TWO key spaces that never mix.
    /// A shell grant is keyed by the exact command string the human saw and
    /// approved. A file-tool grant is keyed by a `tool\x1fpaths` pair, NOT by
    /// the display label: labels are model-visible prose and two different
    /// calls can render the same one, so keying on them let a single approval
    /// stand in for every later call that rendered the same text — and
    /// skipped the symlink trap and protected-path check on the way in.
    session_shell: std.ArrayList([]u8) = .empty,
    session_tools: std.ArrayList([]u8) = .empty,
    /// $HOME/.kabli: the agent's own config/sessions/history must never be
    /// edited by its own write tools (protected path). Set at init from
    /// config.kabliHome [src: config.zig] — sets it
    /// unconditionally in Policy::new; tests may point it at a borrowed
    /// spelling through setKabliHomeBorrowed.
    kabli_home: ?PathView = null,
    /// true while kabli_home is an owned config.kabliHome allocation
    kabli_home_owned: bool = true,
    /// The session log directory, when it is not under the kabli home: file
    /// tools may never write the audit trail. (The shell still can.)
    session_dir: ?PathView = null,
    /// The api_key_file, absolute. File tools may never READ it and the shell
    /// gate denies a segment whose argument names it — so the agent cannot
    /// retrieve the key kabli itself read. The path compare is canonical (see
    /// canonForCompare), so a spelling alias cannot bypass it. Best effort on
    /// shell arguments (lexical only): an encoded or obfuscated command still
    /// reads the file. The real boundary is a separate uid or a broker.
    key_path: ?PathView = null,
    /// The key file's hard-link count, read once at startup as an operator
    /// signal (>1 warns: the key is reachable under other names). The inode
    /// check in isKeyPath runs UNCONDITIONALLY (a hard link can be created
    /// during the run), so this field is informational, not a gate.
    key_nlink: u64 = 1,
    /// The workspace root, canonicalized once at run start (withRootCanon).
    /// The symlink-trap containment test resolves the target against this, so
    /// a mid-run change to a symlinked root cannot move the boundary.
    root_canon: ?PathView = null,
    a: Allocator,

    pub fn init(a: Allocator, cfg: PolicyCfg, yolo: bool) Allocator.Error!Policy {
        return .{ .cfg = cfg, .yolo = yolo, .kabli_home = config.kabliHome(a, config.processEnv, null), .a = a };
    }

    pub fn deinit(self: *Policy) void {
        for (self.session_shell.items) |c| self.a.free(c);
        self.session_shell.deinit(self.a);
        for (self.session_tools.items) |k| self.a.free(k);
        self.session_tools.deinit(self.a);
        if (self.kabli_home_owned) if (self.kabli_home) |kh| self.a.free(kh);
        self.* = undefined;
    }

    /// Tests point the protected-home check at a borrowed spelling; the
    /// owned allocation is released here so the overwrite leaks nothing.
    pub fn setKabliHomeBorrowed(self: *Policy, home: PathView) void {
        if (self.kabli_home_owned) if (self.kabli_home) |kh| self.a.free(kh);
        self.kabli_home = home;
        self.kabli_home_owned = false;
    }

    /// Add the session log directory to the paths file tools may not write.
    pub fn withSessionDir(self: *Policy, dir: PathView) *Policy {
        self.session_dir = dir;
        return self;
    }

    /// Add the api_key_file so file tools may not read it and the shell gate
    /// denies a segment that names it. Borrowed (arena-owned for the run).
    pub fn withKeyPath(self: *Policy, path: PathView) *Policy {
        self.key_path = path;
        return self;
    }

    /// Record the key file's startup hard-link count (an operator signal only;
    /// the inode check itself runs unconditionally).
    pub fn withKeyNlink(self: *Policy, nlink: u64) *Policy {
        self.key_nlink = nlink;
        return self;
    }

    /// Record the workspace root, canonicalized once at run start. The
    /// symlink-trap containment test uses it for the whole run.
    pub fn withRootCanon(self: *Policy, canon: PathView) *Policy {
        self.root_canon = canon;
        return self;
    }

    /// True when the call reaches the key file. The key file itself is always
    /// protected; its DIRECTORY only counts for a tool that walks it (grep),
    /// so `read_file` on an unrelated sibling file next to the key is not
    /// blocked. Compare CANONICAL forms (so a /var vs /private/var spelling
    /// alias — and.. /. components, trailing forms — all agree). When the
    /// key file's hard-link count is >1, also deny by inode: a hard link has a
    /// different name a path compare cannot see. Fail closed on any resolution
    /// error.
    fn isKeyPath(self: *const Policy, tool: []const u8, path: PathView) bool {
        const kp = self.key_path orelse return false;
        // Canonical key path (dir survives a vanished file).
        const kc = canonForCompare(proc_io, self.a, kp);
        const kbuf: PathView = switch (kc) {
            .ok, .missing => |b| blk: {
                var bb = b;
                defer bb.deinit(self.a);
                break :blk self.a.dupe(u8, bb.items) catch return true;
            },
            .oom, .denied => return true, // fail closed: could not resolve the key
        };
        defer self.a.free(kbuf);
        const pc = canonForCompare(proc_io, self.a, path);
        const pbuf: PathView = switch (pc) {
            .ok, .missing => |b| blk: {
                var bb = b;
                defer bb.deinit(self.a);
                break :blk self.a.dupe(u8, bb.items) catch return true;
            },
            .oom, .denied => return true, // could not resolve the target: deny
        };
        defer self.a.free(pbuf);
        // Hard-link aliases share an inode + device; run this ALWAYS (not only
        // when the key had nlink>1 at startup: a hard link can be created
        // during the run). sameInode fails closed when the key is unstattable.
        if (sameInode(proc_io, kbuf, pbuf)) return true;
        // Exact canonical match (with macOS basename case-fold).
        if (pathEq(kbuf, pbuf)) return true;
        // grep on the key's parent directory reaches the key file.
        if (!std.mem.eql(u8, tool, "grep")) return false;
        const parent = std.fs.path.dirname(kbuf) orelse return false;
        return pathPrefixMatchFold(parent, pbuf);
    }

    /// Marks this policy as belonging to an unattended exec run.
    /// `allow_unmatched` is stored raw; the AND with yolo is enforced
    /// in decide, not at call sites.
    pub fn forExec(self: *Policy, allow_unmatched: bool) *Policy {
        self.exec = true;
        self.exec_allow_unmatched = allow_unmatched;
        return self;
    }

    /// Toggle the yolo default IN PLACE. Every mode switch must go through
    /// here: reconstructing the policy silently dropped session grants
    /// (the constructor starts both empty), so flipping yolo in the repl
    /// threw away every "Allow for session" grant with no message.
    pub fn setYolo(self: *Policy, yolo: bool) void {
        self.yolo = yolo;
    }
    /// Set the shell gate mode once at startup (from cfg.shell or the
    /// --shell-open/--shell-gated flags). There is no runtime toggle and no
    /// ACP method for it: a client may narrow nothing, only never raise.
    pub fn setShellOpen(self: *Policy, open: bool) void {
        self.shell_open = open;
    }
    /// Grant a shell command for the session. Keyed by the exact string the
    /// human approved — the shell gate checks this itself, per segment, so a
    /// grant never widens past the approved text.
    pub fn allowShellForSession(self: *Policy, cmd: []const u8) Allocator.Error!void {
        for (self.session_shell.items) |c| {
            if (std.mem.eql(u8, c, cmd)) return;
        }
        const owned = try self.a.dupe(u8, cmd);
        errdefer self.a.free(owned);
        try self.session_shell.append(self.a, owned);
    }

    /// Grant a file-tool call for the session, keyed by (tool, paths) — the
    /// facts the human saw, not the prose they were shown. `paths` is sorted
    /// so argument order can't make an identical call look new.
    pub fn allowToolForSession(self: *Policy, tool: []const u8, paths: []const PathView) Allocator.Error!void {
        var key: std.ArrayList([]u8) = .empty;
        defer {
            for (key.items) |k| self.a.free(k);
            key.deinit(self.a);
        }
        for (paths) |p| {
            const owned = try self.a.dupe(u8, p);
            errdefer self.a.free(owned);
            try key.append(self.a, owned);
        }
        std.mem.sort([]u8, key.items, {}, lessPath);
        // key = tool ++ \x1f ++ path ++ \x1f ++ path...
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.a);
        try buf.appendSlice(self.a, tool);
        for (key.items) |k| {
            try buf.append(self.a, 0x1f);
            try buf.appendSlice(self.a, k);
        }
        for (self.session_tools.items) |k| {
            if (std.mem.eql(u8, k, buf.items)) return;
        }
        const owned = try self.a.dupe(u8, buf.items);
        errdefer self.a.free(owned);
        try self.session_tools.append(self.a, owned);
    }

    fn lessPath(_: void, x: []u8, y: []u8) bool {
        return std.mem.order(u8, x, y) == .lt;
    }

    fn lessPathView(_: void, x: []const u8, y: []const u8) bool {
        return std.mem.order(u8, x, y) == .lt;
    }

    /// Shell-grant lookup. Only ever consulted where the verdict is already
    /// ask, so it upgrades a question, never overrides a deny.
    fn shellGranted(self: *const Policy, cmd: []const u8) bool {
        for (self.session_shell.items) |c| {
            if (std.mem.eql(u8, c, cmd)) return true;
        }
        return false;
    }

    /// Has this exact (tool, paths) pair been granted for the session?
    /// This is a *substitute for the ask*, never an override of a decision
    /// the gate already reached: callers must consult it only where the
    /// verdict is ask, so matched denies, protected paths, and the symlink
    /// trap keep binding. Path-less calls are never grantable — a label that
    /// names no target cannot be a standing permission over some target.
    pub fn isToolAllowedForSession(self: *const Policy, tool: []const u8, paths: []const PathView) bool {
        if (paths.len == 0) return false;
        var buf: [std.Io.Dir.max_path_bytes * 8]u8 = undefined;
        // the lookup key is SORTED like the grant key:
        // argument order must not make an identical call look new
        var sorted: [8]PathView = undefined;
        if (paths.len > sorted.len) return false;
        @memcpy(sorted[0..paths.len], paths);
        std.mem.sort([]const u8, sorted[0..paths.len], {}, lessPathView);
        var n: usize = 0;
        if (tool.len > buf.len) return false;
        @memcpy(buf[0..tool.len], tool);
        n = tool.len;
        for (sorted[0..paths.len]) |p| {
            if (n + 1 + p.len > buf.len) return false;
            buf[n] = 0x1f;
            n += 1;
            @memcpy(buf[n .. n + p.len], p);
            n += p.len;
        }
        const key = buf[0..n];
        for (self.session_tools.items) |k| {
            if (std.mem.eql(u8, k, key)) return true;
        }
        return false;
    }
    /// Shell gate. A command line is split into `; && || | &` segments and
    /// every segment earns its own verdict (worst wins): prefix-matching the
    /// whole line would let `cargo test; rm -rf /` ride on the `cargo` rule.
    /// The AND-gate and exec fail-closed default live here.
    pub fn decide(self: *const Policy, cmd: []const u8) Decision {
        return self.decideVerdict(cmd).decision;
    }

    /// decide against a caller-chosen allocator (test seam for the
    /// OOM-fails-closed path; production always uses self.a).
    pub fn decideWithAllocatorForTest(self: *const Policy, a: Allocator, cmd: []const u8) Decision {
        const segs = splitSegments(a, cmd) catch {
            return unmatchedVerdict(self, unmatched(self), Miss{ .seg = "", .subst = false }).decision;
        };
        // mirror decideVerdict's loop shape on the injected allocator
        var saw = false;
        var saw_rule_ask = false;
        var saw_redirect_ask = false;
        var miss: ?Miss = null;
        defer {
            for (segs) |s| {
                a.free(s.raw);
                a.free(s.text);
            }
            a.free(segs);
        }
        for (segs) |*seg| {
            if (std.mem.trim(u8, seg.text, " \t\r\n").len == 0) continue;
            saw = true;
            switch (decideSingle(self, seg, true)) {
                .deny => |r| {
                    var rr = r;
                    if (rr == .redirect_to_file) {
                        // on OOM the reason degrades to an owned empty
                        // slice (Allocator.free is a documented no-op on
                        // zero-length) — never a borrowed slice of memory
                        // this function frees
                        rr.redirect_to_file = .{ .seg = a.dupe(u8, r.redirect_to_file.seg) catch @as([]const u8, "") };
                    }
                    return CmdVerdict.deny(rr).decision;
                },
                .unmatched => |u| {
                    const take = if (miss) |m| u.subst and !m.subst else true;
                    if (take) miss = .{ .seg = u.seg, .subst = u.subst };
                },
                .ask_rule => saw_rule_ask = true,
                .ask_redirect => saw_redirect_ask = true,
                .allow => {},
            }
        }
        if (!saw or miss != null) {
            var d = if (self.shell_open) Decision.allow else unmatched(self);
            // a matched ask-rule segment is a question the operator wrote; the
            // unmatched default (or an open shell gate) must not swallow it.
            if (saw_rule_ask and d == .allow and !(self.exec and (self.yolo or self.shell_open))) d = .ask;
            // a redirect-ask mixed with an unmatched segment: open mode lifts
            // the redirect question, gated repl keeps asking.
            if (saw_redirect_ask and !self.shell_open and d == .allow and !(self.exec and self.yolo)) d = .ask;
            const d2 = if (d == .ask and self.shellGranted(cmd)) Decision.allow else d;
            return unmatchedVerdict(self, d2, miss).decision;
        }
        if (saw_rule_ask) {
            return (CmdVerdict.ok(if (self.exec and (self.yolo or self.shell_open) or self.shellGranted(cmd)) Decision.allow else Decision.ask)).decision;
        }
        if (saw_redirect_ask and !self.shell_open) {
            return (CmdVerdict.ok(if (self.exec and self.yolo or self.shellGranted(cmd)) Decision.allow else Decision.ask)).decision;
        }
        return Decision.allow;
    }

    /// Same gate as `decide`, plus the reason a denial happened. The only
    /// implementation; `decide` delegates so the two can never disagree.
    pub fn decideVerdict(self: *const Policy, cmd: []const u8) CmdVerdict {
        return self.decideVerdictImpl(cmd, true);
    }

    /// The data-shaped variant: identical rule matching, but the gate text
    /// is tool DATA, not a shell command line — the redirect classifier and
    /// the substitution detector do not run. This is the MCP tool gate's
    /// verdict: a `>` or `$(...)` inside a model-supplied argument value is
    /// payload, and reading it as shell syntax denies legitimate calls.
    pub fn decideVerdictData(self: *const Policy, cmd: []const u8) CmdVerdict {
        return self.decideVerdictImpl(cmd, false);
    }

    fn decideVerdictImpl(self: *const Policy, cmd: []const u8, shell_checks: bool) CmdVerdict {
        // open_shell: the open-mode lift applies only to the shell-shaped gate
        // (`shell_checks`); the MCP data gate never runs open. It is applied
        // at the unmatched-default point, NOT on the OOM route above it: on
        // OOM the gate still fails closed (exec deny / repl ask).
        const open_shell = self.shell_open and shell_checks;
        var saw = false;
        // first unmatched reason wins; a substitution-hidden segment is
        // preferred over a plain miss because it is the surprising one
        var miss: ?Miss = null;
        var saw_rule_ask = false;
        var saw_redirect_ask = false;
        // an allocation failure while recording a miss (the owned-empty
        // fallback below) keeps the gate closed: open mode never turns an
        // OOM into an allow.
        var miss_oom = false;
        // OOM fails closed (the operator chose this, so the gate can never
        // fail open): route the whole command as
        // one unmatched segment — exec denies, repl asks. The open-mode lift
        // is NOT applied here: an allocation failure is never a policy allow.
        const segs = splitSegments(self.a, cmd) catch {
            // an owned empty seg — the old borrow handed the caller's
            // command buffer to freeCmdDeny, which frees it
            return unmatchedVerdict(self, unmatched(self), Miss{ .seg = "", .subst = false });
        };
        defer {
            for (segs) |s| {
                self.a.free(s.raw);
                self.a.free(s.text);
            }
            self.a.free(segs);
        }
        for (segs) |*seg| {
            if (std.mem.trim(u8, seg.text, " \t\r\n").len == 0) continue;
            saw = true;
            switch (decideSingle(self, seg, shell_checks)) {
                .deny => |r| {
                    // the segment slices die with the defer below; the deny
                    // outlives them, so own the bytes (the source moved them)
                    var rr = r;
                    if (rr == .redirect_to_file) {
                        // on OOM the reason degrades to an owned empty
                        // slice (free is a no-op on zero-length) — the old
                        // fallback handed out a slice of the segs
                        // allocation, which the defer below frees while the
                        // consumer still holds the reason: double free
                        rr.redirect_to_file = .{ .seg = self.a.dupe(u8, r.redirect_to_file.seg) catch @as([]const u8, "") };
                    }
                    // an earlier segment's miss never reaches the consumer
                    // with this deny: its bytes die here
                    if (miss) |m| self.a.free(m.seg);
                    return CmdVerdict.deny(rr);
                },
                .unmatched => |u| {
                    const take = if (miss) |m| u.subst and !m.subst else true;
                    if (take) miss = .{
                        // an owned empty slice keeps the miss
                        // non-null — the unmatched routing (fail closed)
                        // still runs — without borrowing segs' bytes that
                        // the miss-free at the allow/ask exit would free
                        // twice
                        .seg = self.a.dupe(u8, u.seg) catch blk: {
                            miss_oom = true;
                            break :blk @as([]const u8, "");
                        },
                        .subst = u.subst,
                    };
                },
                .ask_rule => saw_rule_ask = true,
                .ask_redirect => saw_redirect_ask = true,
                .allow => {},
            }
        }
        if (!saw or miss != null) {
            // An open shell gate allows an unmatched (incl. substitution-
            // hidden) line: nothing the policy objects to — deny rules and the
            // key check already returned above. The OOM route above stays
            // closed.
            var d = if (open_shell and !miss_oom) Decision.allow else unmatched(self);
            // A matched ask-rule segment is a question the operator wrote.
            // This branch used to look only at the unmatched default, so under
            // yolo a line mixing an ask segment with an unmatched one
            // (`git push; foo`) came back Allow and the ask was never put —
            // while the same ask segment alone did ask. Exec+yolo (and
            // exec+open, no human attached) runs asks unattended by design,
            // exactly as the pure-ask path below does.
            if (saw_rule_ask and d == .allow and !(self.exec and (self.yolo or self.shell_open))) d = .ask;
            // A redirect-ask mixed with an unmatched segment: open mode lifts
            // the redirect question (the redirect is allowed in open mode);
            // the gated gate keeps asking.
            if (saw_redirect_ask and !self.shell_open and d == .allow and !(self.exec and self.yolo)) d = .ask;
            // A session grant substitutes for the ask, not for a decision
            // the gate already made: this is the unmatched-default point, so
            // a granted command still earned no rule match. Denies returned
            // above (rule deny, command substitution, redirect-to-file) are
            // already out of reach by construction.
            const d2 = if (d == .ask and self.shellGranted(cmd)) Decision.allow else d;
            const out = unmatchedVerdict(self, d2, miss);
            // the miss bytes are only the consumer's when the verdict is a
            // deny; an allow or ask frees them here
            if (out.decision != .deny) {
                if (miss) |m| self.a.free(m.seg);
            }
            return out;
        }
        // exec+yolo runs matched-ask commands unattended; exec+open has no
        // human and runs an ask rule like exec+yolo; exec without either
        // still routes Ask into the approval gate, which auto-denies there.
        // In repl/acp an ask rule stays an ask whatever the mode.
        if (saw_rule_ask) {
            return CmdVerdict.ok(if (self.exec and (self.yolo or self.shell_open) or self.shellGranted(cmd))
                Decision.allow
            else
                Decision.ask);
        }
        if (saw_redirect_ask and !self.shell_open) {
            return CmdVerdict.ok(if (self.exec and self.yolo or self.shellGranted(cmd))
                Decision.allow
            else
                Decision.ask);
        }
        return CmdVerdict.ok(.allow);
    }

    /// The file gate: one verdict per call, worst path wins.
    pub fn checkToolVerdict(self: *const Policy, tool: []const u8, cwd: PathView, paths: []const PathView) ToolVerdict {
        if (std.mem.eql(u8, tool, "write_file") or std.mem.eql(u8, tool, "apply_patch")) {
            for (paths) |p| {
                // an OOM here used to `continue` past the protected
                // check — the write ran. Fail closed instead.
                var np = normLex(self.a, p) catch {
                    return ToolVerdict.deny(.{ .protected_path = p });
                };
                defer np.deinit(self.a);
                if (isProtected(self.a, p, self.kabli_home) or
                    (self.session_dir != null and blk: {
                        // an OOM reading the session dir used to read
                        // "no match" — the session log was writable. Treat
                        // unknown as matching: deny.
                        var sd = normLex(self.a, self.session_dir.?) catch break :blk true;
                        defer sd.deinit(self.a);
                        // component-wise prefix, like norm_lex(p).starts_with
                        // (component-wise prefix rule): /x/sessions-old must not
                        // match a session dir of /x/sessions
                        break :blk pathPrefixMatch(sd.items, np.items);
                    }))
                {
                    return ToolVerdict.deny(.{ .protected_path = p });
                }
            }
        }
        if (paths.len == 0) {
            return if (self.exec) unmatchedToolVerdict(self, null) else ToolVerdict.ok(.allow);
        }
        var worst = ToolVerdict.ok(.allow);
        for (paths) |p| {
            const v = checkOneTool(self, tool, cwd, p);
            if (rank(v.decision) > rank(worst.decision)) worst = v;
        }
        return worst;
    }
};

// segment machinery -----------------------------------------------------

/// One chain segment, see `splitSegments`.
pub const Seg = struct {
    /// as written, quotes included
    raw: []u8,
    /// quote characters removed: what rules match on
    text: []u8,
    /// ends inside an unclosed quote
    open: bool = false,

    /// The text the redirect and substitution checks read. An unclosed
    /// quote keeps the old, stricter reading: in `raw` everything after it
    /// would look quoted, and the persistent shell may join it with what
    /// comes next.
    pub fn forChecks(self: *const Seg) []const u8 {
        return if (self.open) self.text else self.raw;
    }
};

/// Verdict for one chain segment: rule prefix match on whitespace tokens,
/// with argv[0] also tried as its basename (`/bin/ls` answers to `ls`).
/// Precedence is by VERB, never by position: a narrow deny written under a
/// general allow cannot be outranked.
fn decideSingle(self: *const Policy, s: *const Seg, shell_checks: bool) SegVerdict {
    const seg = s.text;
    // command substitution hides whole commands from token matching
    // (`$(rm -rf /)`, backticks — including inside double quotes);
    // never rule-match those, fall through to the unmatched default.
    // Data-shaped gates (MCP tool labels) skip this: `$()` in an argument
    // value is payload, not a hidden command.
    if (shell_checks and hasUnquotedSubst(s.forChecks()))
        return .{ .unmatched = .{ .seg = seg, .subst = true } };
    // the api_key_file: deny any segment that names it (best effort, lexical).
    // The full configured path OR its basename as a whole token. This is a
    // barrier for the common `cat/read/xxd/base64 <keypath>` shapes, NOT a
    // boundary: an encoded or computed path still reads the file. The real
    // fix is a separate uid or a broker outside the agent's reach.
    if (shell_checks) if (self.key_path) |kp| {
        if (segNamesKey(s.forChecks(), kp)) {
            const owned = self.a.dupe(u8, kp) catch return .{ .unmatched = .{ .seg = seg, .subst = false } };
            return .{ .deny = .{ .rule_deny = .{ .pattern = owned } } };
        }
    };
    var toks: std.ArrayList([]const u8) = .empty;
    defer toks.deinit(self.a);
    var it = std.mem.tokenizeAny(u8, seg, " \t\r\n");
    while (it.next()) |t| toks.append(self.a, t) catch return .{ .unmatched = .{ .seg = seg, .subst = false } };
    if (toks.items.len == 0)
        return .{ .unmatched = .{ .seg = seg, .subst = false } };
    // basename form, e.g. ["/bin/ls","-la"] is also tried as ["ls","-la"]
    var alt: std.ArrayList([]const u8) = .empty;
    defer alt.deinit(self.a);
    const first = toks.items[0];
    if (std.mem.indexOfScalar(u8, first, '/') != null) {
        const base = if (std.mem.lastIndexOfScalar(u8, first, '/')) |i| first[i + 1 ..] else first;
        if (base.len != 0 and !std.mem.eql(u8, base, first)) {
            alt.append(self.a, base) catch return .{ .unmatched = .{ .seg = seg, .subst = false } };
            alt.appendSlice(self.a, toks.items[1..]) catch return .{ .unmatched = .{ .seg = seg, .subst = false } };
        }
    }
    // the redirect check reads shell syntax; a data-shaped gate sees a `>`
    // inside an argument value as payload, never as a file write
    const redirect = if (shell_checks) classifyRedirect(s.forChecks()) else Redirect.none;
    var hit_ask = false;
    var hit_allow = false;
    var hit_deny: ?*const Rule = null;
    for (self.cfg.rules) |*r| {
        if (!matchesRule(r.pattern, toks.items) and
            (alt.items.len == 0 or !matchesRule(r.pattern, alt.items)))
            continue;
        if (std.mem.eql(u8, r.decision, "deny")) {
            hit_deny = r;
            break;
        } else if (std.mem.eql(u8, r.decision, "ask")) {
            hit_ask = true;
        } else {
            hit_allow = true;
        }
    }
    if (hit_deny) |r|
        return .{ .deny = .{ .rule_deny = .{ .pattern = joinPattern(self.a, r.pattern) } } };
    // Open shell mode (shell_checks only: the MCP data gate never sees it):
    // explicit deny rules and the key check above/below stay binding; the
    // redirect-to-file deny and the redirect question are lifted, a matched
    // allow runs as-is, and an operator ask rule stays `.ask_rule` (exec
    // turns it into allow via the yolo rule, repl/acp still ask the human).
    // Unmatched segments return `.unmatched` and become allow in unmatched().
    if (self.shell_open and shell_checks) {
        if (hit_ask) return .ask_rule;
        if (hit_allow) return switch (redirect) {
            .file => .ask_redirect,
            else => .allow,
        };
        return .{ .unmatched = .{ .seg = seg, .subst = false } };
    }
    // round-7: the redirect deny fires BEFORE the ask return. Under
    // exec+yolo a matched ask is auto-allowed unattended (:505-509), so
    // an ask-matched segment carrying a file redirect used to write
    // through the shell — `cat notes > /etc/passwd` with an ask rule on
    // `cat` ran the write with no ask and no deny. The classifier's
    // yolo-immunity (:119-123, "a matched deny, not an unmatched
    // default") covers asks the same as allows. In repl the ask below
    // shows the operator the redirect in the command text.
    if (redirect == .file and self.exec)
        return SegVerdict{ .deny = .{ .redirect_to_file = .{ .seg = seg } } };
    if (hit_ask) return .ask_rule;
    if (hit_allow) {
        return switch (redirect) {
            .file => .ask_redirect,
            else => .allow,
        };
    }
    return .{ .unmatched = .{ .seg = seg, .subst = false } };
}

/// First unmatched reason, preferred over later ones; `subst` marks a
/// segment hidden behind `$()`/backticks, which is the surprising miss.
const Miss = struct { seg: []const u8, subst: bool };

/// Attach the unmatched reason to a deny; anything else stays reason-less.
/// The miss bytes stay owned by decide_verdict_impl: it frees them when the
/// verdict is not a deny (a deny hands them to the consumer instead, which
/// releases them via free_cmd_deny).
fn unmatchedVerdict(_: *const Policy, d: Decision, miss: ?Miss) CmdVerdict {
    if (d != .deny) return CmdVerdict.ok(d);
    const m = miss orelse Miss{ .seg = "", .subst = false };
    return CmdVerdict.deny(.{ .unmatched = .{ .seg = m.seg, .subst = m.subst } });
}

/// Unmatched default by context: exec fails closed (see execUnmatched),
/// yolo allows, repl/ACP ask.
fn unmatched(self: *const Policy) Decision {
    if (self.exec) {
        return execUnmatched(self);
    } else if (self.yolo) {
        // (doc pin): a repl yolo session runs unmatched tools and
        // commands unattended — the operator flipped yolo explicitly in
        // this session; ask-rules still ask, denies still deny, and the
        // file gate's protected paths stay yolo-immune above.
        return .allow;
    } else {
        return .ask;
    }
}

/// exec fallback when no rule matches: fail closed unless the operator
/// opted in with BOTH --yolo and --allow-unmatched.
fn execUnmatched(self: *const Policy) Decision {
    // (doc pin): reaching the unmatched default under exec means NO
    // rule decided — the operator opted in with BOTH --yolo and
    // --allow-unmatched (two explicit flags, an interactive replay cannot
    // set them by accident). The gate's other exits are not reachable
    // here: a rule deny returned above, a redirect-to-file deny returned
    // above, an ask rule returned above. This is the deliberate
    // double-flag opt-in, not a gap.
    return if (self.yolo and self.exec_allow_unmatched) .allow else .deny;
}

/// Minimal glob: only `*` (any run) and `?` (single char).
pub fn globMatch(pat: []const u8, s: []const u8) bool {
    const p = pat;
    const t = s;
    var pi: usize = 0;
    var ti: usize = 0;
    var star_p: usize = std.math.maxInt(usize);
    var star_t: usize = 0;
    while (ti < t.len) {
        if (pi < p.len and (p[pi] == '?' or p[pi] == t[ti])) {
            pi += 1;
            ti += 1;
        } else if (pi < p.len and p[pi] == '*') {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if (star_p != std.math.maxInt(usize)) {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while (pi < p.len and p[pi] == '*') pi += 1;
    return pi == p.len;
}

/// Rule prefix match: every pattern token must glob-match the command
/// token at the same position, and the pattern may not be longer than
/// the command.
fn matchesRule(pattern: []const []const u8, tokens: []const []const u8) bool {
    if (pattern.len == 0 or pattern.len > tokens.len) return false;
    for (pattern, 0..) |p, i| {
        const t = tokens[i];
        if (!globMatch(p, t)) return false;
    }
    return true;
}

/// Join a rule pattern back into one string for the deny reason.
/// toOwnedSlice: the consumer frees the exact slice — an ArrayList's `.items`
/// over-allocates, and freeing that slice trips the safety checks.
fn joinPattern(a: Allocator, pattern: []const []const u8) []const u8 {
    var buf: std.ArrayList(u8) = .empty;
    for (pattern, 0..) |p, i| {
        if (i != 0) buf.append(a, ' ') catch return "";
        buf.appendSlice(a, p) catch return "";
    }
    return buf.toOwnedSlice(a) catch "";
}

/// Unquoted command substitution: backticks or `$(` outside single quotes
/// (double-quoted `$()` still executes). `${VAR}` is plain expansion,
/// not execution, and does not count.
pub fn hasUnquotedSubst(s: []const u8) bool {
    var i: usize = 0;
    var q = Quotes{};
    while (i < s.len) {
        const c = s[i];
        if (c == '\\' and q.escapes()) {
            i += 2;
            continue;
        }
        // `$'` opens an ANSI-C quote — skip both bytes. Substitution is
        // still live inside it (bash expands there), which substLive encodes.
        if (c == '$' and i + 1 < s.len and s[i + 1] == '\'' and q.dollar()) {
            i += 2;
            continue;
        }
        switch (c) {
            '\'' => q.quote(),
            '"' => q.dquote(),
            '`' => if (q.substLive()) return true,
            '$' => if (q.substLive() and i + 1 < s.len and s[i + 1] == '(') return true,
            else => {},
        }
        i += 1;
    }
    return false;
}

/// Shell quote state shared by splitSegments, hasUnquotedSubst and
/// classifyRedirect, so the three cannot drift apart again.
const Quotes = struct {
    single: bool = false,
    double: bool = false,
    ansi: bool = false,

    /// Does a backslash escape the byte that follows it?
    fn escapes(self: Quotes) bool {
        return !self.single or self.ansi;
    }
    /// Is a metacharacter (`;` `|` `&` `<` `>`) literal here?
    fn literal(self: Quotes) bool {
        return self.single or self.double;
    }
    /// Is command substitution live here? True inside `$'...'` as well as
    /// outside quotes — bash performs expansion there.
    fn substLive(self: Quotes) bool {
        return !self.single or self.ansi;
    }
    /// Consume a `'`. ANSI-C quotes close the same way.
    fn quote(self: *Quotes) void {
        if (!self.double) {
            self.single = !self.single;
            if (!self.single) self.ansi = false;
        }
    }
    /// Consume a `"`.
    fn dquote(self: *Quotes) void {
        if (!self.single) self.double = !self.double;
    }
    /// A `$` immediately followed by `'`, outside any quote, opens an
    /// ANSI-C quote. The caller must skip the opening `'`.
    fn dollar(self: *Quotes) bool {
        if (!self.single and !self.double) {
            self.ansi = true;
            self.single = true;
            return true;
        }
        return false;
    }
};

/// Split a shell line into chain segments on unquoted `;`, `&`, `|`
/// (covers `&&`, `||`, pipes, backgrounding) and newlines. Single quotes,
/// double quotes and backslash escapes suppress splitting. `&` does NOT
/// split inside fd-duplication shapes (`2>&1`, `>&2`, `<&0`) or bash's
/// `&>` redirect. `text` has quote characters removed (rules match on it);
/// `raw` is the segment as written (redirect/substitution checks read it).
pub fn splitSegments(a: Allocator, cmd: []const u8) Allocator.Error![]Seg {
    const chars = cmd;
    var segs: std.ArrayList(Seg) = .empty;
    errdefer {
        for (segs.items) |sg| {
            a.free(sg.raw);
            a.free(sg.text);
        }
        segs.deinit(a);
    }
    var cur: std.ArrayList(u8) = .empty;
    var raw: std.ArrayList(u8) = .empty;
    // on the error paths the scan buffers die here — the success
    // path already moved them (toOwnedSlice resets both to.empty)
    errdefer {
        cur.deinit(a);
        raw.deinit(a);
    }
    var q = Quotes{};
    var esc = false;
    // nearest non-space char strictly before/after index i (null at edges)
    const neighbor = struct {
        fn f(cs: []const u8, idx: usize, dir: isize) ?u8 {
            var k: isize = @as(isize, @intCast(idx)) + dir;
            while (k >= 0 and k < cs.len) {
                const ch = cs[@intCast(k)];
                if (ch != ' ' and ch != '\t') return ch;
                k += dir;
            }
            return null;
        }
    }.f;
    var i: usize = 0;
    while (i < chars.len) : (i += 1) {
        const c = chars[i];
        if (esc) {
            try cur.append(a, c);
            try raw.append(a, c);
            esc = false;
            continue;
        }
        switch (c) {
            '\\' => if (q.escapes()) {
                try cur.append(a, c);
                try raw.append(a, c);
                esc = true;
            } else {
                try cur.append(a, c);
                try raw.append(a, c);
            },
            '\'' => {
                q.quote();
                try raw.append(a, c);
            },
            '"' => {
                q.dquote();
                try raw.append(a, c);
            },
            // `$'` opens an ANSI-C quote: consume the opening quote too, so
            // the body is scanned with ANSI-C rules (backslash escapes).
            '$' => if (i + 1 < chars.len and chars[i + 1] == '\'' and q.dollar()) {
                try cur.append(a, c);
                try raw.append(a, c);
                try raw.append(a, '\'');
                i += 1; // consume the opening quote as part of the `$'`
            } else {
                try cur.append(a, c);
                try raw.append(a, c);
            },
            ';', '\n', '\r', '|' => if (!q.literal()) {
                try appendSeg(a, &segs, &raw, &cur, false);
            } else {
                try cur.append(a, c);
                try raw.append(a, c);
            },
            '&' => if (!q.literal()) {
                const prev = neighbor(chars, i, -1);
                const next = neighbor(chars, i, 1);
                // `>&`, `<&`, `N>&M`: the `&` belongs to a dup operator
                // `&>`: bash "both streams" redirect, keep it attached
                if (prev == '>' or prev == '<' or next == '>') {
                    try cur.append(a, c);
                    try raw.append(a, c);
                } else {
                    try appendSeg(a, &segs, &raw, &cur, false);
                }
            } else {
                try cur.append(a, c);
                try raw.append(a, c);
            },
            else => {
                try cur.append(a, c);
                try raw.append(a, c);
            },
        }
    }
    // an unbalanced quote is intact text, the model gets Ask/unmatched
    // rather than a clever parse. `open` marks it.
    try appendSeg(a, &segs, &raw, &cur, q.single or q.double);
    // re-glue leftovers like a lone fd number after a pipe (`cmd | 1` is
    // nonsense input, not a command — keep it attached, never a segment).
    var out: std.ArrayList(Seg) = .empty;
    for (segs.items) |sg| {
        if (out.items.len != 0 and isFdFragment(std.mem.trim(u8, sg.text, " \t\r\n"))) {
            const last = &out.items[out.items.len - 1];
            const nt = try std.mem.concat(a, u8, &.{ last.text, sg.text });
            // the second concat failing must not leak the first
            const nr = std.mem.concat(a, u8, &.{ last.raw, sg.raw }) catch |e| {
                a.free(nt);
                return e;
            };
            a.free(last.text);
            a.free(last.raw);
            last.text = nt;
            last.raw = nr;
            last.open = last.open or sg.open;
            a.free(sg.text);
            a.free(sg.raw);
        } else {
            try out.append(a, sg);
        }
    }
    // the success path disarms the errdefer before the final move —
    // an OOM in out.toOwnedSlice used to run the errdefer over the
    // already-deinit'd segs buffer (UAF memcpy reading freed poison) and
    // re-free the moved segments' bytes. The catch frees out's segments
    // instead; errdefer sees an empty list.
    segs.deinit(a);
    segs = .empty;
    return out.toOwnedSlice(a) catch |e| {
        for (out.items) |sg| {
            a.free(sg.raw);
            a.free(sg.text);
        }
        out.deinit(a);
        return e;
    };
}

/// a cut whose append OOMs used to leak both slices — the segs
/// errdefer never saw the segment that failed to enter the list.
fn appendSeg(a: Allocator, segs: *std.ArrayList(Seg), raw: *std.ArrayList(u8), text: *std.ArrayList(u8), open: bool) Allocator.Error!void {
    const seg = try cut(a, raw, text, open);
    segs.append(a, seg) catch |e| {
        a.free(seg.raw);
        a.free(seg.text);
        return e;
    };
}

fn cut(a: Allocator, raw: *std.ArrayList(u8), text: *std.ArrayList(u8), open: bool) Allocator.Error!Seg {
    const r = try raw.toOwnedSlice(a);
    // the second move failing must not leak the first slice
    const t = text.toOwnedSlice(a) catch |e| {
        a.free(r);
        return e;
    };
    return .{ .raw = r, .text = t, .open = open };
}

fn isFdFragment(t: []const u8) bool {
    if (t.len == 0) return false;
    for (t) |c| {
        if (!(std.ascii.isDigit(c) or c == '>' or c == '<' or c == '&')) return false;
    }
    return true;
}

// path helpers ----------------------------------------------------------

/// Lexical cleanup for match candidates (path need not exist): drops `.`
/// segments, resolves `..` against preceding segments; keeps `..` that
/// escape the root so out-of-cwd paths stay out of scope. Components are
/// split on `/` by hand.
pub fn normLex(a: Allocator, p: PathView) Allocator.Error!PathBuf {
    var comps: std.ArrayList([]const u8) = .empty;
    defer comps.deinit(a);
    var out: PathBuf = .empty;
    errdefer out.deinit(a);
    var it = std.mem.tokenizeScalar(u8, p, '/');
    while (it.next()) |c| {
        if (std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..")) {
            if (comps.items.len != 0 and
                !std.mem.eql(u8, comps.items[comps.items.len - 1], ".."))
            {
                _ = comps.pop();
            } else {
                try comps.append(a, c);
            }
        } else {
            try comps.append(a, c);
        }
    }
    // keep absolute paths absolute: lexical normalization preserves the root
    if (p.len != 0 and p[0] == '/') try out.append(a, '/');
    for (comps.items, 0..) |c, idx| {
        if (idx != 0) try out.append(a, '/');
        try out.appendSlice(a, c);
    }
    return out;
}

/// Canonicalize the longest existing ancestor of `p` and re-attach the
/// (possibly not-yet-existing) tail. Used to catch symlinks whose lexical
/// spelling hides where they physically land.
/// GAP: canonicalization resolves through
/// `std.Io.Dir.cwd.realPathFile(io, …)`, so callers
/// pass the run's `io`.
/// round-5: tri-state — an OOM inside the walk is no longer indistinguishable
/// from "no trap": the gate fails closed on it. `.none` is reserved for the
/// honest can't-tell-by-shape case (a relative path with no existing
/// ancestor), which lexical matching covers correctly.
pub const PhysicalScan = union(enum) {
    none,
    oom,
    denied,
    resolved: PathBuf,
};

/// The result of canonicalizing a path for a security comparison.
pub const Canon = union(enum) {
    /// The path (or its longest existing ancestor + tail) resolved.
    ok: PathBuf,
    /// The path may still be protected: the file is gone but the DIRECTORY it
    /// names survives. Callers compare the canonical directory + basename so a
    /// recreated file is still caught. Carries the canonical dir.
    missing: PathBuf,
    /// A real resolution failure (race, a removed component, an unexpected
    /// error). The gate must fail CLOSED — deny and say why — never silently allow.
    oom,
    /// A directory on the way is not readable/searchable by this process
    /// (EACCES/EPERM from realpath). Fail closed, but report the real cause.
    denied,
};

/// Canonicalize `p` for a security comparison: realpath (follows symlinks, so
/// /var and /private/var agree), longest-existing-ancestor + normalized tail
/// for a not-yet-existing target. On ENOENT returns `.missing` with the
/// canonical parent; on any other failure returns `.oom` (the caller denies).
pub fn canonForCompare(io: std.Io, a: Allocator, p: PathView) Canon {
    switch (resolvePhysical(io, a, p)) {
        .resolved => |c| return .{ .ok = c },
        .oom => return .oom,
        .denied => return .denied,
        .none => {
            // No existing ancestor for the full path. Return the canonical
            // form of the parent dir (if it resolves) so the basename compare
            // stays meaningful; else the lexical form.
            var lex = normLex(a, p) catch return .oom;
            defer lex.deinit(a);
            if (std.fs.path.dirname(lex.items)) |parent| {
                switch (resolvePhysical(io, a, parent)) {
                    .resolved => |pc| return .{ .missing = pc },
                    .oom => return .oom, // a parent we cannot resolve is a guard failure, not a lexical fallback
                    .denied => return .denied,
                    .none => {},
                }
            }
            var out: PathBuf = .empty;
            out.appendSlice(a, lex.items) catch {
                out.deinit(a);
                return .oom;
            };
            return .{ .missing = out };
        },
    }
}

pub fn resolvePhysical(io: std.Io, a: Allocator, p: PathView) PhysicalScan {
    var lex = normLex(a, p) catch return .oom;
    defer lex.deinit(a);
    switch (realPath(io, a, lex.items)) {
        .resolved => |c| return .{ .resolved = c },
        .oom => return .oom,
        .denied => return .denied,
        .enoent => {},
    }
    // walk up to the longest existing ancestor, re-attach the tail
    var head: []const u8 = lex.items;
    var tail: std.ArrayList([]const u8) = .empty;
    defer {
        for (tail.items) |t| a.free(t);
        tail.deinit(a);
    }
    while (true) {
        const slash = std.mem.lastIndexOfScalar(u8, head, '/') orelse return .none;
        const name = head[slash + 1 ..];
        if (name.len == 0) return .oom; // head is "/": it always exists, so this null was an OOM
        const nm = a.dupe(u8, name) catch return .oom;
        // a tail append OOM must not leak the name dupe
        tail.append(a, nm) catch {
            a.free(nm);
            return .oom;
        };
        head = head[0..slash];
        if (head.len == 0) head = "/";
        switch (realPath(io, a, head)) {
            .oom => return .oom,
            .denied => return .denied,
            .enoent => continue,
            .resolved => |c| {
                var out = c;
                var idx = tail.items.len;
                while (idx > 0) {
                    idx -= 1;
                    // an append OOM must not leak the assembled buffer
                    if (out.items.len == 0 or out.items[out.items.len - 1] != '/')
                        out.append(a, '/') catch {
                            out.deinit(a);
                            return .oom;
                        };
                    out.appendSlice(a, tail.items[idx]) catch {
                        out.deinit(a);
                        return .oom;
                    };
                }
                return .{ .resolved = out };
            },
        }
    }
}

/// Tri-state realpath: resolving, genuinely absent (ENOENT), or a real failure
/// (allocation / permission / race). Conflating "absent" with "failed" was a
/// fail-open: a path that only *seemed* absent walked up and returned.none
/// (no trap). Only ENOENT may continue the walk; any other error is.oom.
const RealPathScan = union(enum) { resolved: PathBuf, enoent, oom, denied };

fn realPath(io: std.Io, a: Allocator, p: []const u8) RealPathScan {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = std.Io.Dir.cwd().realPathFile(io, p, &buf) catch |e| return switch (e) {
        error.FileNotFound => .enoent,
        error.AccessDenied => .denied,
        else => .oom,
    };
    var out: PathBuf = .empty;
    out.appendSlice(a, buf[0..n]) catch {
        // out may already hold partial bytes; safe to free
        out.deinit(a);
        return .oom;
    };
    return .{ .resolved = out };
}

/// The symlink trap as a value: both spellings when the on-disk form of
/// `p` disagrees with its lexical spelling, `.none` when they agree or the
/// path's shape simply cannot hide a trap, `.oom` when resolution failed
/// on allocation (round-5: the gate fails closed on that).
///
/// round-9 documented limitation (r8, the operator's call): the trap
/// compares SPELLINGS, so it catches symlinks (a link to a protected
/// path disagrees with its lexical form) but NOT hard links — a hard
/// link's realpath is itself, and the gate cannot know its siblings.
/// The attack needs a link that already exists: creating one means
/// `ln`, which is unmatched shell (denied in exec, ask-gated elsewhere).
/// A workspace that arrives with links into the protected tree is a
/// compromised workspace: the trap is a trap-detector, not an integrity
/// check.
/// The symlink trap: a call whose CANONICAL target lies outside the CANONICAL
/// workspace root. This replaces lexical-vs-physical spelling comparison: once
/// both sides are canonical, a benign root alias (/var -> /private/var on
/// macOS, also inside it) is inside the root by construction, while a symlink
/// whose real target escapes the root (e.g. ws/link -> /private/etc/passwd)
/// traps. Hard links are invisible to a path compare; the key guard handles
/// the one hard link that matters (the api_key_file) by inode.
///
/// `root` is the run's canonical workspace root (withRootCanon), or empty when
/// unset (then the lexical spelling is canonical enough — a plain path).
fn symlinkTrap(io: std.Io, a: Allocator, root_hint: []const u8, p: PathView) TrapScan {
    switch (resolvePhysical(io, a, p)) {
        .oom => return .oom,
        .denied => return .denied,
        .none => return .none,
        .resolved => |phys_c| {
            var phys = phys_c;
            defer phys.deinit(a);
            var lex = normLex(a, p) catch return .oom;
            defer lex.deinit(a);
            if (std.mem.eql(u8, phys.items, lex.items)) return .none; // plain path
            // Canonicalize the root once per call (root_hint may already be
            // canonical from startup; realpath of a canonical path is cheap).
            var root_c = resolvePhysical(io, a, root_hint);
            defer switch (root_c) {
                .resolved => |*b| b.deinit(a),
                else => {},
            };
            const root: []const u8 = switch (root_c) {
                .resolved => |*b| b.items,
                .denied => return .denied,
                // root must resolve; a failure denies (fail closed) below.
                else => return .oom,
            };
            // Trap only if the real target is OUTSIDE the canonical root.
            if (pathPrefixMatchFold(root, phys.items)) return .none;
            // hand both buffers to the caller (they outlive this frame)
            const given = lex;
            const on_disk = phys;
            lex = .empty;
            phys = .empty;
            return .{ .trap = .{ .given = given, .on_disk = on_disk } };
        },
    }
}

const TrapScan = union(enum) {
    none,
    oom,
    denied,
    trap: struct { given: PathBuf, on_disk: PathBuf },
};

/// Try the rule glob against the path relative to cwd first (portable
/// patterns like "src/*"), then the absolute form. Both candidates are
/// lexically normalized first.
pub fn pathAnyForm(a: Allocator, glob: []const u8, cwd: PathView, path: PathView) Allocator.Error!bool {
    // the OOM paths propagate — the rule loop decides the fail-closed
    // bias (deny rules match, allow/ask fall to the unmatched default)
    var n = try normLex(a, path);
    defer n.deinit(a);
    const abs: []const u8 = n.items;
    var rel: []const u8 = abs;
    var rel_buf: ?PathBuf = null;
    defer if (rel_buf) |*b| b.deinit(a);
    if (cwd.len != 0 and pathPrefixMatch(cwd, abs)) {
        // component-wise strip
        // [src: ]: a cwd that is a string prefix of a
        // sibling dir must not yield a bogus relative candidate
        const rest = abs[cwd.len..];
        const stripped = if (rest.len != 0 and rest[0] == '/') rest[1..] else rest;
        if (stripped.len != 0) {
            rel_buf = .empty;
            rel_buf.?.appendSlice(a, stripped) catch return error.OutOfMemory;
            rel = rel_buf.?.items;
        } else {
            rel = ".";
        }
    }
    if (try pathGlobMatch(a, glob, rel)) return true;
    return !std.mem.eql(u8, rel, abs) and try pathGlobMatch(a, glob, abs);
}

/// Glob for paths: same matcher as commands, with `**` accepted as an
/// alias for `*` (a lone `*` already spans path separators here).
pub fn pathGlobMatch(a: Allocator, glob: []const u8, s: []const u8) Allocator.Error!bool {
    var flat: std.ArrayList(u8) = .empty;
    defer flat.deinit(a);
    var i: usize = 0;
    while (i < glob.len) : (i += 1) {
        if (glob[i] == '*' and i + 1 < glob.len and glob[i + 1] == '*') {
            try flat.append(a, '*');
            i += 1;
        } else {
            try flat.append(a, glob[i]);
        }
    }
    return globMatch(flat.items, s);
}

/// What an unquoted redirect operator in a segment points at.
/// File = probable file write (deny in exec); Null = /dev/null et al.
/// (harmless); Dup = fd duplication/close (`2>&1`, `>&-`); None = no
/// redirect operator at all. Conservative: malformed shapes count as File.
const Redirect = enum { none, dup, nul, file };

/// Classify unquoted `<`/`>` operators outside any quotes. A bare `&`
/// immediately before `>` (`&>file`, `&>>file`) is bash for "both streams
/// to file" — the host /bin/sh parses it, so the gate must too.
fn classifyRedirect(s: []const u8) Redirect {
    var q = Quotes{};
    var esc = false;
    var i: usize = 0;
    var worst = Redirect.none;
    // previous significant (non-space) char, for detecting `&>` units
    var prev_sig: ?u8 = null;
    while (i < s.len) {
        const c = s[i];
        if (esc) {
            esc = false;
            i += 1;
            continue;
        }
        switch (c) {
            '\\' => if (q.escapes()) {
                esc = true;
                i += 1;
                continue;
            },
            '\'' => {
                q.quote();
                i += 1;
                continue;
            },
            '"' => {
                q.dquote();
                i += 1;
                continue;
            },
            '$' => if (i + 1 < s.len and s[i + 1] == '\'' and q.dollar()) {
                i += 2; // consume the opening quote of `$'...'`
                continue;
            },
            '>', '<' => {
                if (!q.literal()) {
                    const op = c;
                    var j = i + 1;
                    // shape of the operator itself (before the target):
                    // `>>`, `>|`, `<>` always take a file operand
                    var shape = Redirect.file; // conservative default
                    if (j < s.len and
                        ((op == '>' and (s[j] == '>' or s[j] == '|')) or
                            (op == '<' and s[j] == '>')))
                    {
                        j += 1;
                    } else if (j < s.len and s[j] == '&') {
                        // `>&X` / `<&X`: fd target (digit/`-`) or file
                        j += 1;
                        shape = if (j < s.len and (std.ascii.isDigit(s[j]) or s[j] == '-'))
                            Redirect.dup
                        else
                            Redirect.file; // `>&file`: both streams to file
                    } else if (op == '>' and prev_sig == '&') {
                        // `&>X` (bash "both streams"; the `&` precedes the op)
                        shape = if (j < s.len and (std.ascii.isDigit(s[j]) or s[j] == '-'))
                            Redirect.dup
                        else
                            Redirect.file;
                    }
                    // target word (skip spaces; stop at metachars):
                    // /dev/null is the only explicitly harmless target
                    var k = j;
                    while (k < s.len and (s[k] == ' ' or s[k] == '\t')) k += 1;
                    const wstart = k;
                    while (k < s.len and std.mem.indexOfScalar(u8, " \t;|&<>()", s[k]) == null) k += 1;
                    if (std.mem.eql(u8, s[wstart..k], "/dev/null")) shape = .nul;
                    if (@backingInt(shape) > @backingInt(worst)) worst = shape;
                    i += 1;
                    prev_sig = op;
                    continue;
                }
            },
            ' ', '\t' => {
                i += 1;
                continue;
            },
            else => if (!q.literal()) {
                // quoted word content never forms a bare `&` operator
                // (`echo '&'>2` writes the file `2`, not `&>2`)
                prev_sig = c;
            },
        }
        i += 1;
    }
    return worst;
}

/// exec unmatched default for the file gate: Allow with no reason under
/// both flags, Deny-with-reason otherwise. `path` is null for a path-less
/// call.
fn unmatchedToolVerdict(self: *const Policy, path: ?PathView) ToolVerdict {
    return switch (execUnmatched(self)) {
        .allow => ToolVerdict.ok(.allow),
        else => ToolVerdict.deny(.{ .unmatched_in_exec = path orelse "." }),
    };
}

/// Protected-path test: component-wise, not prefix — `.gitignore` at the
/// repo root stays writable while `.git/HEAD` denies, and kabli must not
/// edit its own `$HOME/.kabli` audit trail.
fn isProtected(a: Allocator, abs: PathView, kabli_home: ?PathView) bool {
    // VCS internals: test the lexical path AND its canonical form, so a symlink
    // whose real target is inside.git/.hg/.svn (ws/link -> ws/.git) is caught
    // even though `abs` has no VCS component. Done BEFORE the home test (which
    // returns early when there is no home): a VCS hit needs no home.
    if (hasVcsComponent(abs)) return true;
    const nc = canonForCompare(proc_io, a, abs);
    const nbuf: PathView = switch (nc) {
        .ok, .missing => |b| blk: {
            var bb = b;
            defer bb.deinit(a);
            break :blk a.dupe(u8, bb.items) catch return true;
        },
        .oom, .denied => return true,
    };
    defer a.free(nbuf);
    if (hasVcsComponent(nbuf)) return true;
    const h = kabli_home orelse return false;
    const hc = canonForCompare(proc_io, a, h);
    const hbuf: PathView = switch (hc) {
        .ok, .missing => |b| blk: {
            var bb = b;
            defer bb.deinit(a);
            break :blk a.dupe(u8, bb.items) catch return true;
        },
        .oom, .denied => return true,
    };
    defer a.free(hbuf);
    return pathPrefixMatchFold(hbuf, nbuf);
}

/// True when any path component is a VCS-internal dir name.
fn hasVcsComponent(p: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, p, '/');
    while (it.next()) |c| {
        if (std.mem.eql(u8, c, ".git") or std.mem.eql(u8, c, ".hg") or
            std.mem.eql(u8, c, ".svn")) return true;
    }
    return false;
}

/// Path-prefix matching is component-wise, not a raw string prefix:
/// `/home/u/.kabli-backup` must NOT match prefix `/home/u/.kabli`.
fn pathPrefixMatch(prefix: []const u8, full: []const u8) bool {
    if (full.len < prefix.len) return false;
    if (!std.mem.eql(u8, full[0..prefix.len], prefix)) return false;
    return full.len == prefix.len or full[prefix.len] == '/';
}

/// On macOS volumes are usually case-insensitive, so a folder or file spelled
/// with different case is the same file (`KABLI_KEY` vs `kabli_key`). Fold the
/// basename (final component) only — whole-path folding is wrong on a
/// case-sensitive volume. On non-macOS this is a plain equality.
fn baseEql(a: []const u8, b: []const u8) bool {
    if (builtin.os.tag == .macos) return std.ascii.eqlIgnoreCase(a, b);
    return std.mem.eql(u8, a, b);
}

/// Canonical path equality: identical, or (macOS) equal but for the basename's
/// case. Both inputs are already canonical.
fn pathEq(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    if (builtin.os.tag != .macos) return false;
    const da = std.fs.path.dirname(a) orelse "";
    const db = std.fs.path.dirname(b) orelse "";
    if (!std.mem.eql(u8, da, db)) return false;
    return baseEql(std.fs.path.basename(a), std.fs.path.basename(b));
}

/// Component-wise prefix, with the macOS basename case-fold applied to the
/// last compared component so a walk dir spelled in another case still hits.
fn pathPrefixMatchFold(prefix: []const u8, full: []const u8) bool {
    if (builtin.os.tag != .macos) return pathPrefixMatch(prefix, full);
    if (full.len < prefix.len) return false;
    // compare all but the trailing component exactly; the tail case-insensitively
    const pl = std.fs.path.dirname(prefix) orelse return baseEql(prefix, std.fs.path.basename(full));
    const pb = std.fs.path.basename(prefix);
    if (full.len < pl.len or !std.mem.eql(u8, full[0..pl.len], pl)) return false;
    if (full.len == pl.len) return false;
    if (full[pl.len] != '/') return false;
    const rest = full[pl.len + 1 ..];
    const comp = rest[0 .. std.mem.indexOfScalar(u8, rest, '/') orelse rest.len];
    return baseEql(pb, comp);
}

/// Whether two paths name the same inode on the same filesystem. Hard links
/// share an inode; a path compare cannot see them. Missing/unstattable ⇒ false
/// (not a leak we can prove; the path compare already ran).
fn sameInode(io: std.Io, a: []const u8, b: []const u8) bool {
    // The key must be stat-able: if we cannot read its inode, fail CLOSED
    // (treat as "is the key") rather than silently disabling the check.
    const sa = statPath(io, a) orelse return true;
    // The target may legitimately not exist yet (a new write). An absent
    // target has no inode, so it cannot be a hard link of the key: safe.
    const sb = statPath(io, b) orelse return false;
    return sa.inode == sb.inode and sa.inode != 0;
}

fn statPath(io: std.Io, p: []const u8) ?std.Io.File.Stat {
    const d = std.Io.Dir.cwd();
    return d.statFile(io, p, .{ .follow_symlinks = true }) catch null;
}

/// True when a shell segment names the key file: the configured path appears
/// as a substring, OR the key's basename appears as a whole whitespace/quoted
/// token. Best effort (lexical); see the caller for the honest limit.
fn segNamesKey(seg: []const u8, key_path: []const u8) bool {
    if (key_path.len == 0) return false;
    if (std.mem.indexOf(u8, seg, key_path) != null) return true;
    const base = std.fs.path.basename(key_path);
    if (base.len == 0) return false;
    var it = std.mem.tokenizeAny(u8, seg, " \t\r\n\"'`;|&()<>=[]{},:");
    while (it.next()) |tok| {
        // compare basenames so `cat./kabli_key` and `cat /x/kabli_key` both hit
        if (std.mem.eql(u8, std.fs.path.basename(tok), base)) return true;
    }
    return false;
}

/// True when `path` (in either spelling form — see `pathAnyForm`) sits
/// under the deny glob's directory prefix (the bare prefix itself
/// included: `/secret` is under rule `/secret/*`).
fn underGlobDirPrefix(a: Allocator, glob: []const u8, cwd: PathView, path: PathView) Allocator.Error!bool {
    var n = try normLex(a, path);
    defer n.deinit(a);
    var out_list: std.ArrayList(u8) = .empty;
    try globDirPrefixInto(glob, &out_list, a);
    const prefix = out_list.items;
    defer out_list.deinit(a);
    if (prefix.len == 0) return false;
    const abs: []const u8 = n.items;
    if (pathPrefixMatch(prefix, abs)) return true;
    if (cwd.len != 0 and pathPrefixMatch(cwd, abs)) {
        const rest = abs[cwd.len..];
        const stripped = if (rest.len != 0 and rest[0] == '/') rest[1..] else rest;
        var rel_buf: std.ArrayList(u8) = .empty;
        defer rel_buf.deinit(a);
        try rel_buf.appendSlice(a, stripped);
        return pathPrefixMatch(prefix, rel_buf.items);
    }
    return false;
}

/// globDirPrefix with the allocator passed explicitly (keeps OOM
/// propagation visible at the call site instead of hiding it in a list).
fn globDirPrefixInto(glob: []const u8, out: *std.ArrayList(u8), a: Allocator) Allocator.Error!void {
    var flat: std.ArrayList(u8) = .empty;
    defer flat.deinit(a);
    var i: usize = 0;
    while (i < glob.len) : (i += 1) {
        if (glob[i] == '*' and i + 1 < glob.len and glob[i + 1] == '*') {
            try flat.append(a, '*');
            i += 1;
        } else {
            try flat.append(a, glob[i]);
        }
    }
    {
        const p2 = flat.items;
        const star2 = std.mem.indexOfScalar(u8, p2, '*') orelse p2.len;
        const head2 = p2[0..star2];
        const cut2 = std.mem.lastIndexOfScalar(u8, head2, '/') orelse 0;
        try out.appendSlice(a, head2[0..cut2]);
    }
}

/// The gate skips an empty segment (`decideVerdict`), so the loader must
/// too: every tool body ends in a newline, and counting that empty tail
/// would warn on 100% of tools and train the operator to ignore it.
pub fn segments(a: Allocator, cmd: []const u8) Allocator.Error![][]const u8 {
    const all = try splitSegments(a, cmd);
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(a);
    var live: usize = 0;
    for (all) |sg| {
        if (std.mem.trim(u8, sg.text, " \t\r\n").len == 0) continue;
        try out.append(a, sg.raw);
        live += 1;
    }
    // free the Seg allocations the caller no longer sees: `out` holds
    // raw slices owned by `all`; keep those, free the rest
    for (all) |sg| {
        const kept = blk: {
            for (out.items) |raw| {
                if (raw.ptr == sg.raw.ptr) break :blk true;
            }
            break :blk false;
        };
        if (!kept) a.free(sg.raw);
        a.free(sg.text);
    }
    a.free(all);
    // round-9 (r9 #5): the caller frees exactly the returned slice
    // (`defer a.free(segs)`); returning `out.items` made that free a
    // SUB-RANGE of the list's backing whenever it had grown with spare
    // capacity — an invalid free for any allocator that checks (the
    // sub-range contract class). toOwnedSlice hands over the allocation at
    // exactly items.len, so the free matches the allocation on every
    // allocator.
    return out.toOwnedSlice(a);
}

/// The tools whose calls the file gate decides. Each names a target on
/// disk, so each is what `[[policy.tool_rules]]` gates. `shell` is absent
/// on purpose: it is a command, decided by the command branch. 798.
pub const FILE_TOOLS = [_][]const u8{ "read_file", "write_file", "apply_patch", "grep", "read_skill" };

fn rank(d: Decision) u8 {
    return switch (d) {
        .allow => 0,
        .ask => 1,
        .deny => 2,
    };
}

/// One gate for both contexts; only the unmatched default differs.
/// Precedence is by VERB: deny > ask > allow, order-independent.
fn checkOneTool(self: *const Policy, tool: []const u8, cwd: PathView, path: PathView) ToolVerdict {
    return checkOneToolVerdict(self, tool, cwd, path);
}

/// The single-path gate, exposed so tests can drive one verdict directly.
pub fn checkOneToolPublicForTest(self: *const Policy, tool: []const u8, cwd: PathView, path: PathView) ToolVerdict {
    return checkOneToolVerdict(self, tool, cwd, path);
}

fn checkOneToolVerdict(self: *const Policy, tool: []const u8, cwd: PathView, path: PathView) ToolVerdict {
    // The symlink trap catches a MODEL-supplied path whose real target escapes
    // the workspace root. read_skill resolves a skill NAME to an
    // operator-configured path — not model-controlled — so a configured skill
    // outside the workspace (a shared skills dir) is not an escape attack and
    // must not trip the spelling gate. Policy rules still apply below.
    if (!std.mem.eql(u8, tool, "read_skill")) {
        const root_hint: []const u8 = self.root_canon orelse cwd;
        switch (symlinkTrap(proc_io, self.a, root_hint, path)) {
            .oom => return ToolVerdict.deny(.{ .oom_deny = "the symlink-trap resolution" }),
            .denied => {
                const owned = self.a.dupe(u8, path) catch return ToolVerdict.deny(.{ .oom_deny = "the symlink-trap resolution" });
                return ToolVerdict.deny(.{ .permission_denied = owned });
            },
            .none => {},
            .trap => |t| {
                // free the WHOLE allocation (allocatedSlice) — freeing the
                // items slice freed a sub-range of the capacity-sized buffer and
                // the safe allocator read it as corrupted metadata
                defer self.a.free(t.given.allocatedSlice());
                defer self.a.free(t.on_disk.allocatedSlice());
                // the deny outlives the trap buffers (the defer above) — own the bytes
                return ToolVerdict.deny(.{
                    .symlink_trap = .{
                        // owned empty slices on OOM — the trap buffers die with
                        // the defers above, and freeToolDeny would free the borrowed
                        // spellings again
                        .given = self.a.dupe(u8, t.given.items) catch @as([]const u8, ""),
                        .on_disk = self.a.dupe(u8, t.on_disk.items) catch @as([]const u8, ""),
                    },
                });
            },
        }
    }
    // the api_key_file is off-limits to EVERY tool, reads included, and
    // stays denied under yolo — the agent must not retrieve the key kabli
    // itself read at startup. A grep/dir walk on its parent is denied too.
    if (self.isKeyPath(tool, path)) return ToolVerdict.deny(.{ .key_file = self.key_path.? });
    var hit_ask = false;
    var hit_allow = false;
    var hit_deny: ?*const ToolRule = null;
    for (self.cfg.tool_rules) |*r| {
        // only "*" and the exact tool match; an EMPTY
        // tool name matches nothing (the Zig len!=0 guard inverted that
        // and made a degenerate rule match every tool)
        if (!std.mem.eql(u8, r.tool, "*") and !std.mem.eql(u8, r.tool, tool)) continue;
        if (r.path) |g| {
            // an OOM in path matching used to read "no match", which
            // skips a matched deny and lets the unmatched default decide
            // (allow under yolo+allow-unmatched). Deny rules match on
            // OOM; allow/ask rules fall through to the default.
            const m = pathAnyForm(self.a, g, cwd, path) catch std.mem.eql(u8, r.decision, "deny");
            // a path-suffixed deny glob (`/dir/*`) never lexically
            // matches the bare directory `/dir`, and the grep tool walks
            // a directory ROOT into every file under it
            // — `path:"/dir"` became a full read of everything `/dir/*`
            // denies (v12 control-leg leak: the hidden reference was
            // copied in while read_file/grep on the spelled files stayed
            // denied). Treat the subtree prefix as a hit for deny rules;
            // keep scanning (a later allow must not outrank a deny —
            // worst wins).
            const hit = m or (std.mem.eql(u8, r.decision, "deny") and
                underGlobDirPrefix(self.a, g, cwd, path) catch true);
            if (!hit) continue;
        }
        if (std.mem.eql(u8, r.decision, "deny")) {
            hit_deny = r;
            break;
        } else if (std.mem.eql(u8, r.decision, "ask")) {
            hit_ask = true;
        } else {
            hit_allow = true;
        }
    }
    if (hit_deny) |r|
        return ToolVerdict.deny(.{ .rule_deny = .{ .tool = r.tool, .path = r.path } });
    if (hit_ask)
        return ToolVerdict.ok(if (self.exec and self.yolo) Decision.allow else Decision.ask);
    if (hit_allow) return ToolVerdict.ok(.allow);
    if (self.exec) return unmatchedToolVerdict(self, path);
    // the unmatched default is the SAME triad the command gate
    // documents ("exec fails closed, yolo allows, repl/ACP ask") — the
    // old hardcoded.allow let an unmatched write_file run silently in a
    // non-yolo repl/acp session while the same session asked for
    // unmatched shell commands
    return ToolVerdict.ok(unmatched(self));
}

// L18 part-1 test battery — mirror of Each test owns an arena: deny-reason strings and session grants are allocator-owned and die with it, so no test needs to free verdict internals.

const testing = std.testing;

fn testCfg() PolicyCfg {
    return .{ .rules = &.{
        .{ .pattern = &.{ "git", "status" }, .decision = "allow" },
        .{ .pattern = &.{ "rm", "-rf", "/" }, .decision = "deny" },
        .{ .pattern = &.{"curl*"}, .decision = "ask" },
        .{ .pattern = &.{"cargo"}, .decision = "allow" },
    } };
}

fn toolCfg() PolicyCfg {
    return .{ .tool_rules = &.{
        .{ .tool = "read_file", .path = "src/*", .decision = "allow" },
        .{ .tool = "read_file", .path = "private/*", .decision = "deny" },
        .{ .tool = "write_file", .path = "secrets/*", .decision = "deny" },
        .{ .tool = "write_file", .decision = "ask" },
        .{ .tool = "*", .path = "docs/**", .decision = "allow" },
    } };
}

test "patterns are matched against the raw command tokens" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rules = [_]Rule{.{ .pattern = &.{ "shell", "wc" }, .decision = "allow" }};
    const prefixed: PolicyCfg = .{ .rules = &rules };
    var exec = try Policy.init(a, prefixed, false);
    _ = exec.forExec(false);
    try testing.expectEqual(Decision.deny, exec.decide("wc -l f"));
    const bare: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"wc"}, .decision = "allow" },
    } };
    var p = try Policy.init(a, bare, false);
    _ = p.forExec(false);
    try testing.expectEqual(Decision.allow, p.decide("wc -l f"));
}

test "prefix rules" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var p = try Policy.init(arena.allocator(), testCfg(), false);
    try testing.expectEqual(Decision.allow, p.decide("git status"));
    try testing.expectEqual(Decision.allow, p.decide("git status --short"));
    try testing.expectEqual(Decision.ask, p.decide("git push"));
    try testing.expectEqual(Decision.allow, p.decide("cargo test"));
    try testing.expectEqual(Decision.deny, p.decide("rm -rf /"));
    try testing.expectEqual(Decision.deny, p.decide("rm -rf / tmp"));
    try testing.expectEqual(Decision.ask, p.decide("curl -s https://x"));
    try testing.expectEqual(Decision.ask, p.decide("curlfoo"));
}

test "yolo and session" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var y = try Policy.init(a, .{}, true);
    try testing.expectEqual(Decision.allow, y.decide("anything"));
    var p = try Policy.init(a, .{}, false);
    try testing.expectEqual(Decision.ask, p.decide("echo hi"));
    try p.allowShellForSession("echo hi");
    try testing.expectEqual(Decision.allow, p.decide("echo hi"));
    try testing.expectEqual(Decision.ask, p.decide("echo hi there"));
}

// chunk 2: exec flag matrix, rule precedence, ANSI-C quotes, tool gate ----

fn expectRuleDeny(v: CmdVerdict) !void {
    try testing.expectEqual(Decision.deny, v.decision);
    const r = v.reason orelse return error.TestMissingReason;
    try testing.expect(std.meta.activeTag(r) == .rule_deny);
}

test "exec yolo still denies rule-less commands" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var p = try Policy.init(arena.allocator(), testCfg(), true);
    _ = p.forExec(false);
    try testing.expectEqual(Decision.deny, p.decide("something nobody rules on"));
}

test "allow unmatched never bypasses yolo" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var p = try Policy.init(arena.allocator(), testCfg(), false);
    _ = p.forExec(true);
    try testing.expectEqual(Decision.deny, p.decide("something nobody rules on"));
}

test "exec yolo allow unmatched opens the door" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var p = try Policy.init(arena.allocator(), testCfg(), true);
    _ = p.forExec(true);
    try testing.expectEqual(Decision.allow, p.decide("something nobody rules on"));
}

test "exec+yolo+allow-unmatched is the explicit double-flag opt-in " {
    // the pin: the unmatched-default allow needs BOTH --yolo and
    // --allow-unmatched on an exec run — an interactive repl cannot set
    // them, a single flag cannot, and every rule-decided exit (deny/ask/
    // redirect) still returns above. Doc pin, not behavior change.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // exec + yolo alone: still closed
    var one = try Policy.init(a, testCfg(), true);
    _ = one.forExec(false);
    try testing.expectEqual(Decision.deny, one.decide("something nobody rules on"));
    // exec + allow-unmatched alone: still closed
    var two = try Policy.init(a, testCfg(), false);
    _ = two.forExec(true);
    try testing.expectEqual(Decision.deny, two.decide("something nobody rules on"));
    // repl yolo (no exec): ask posture for file tools, allow only by yolo
    var three = try Policy.init(a, testCfg(), true);
    _ = three.forExec(false);
    three.exec = false;
    try testing.expectEqual(Decision.allow, three.decide("something nobody rules on"));
}

test "exec ask rules follow yolo" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var y = try Policy.init(a, testCfg(), true);
    _ = y.forExec(false);
    try testing.expectEqual(Decision.allow, y.decide("curl -s https://x"));
    var n = try Policy.init(a, testCfg(), false);
    _ = n.forExec(false);
    try testing.expectEqual(Decision.ask, n.decide("curl -s https://x"));
}

test "exec matched allow deny unchanged across flags" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const combos = [_]struct { yolo: bool, au: bool }{
        .{ .yolo = false, .au = false },
        .{ .yolo = true, .au = false },
        .{ .yolo = true, .au = true },
    };
    for (combos) |c| {
        var p = try Policy.init(a, testCfg(), c.yolo);
        _ = p.forExec(c.au);
        try testing.expectEqual(Decision.allow, p.decide("cargo test"));
        try testing.expectEqual(Decision.allow, p.decide("git status --short"));
        try testing.expectEqual(Decision.deny, p.decide("rm -rf / tmp"));
    }
}

test "a narrow deny beats a general allow written earlier" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"cargo"}, .decision = "allow" },
        .{ .pattern = &.{ "cargo", "publish" }, .decision = "deny" },
    } };
    var p = try Policy.init(a, c, false);
    try expectRuleDeny(p.decideVerdict("cargo publish"));
    try testing.expectEqual(Decision.allow, p.decide("cargo test"));
}

test "a matched ask beats a general allow" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"curl"}, .decision = "allow" },
        .{ .pattern = &.{ "curl", "-X", "POST" }, .decision = "ask" },
    } };
    var p = try Policy.init(a, c, false);
    try testing.expectEqual(Decision.ask, p.decide("curl -X POST https://x"));
    try testing.expectEqual(Decision.allow, p.decide("curl https://x"));
}

test "ansi c quotes cannot hide a denied segment" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, testCfg(), false);
    for ([_][]const u8{ "echo $'a\\'b'; rm -rf /", "echo $'a\\'b'; rm -rf / " }) |cmd| {
        const segs = try splitSegments(a, cmd);
        try testing.expect(segs.len >= 2);
        for (segs) |s| {
            a.free(s.raw);
            a.free(s.text);
        }
        a.free(segs);
        try expectRuleDeny(p.decideVerdict(cmd));
    }
}

test "unterminated ansi c quote is not allowed" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var p = try Policy.init(arena.allocator(), testCfg(), false);
    try testing.expect(p.decide("printf $'x\\'; rm -rf /") != .allow);
}

test "command substitution inside ansi c quotes is detected" {
    try testing.expect(hasUnquotedSubst("echo $'$(id)'"));
    try testing.expect(hasUnquotedSubst("echo $'`id`'"));
    try testing.expect(hasUnquotedSubst("echo $(id)"));
    try testing.expect(!hasUnquotedSubst("echo '$(id)'"));
}

test "metacharacters inside ansi c quotes stay literal" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const segs = try splitSegments(a, "echo $'a;b|c&d'");
    try testing.expectEqual(@as(usize, 1), segs.len);
    for (segs) |s| {
        a.free(s.raw);
        a.free(s.text);
    }
    a.free(segs);
    try testing.expectEqual(Redirect.none, classifyRedirect("echo $'a>b'"));
    try testing.expectEqual(Redirect.file, classifyRedirect("echo a>b"));
}

test "a matched deny is immune to every opt in" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"*"}, .decision = "allow" },
        .{ .pattern = &.{ "rm", "-rf", "/" }, .decision = "deny" },
        .{ .pattern = &.{ "curl", "-X", "POST" }, .decision = "deny" },
    } };
    var p = try Policy.init(a, c, true);
    _ = p.forExec(true);
    for ([_][]const u8{ "rm -rf /", "curl -X POST https://x" }) |cmd|
        try expectRuleDeny(p.decideVerdict(cmd));
}

test "tool rules deny binds repl allow does not gate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var r = try Policy.init(arena.allocator(), toolCfg(), false);
    try testing.expectEqual(Decision.deny, r.checkToolVerdict("read_file", "/work", &.{"/work/private/k"}).decision);
    try testing.expectEqual(Decision.allow, r.checkToolVerdict("read_file", "/work", &.{"/work/src/a.rs"}).decision);
    // grep has no rule: the unmatched default asks in repl
    try testing.expectEqual(Decision.ask, r.checkToolVerdict("grep", "/work", &.{"/work"}).decision);
}

// chunk 2: chained calls, redirects, protected paths ---------

test "chained commands each earn their verdict" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try Policy.init(a, testCfg(), false);
    for ([_][]const u8{
        "cargo test; rm -rf /",
        "cargo test && rm -rf /",
        "cargo test || rm -rf /",
        "cargo test | rm -rf /",
        "cargo test & rm -rf /",
    }) |cmd| try testing.expectEqual(Decision.deny, p.decide(cmd));
    try testing.expectEqual(Decision.allow, p.decide("cargo test; git status"));
    try testing.expectEqual(Decision.ask, p.decide("git status; frobnicate"));
    var e = try Policy.init(a, testCfg(), false);
    _ = e.forExec(false);
    try testing.expectEqual(Decision.deny, e.decide("git status; frobnicate"));
    try testing.expectEqual(Decision.allow, p.decide("git status ';'"));
}

test "redirect classifier" {
    const Row = struct { s: []const u8, r: Redirect };
    const table = [_]Row{
        .{ .s = "git status", .r = .none },
        .{ .s = "git status 2>&1", .r = .dup },
        .{ .s = "git status 2>/dev/null", .r = .nul },
        .{ .s = "git status > /dev/null", .r = .nul },
        .{ .s = "git status &> /dev/null", .r = .nul },
        .{ .s = "git status >&-", .r = .dup },
        .{ .s = "git status >&2", .r = .dup },
        .{ .s = "cat x > f", .r = .file },
        .{ .s = "cat x >> f", .r = .file },
        .{ .s = "cat x >| f", .r = .file },
        .{ .s = "cat x &> f", .r = .file },
        .{ .s = "cat x &>> f", .r = .file },
        .{ .s = "cat < in.txt", .r = .file },
        .{ .s = "cat <> f", .r = .file },
        .{ .s = "go build 2>err.txt", .r = .file },
        .{ .s = "go build 2> /tmp/x", .r = .file },
        .{ .s = "cat x >&file", .r = .file },
        .{ .s = "echo hi >", .r = .file }, // malformed: conservative
        .{ .s = "echo \">\"", .r = .none },
        .{ .s = "echo '>'", .r = .none },
        .{ .s = "echo \">\" > f", .r = .file },
        // a quoted `&` is word content, never the bash `&>` unit operator:
        // `echo '&'>2` writes to the file `2`, it does not dup fd 2
        .{ .s = "echo '&'>2", .r = .file },
        .{ .s = "echo \"&\">2", .r = .file },
        .{ .s = "echo 'x&y'>f", .r = .file },
    };
    for (table) |t| try testing.expectEqual(t.r, classifyRedirect(t.s));
}

test "quoted metacharacters are data in every segment" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"awk"}, .decision = "allow" },
        .{ .pattern = &.{"grep"}, .decision = "allow" },
        .{ .pattern = &.{"echo"}, .decision = "allow" },
    } };
    var p = try Policy.init(a, c, false);
    _ = p.forExec(false);
    for ([_][]const u8{
        "awk '$1 > 5' f",
        "awk 'BEGIN { for (i = 0; i < 3000; i++) print i }'",
        "grep -e '->' f",
        "echo \"a > b\"",
        "echo '$(id)' '`id`'",
        "echo a; awk '$1 < 2' f",
    }) |cmd| try testing.expectEqual(Decision.allow, p.decide(cmd));
    for ([_][]const u8{
        "awk '$1 > 5' f > out",
        "echo 'a' > f",
        "echo \"$(id)\"",
        "echo `id`",
        "echo a; echo '>' > f",
        "echo 'a > f", // unclosed quote keeps the stricter reading
    }) |cmd| try testing.expectEqual(Decision.deny, p.decide(cmd));
}

test "file redirect denies in exec" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var open = try Policy.init(a, testCfg(), true);
    _ = open.forExec(false);
    var wider = try Policy.init(a, testCfg(), true);
    _ = wider.forExec(true);
    var strict = try Policy.init(a, testCfg(), false);
    _ = strict.forExec(false);
    for ([_][]const u8{ "cargo test > /tmp/x", "cargo test >> /tmp/x", "cargo test &> /tmp/x" }) |cmd| {
        try testing.expectEqual(Decision.deny, open.decide(cmd));
        try testing.expectEqual(Decision.deny, wider.decide(cmd));
        try testing.expectEqual(Decision.deny, strict.decide(cmd));
    }
    for ([_][]const u8{ "cargo test 2>&1", "cargo test > /dev/null", "cargo test >&-" }) |cmd| {
        try testing.expectEqual(Decision.allow, open.decide(cmd));
        try testing.expectEqual(Decision.allow, strict.decide(cmd));
    }
    const repl = try Policy.init(a, testCfg(), false);
    try testing.expectEqual(Decision.ask, repl.decide("cargo test > /tmp/x"));
    try testing.expectEqual(Decision.allow, repl.decide("cargo test 2>&1"));
    try testing.expectEqual(Decision.ask, repl.decide("echo $(cat x > f)"));
    try testing.expectEqual(Decision.deny, strict.decide("echo $(cat x > f)"));
}

test "substitution and redirect are conservative" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const p = try Policy.init(arena.allocator(), testCfg(), false);
    try testing.expectEqual(Decision.ask, p.decide("echo $(rm -rf /)"));
    try testing.expectEqual(Decision.ask, p.decide("echo `rm -rf /`"));
    try testing.expectEqual(Decision.ask, p.decide("echo '$(not a command)'"));
    try testing.expectEqual(Decision.allow, p.decide("git status ${X}"));
    try testing.expectEqual(Decision.ask, p.decide("git status > /tmp/x"));
    try testing.expectEqual(Decision.ask, p.decide("cat /etc/passwd > /tmp/x"));
    try testing.expectEqual(Decision.ask, p.decide("git status 2>&1 | cat"));
    try testing.expectEqual(Decision.deny, p.decide("git status 2>&1; rm -rf /"));
}

test "protected paths deny file tools everywhere" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const repl = try Policy.init(a, .{}, false);
    try testing.expectEqual(Decision.deny, repl.checkToolVerdict("write_file", "/repo", &.{"/repo/.git/HEAD"}).decision);
    var exec = try Policy.init(a, .{}, true);
    _ = exec.forExec(true);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("apply_patch", "/repo", &.{"/repo/.git/HEAD"}).decision);
    // a read of the vcs dir has no rule: the unmatched default asks in
    // repl — it is not waved through, and it is not denied either
    try testing.expectEqual(Decision.ask, repl.checkToolVerdict("read_file", "/repo", &.{"/repo/.git/HEAD"}).decision);
    try testing.expectEqual(Decision.ask, repl.decide("git commit -m x"));
}

test "dotdot cannot escape the kabli home shield" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "/home/u/work/../.kabli/config.toml",
        "/home/u/work/x/../../.kabli/sessions/a.jsonl",
        "/home/u/.kabliX/../.kabli/config.toml",
    }) |bad| try testing.expect(isProtected(a, bad, "/home/u/.kabli"));
    for ([_][]const u8{
        "/home/u/work/../other/x.rs",
        "/home/u/work/../.github/workflows/ci.yml",
    }) |ok| try testing.expect(!isProtected(a, ok, "/home/u/.kabli"));
}

test "a literal vcs component binds regardless of trailing dotdot" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "/x/.git/../f", "/x/.hg/../f", "/x/.svn/../f" }) |bad|
        try testing.expect(isProtected(a, bad, "/home/u/.kabli"));
}

test "writing the audit trail through dotdot is denied in every mode" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (0..3) |i| {
        var p = try Policy.init(a, testCfg(), i != 0);
        if (i == 2) _ = p.forExec(true);
        p.setKabliHomeBorrowed("/home/u/.kabli");
        try testing.expectEqual(
            Decision.deny,
            p.checkToolVerdict("write_file", "/home/u/work", &.{"/home/u/work/../.kabli/config.toml"}).decision,
        );
    }
}

// chunk 3: ask survival, tables, globs -----------

test "a matched ask survives an unmatched neighbour under yolo" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: PolicyCfg = .{ .rules = &.{.{ .pattern = &.{ "git", "push" }, .decision = "ask" }} };
    const yolo = try Policy.init(a, c, true);
    try testing.expectEqual(Decision.ask, yolo.decide("git push"));
    try testing.expectEqual(Decision.ask, yolo.decide("git push; unlisted-cmd"));
    try testing.expectEqual(Decision.allow, yolo.decide("unlisted-cmd"));
    var exec = try Policy.init(a, c, true);
    _ = exec.forExec(true);
    try testing.expectEqual(Decision.allow, exec.decide("git push; unlisted-cmd"));
}

test "protected component match table" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "/repo/.git/HEAD",
        "/repo/.git/hooks/pre-commit",
        "/repo/sub/.hg/store",
        "/repo/.svn/entries",
        "/home/u/.kabli/sessions/x.jsonl",
        "/home/u/.kabli/config.toml",
    }) |bad| try testing.expect(isProtected(a, bad, "/home/u/.kabli"));
    for ([_][]const u8{
        "/repo/.gitignore",
        "/repo/src/main.rs",
        "/repo/.github/workflows/ci.yml",
        "/home/u/.kabli-backup/s.jsonl",
        "/home/u/other/s.jsonl",
    }) |ok| try testing.expect(!isProtected(a, ok, "/home/u/.kabli"));
    try testing.expect(!isProtected(a, "/home/u/.kabli/x", null));
}

test "argv0 basename answers to rules" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const p = try Policy.init(arena.allocator(), testCfg(), false);
    try testing.expectEqual(Decision.allow, p.decide("/usr/bin/cargo test"));
    try testing.expectEqual(Decision.deny, p.decide("/bin/rm -rf /"));
    try testing.expectEqual(Decision.ask, p.decide("/usr/bin/curl -s https://x"));
}

test "tool rule match and exec fallback" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exec = try Policy.init(a, toolCfg(), false);
    _ = exec.forExec(false);
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("read_file", "/work", &.{"/work/src/a.rs"}).decision);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("read_file", "/work", &.{"/work/private/k"}).decision);
    try testing.expectEqual(Decision.ask, exec.checkToolVerdict("write_file", "/work", &.{"/work/other.txt"}).decision);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("grep", "/work", &.{"/work"}).decision);
    var yolo = try Policy.init(a, toolCfg(), true);
    _ = yolo.forExec(false);
    try testing.expectEqual(Decision.allow, yolo.checkToolVerdict("write_file", "/work", &.{"/work/other.txt"}).decision);
    try testing.expectEqual(Decision.deny, yolo.checkToolVerdict("grep", "/work", &.{"/work"}).decision);
    var open = try Policy.init(a, toolCfg(), true);
    _ = open.forExec(true);
    try testing.expectEqual(Decision.allow, open.checkToolVerdict("grep", "/work", &.{"/work"}).decision);
}

test "empty paths fall to unmatched" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exec = try Policy.init(a, toolCfg(), false);
    _ = exec.forExec(false);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("check_snippet", "/work", &.{}).decision);
    var open = try Policy.init(a, toolCfg(), true);
    _ = open.forExec(true);
    try testing.expectEqual(Decision.allow, open.checkToolVerdict("check_snippet", "/work", &.{}).decision);
    const r = try Policy.init(a, toolCfg(), false);
    try testing.expectEqual(Decision.allow, r.checkToolVerdict("check_snippet", "/work", &.{}).decision);
}

test "multi path worst wins" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exec = try Policy.init(a, toolCfg(), false);
    _ = exec.forExec(false);
    try testing.expectEqual(
        Decision.deny,
        exec.checkToolVerdict("read_file", "/work", &.{ "/work/src/a.rs", "/work/private/k" }).decision,
    );
    try testing.expectEqual(
        Decision.ask,
        exec.checkToolVerdict("write_file", "/work", &.{ "/work/a.txt", "/work/b.txt" }).decision,
    );
}

test "path globs span dirs and alias doublestar" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exec = try Policy.init(a, toolCfg(), false);
    _ = exec.forExec(false);
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("grep", "/work", &.{"/work/docs/a/b.md"}).decision);
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("read_file", "/work", &.{"/work/src/a/b.rs"}).decision);
    const abs_rules: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .path = "/work/prod/*", .decision = "deny" },
    } };
    var exec2 = try Policy.init(a, abs_rules, false);
    _ = exec2.forExec(false);
    try testing.expectEqual(Decision.deny, exec2.checkToolVerdict("read_file", "/other/cwd", &.{"/work/prod/x"}).decision);
}

test "lexical spelling variants match rules" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exec = try Policy.init(a, toolCfg(), false);
    _ = exec.forExec(false);
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("read_file", "/work", &.{"/work/./src/a.rs"}).decision);
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("read_file", "/work", &.{"/work/a/../src/x.rs"}).decision);
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("read_file", "/work", &.{"/work/src/../src/y.rs"}).decision);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("read_file", "/work", &.{"/work/src/../../etc/passwd"}).decision);
    const n1 = try normLex(a, "/work/a/../../x");
    try testing.expectEqualStrings("/x", n1.items);
    const n2 = try normLex(a, "./src/f");
    try testing.expectEqualStrings("src/f", n2.items);
}

// chunk 4: symlink tree, empty pattern, glob, stacked optins ----

test "symlink outside tree denied despite allow rule" {
    // unix-only behaviors; this suite runs on unix
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var name_buf: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&name_buf, "/tmp/kabli-sym-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&path_buf, "{s}/work/src", .{base}));
    // `outside` is a SEPARATE root, so a link into it escapes the workspace.
    var obuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const obase = try std.fmt.bufPrint(&obuf, "/tmp/kabli-out-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, obase) catch {};
    defer cwd.deleteTree(io, obase) catch {};
    try cwd.createDirPath(io, obase);
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&path_buf, "{s}/secret", .{obase}), .data = "s" });
    try cwd.symLink(io, obase, try std.fmt.bufPrint(&path_buf, "{s}/work/src/link", .{base}), .{});
    // canonical base: /tmp -> /private/tmp would otherwise trip the check
    const canon = try cwd.realPathFileAlloc(io, base, a);
    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .path = "src/*", .decision = "allow" },
    } };
    // not even yolo + allow-unmatched rescues a symlink mismatch
    var exec = try Policy.init(a, cfg, true);
    _ = exec.forExec(true);
    try testing.expectEqual(
        Decision.deny,
        exec.checkToolVerdict("read_file", canon, &.{try std.fmt.bufPrint(&path_buf, "{s}/work/src/link/secret", .{canon})}).decision,
    );
    // write_file to a NEW path under the symlinked dir: existing parent
    // resolves through the link -> physical mismatch -> Deny
    try testing.expectEqual(
        Decision.deny,
        exec.checkToolVerdict("write_file", canon, &.{try std.fmt.bufPrint(&path_buf, "{s}/work/src/link/new.rs", .{canon})}).decision,
    );
    // clean path under src still allowed (no false positive)
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&path_buf, "{s}/work/src/clean.rs", .{base}), .data = "x" });
    try testing.expectEqual(
        Decision.allow,
        exec.checkToolVerdict("read_file", canon, &.{try std.fmt.bufPrint(&path_buf, "{s}/work/src/clean.rs", .{canon})}).decision,
    );
    // fully-nonexistent chain: nothing physical vs lexical -> lexical (Allow)
    try testing.expectEqual(
        Decision.allow,
        exec.checkToolVerdict("write_file", canon, &.{try std.fmt.bufPrint(&path_buf, "{s}/work/src/nope/deep.rs", .{canon})}).decision,
    );
    // BENIGN ALIAS: the same clean file, spelled through the lexical /tmp root
    // (which on macOS is a symlink to /private/tmp) must NOT trip the trap.
    try testing.expectEqual(
        Decision.allow,
        exec.checkToolVerdict("read_file", base, &.{try std.fmt.bufPrint(&path_buf, "{s}/work/src/clean.rs", .{base})}).decision,
    );
}

test "the api_key_file is denied to file tools even under yolo" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cwd = std.Io.Dir.cwd();
    var name_buf: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&name_buf, "/tmp/kabli-key-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(std.testing.io, base) catch {};
    defer cwd.deleteTree(std.testing.io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(std.testing.io, try std.fmt.bufPrint(&pb, "{s}/secrets", .{base}));
    // canonicalize so /tmp -> /private/tmp does not trip a spelling mismatch
    const key = try std.fmt.bufPrint(&pb, "{s}/secrets/kabli_key", .{base});
    try cwd.writeFile(std.testing.io, .{ .sub_path = key, .data = "k" });
    const sibling = try std.fmt.bufPrint(&pb, "{s}/secrets/notes.txt", .{base});
    try cwd.writeFile(std.testing.io, .{ .sub_path = sibling, .data = "x" });
    const canon = try cwd.realPathFileAlloc(std.testing.io, base, a);
    var kb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const kpath = try std.fmt.bufPrint(&kb, "{s}/secrets/kabli_key", .{canon});
    var sb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const spath = try std.fmt.bufPrint(&sb, "{s}/secrets/notes.txt", .{canon});
    var db: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dpath = try std.fmt.bufPrint(&db, "{s}/secrets", .{canon});

    // yolo + allow-unmatched: rules deny nothing, but the key path still denies
    var exec = try Policy.init(a, .{}, true);
    _ = exec.forExec(true);
    _ = exec.withKeyPath(kpath);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("read_file", canon, &.{kpath}).decision);
    // grep on the key's directory reaches the key file -> deny
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("grep", canon, &.{dpath}).decision);
    // a sibling file in the same dir is untouched (precision)
    try testing.expectEqual(Decision.allow, exec.checkToolVerdict("read_file", canon, &.{spath}).decision);
}

test "the api_key_file segment is denied to the shell even under yolo" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exec = try Policy.init(a, .{}, true);
    _ = exec.forExec(true);
    _ = exec.withKeyPath("/work/kabli_key");
    try testing.expectEqual(Decision.deny, exec.decide("cat /work/kabli_key"));
    try testing.expectEqual(Decision.deny, exec.decide("base64 /work/kabli_key"));
    try testing.expectEqual(Decision.deny, exec.decide("cd /work && cat kabli_key"));
    // unrelated commands still pass under yolo
    try testing.expectEqual(Decision.allow, exec.decide("echo hello"));
}

test "OOM in the trap never frees borrowed spellings " {
    // red state: the trap deny's dupe fallbacks `catch t.given.items` /
    // `catch t.on_disk.items` handed out slices of the trap buffers, which
    // the defers freed while the deny reason still pointed into them;
    // freeToolDeny then freed the interior pointers again.
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var name_buf: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&name_buf, "/tmp/kabli-sym43-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&path_buf, "{s}/work/src", .{base}));
    // `outside` is a SEPARATE root the link escapes to.
    var obuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const obase = try std.fmt.bufPrint(&obuf, "/tmp/kabli-out2-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, obase) catch {};
    defer cwd.deleteTree(io, obase) catch {};
    try cwd.createDirPath(io, obase);
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&path_buf, "{s}/secret", .{obase}), .data = "s" });
    try cwd.symLink(io, obase, try std.fmt.bufPrint(&path_buf, "{s}/work/src/link", .{base}), .{});
    const canon = try cwd.realPathFileAlloc(io, base, std.heap.page_allocator);
    defer std.heap.page_allocator.free(canon);
    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .path = "src/*", .decision = "allow" },
    } };
    const trap_path = try std.fmt.bufPrint(&path_buf, "{s}/work/src/link/secret", .{canon});
    var k: usize = 1;
    while (k <= 12) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), cfg, true) catch continue;
        defer fpp.deinit();
        _ = fpp.forExec(true);
        const v = fpp.checkToolVerdict("read_file", canon, &.{trap_path});
        if (v.reason) |r| try testing.expect(r == .symlink_trap or r == .oom_deny);
        freeToolDeny(&fpp, v.reason);
    }
}

test "OOM in the trap resolution fails closed, not rules-only (round-5)" {
    // red state: resolvePhysical OOM returned null and symlinkTrap read
    // that as "no trap", so the gate fell through to the rules with only
    // the lexical form matched — a fail-open inconsistent with own
    // discipline (isProtected denies on OOM). Every sweep index must come
    // back deny: a real trap, or an honest cannot-resolve refusal.
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var name_buf: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&name_buf, "/tmp/kabli-sym-r5-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&path_buf, "{s}/work/src", .{base}));
    // `outside` is a SEPARATE root the link escapes to.
    var obuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const obase = try std.fmt.bufPrint(&obuf, "/tmp/kabli-out2-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, obase) catch {};
    defer cwd.deleteTree(io, obase) catch {};
    try cwd.createDirPath(io, obase);
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&path_buf, "{s}/secret", .{obase}), .data = "s" });
    try cwd.symLink(io, obase, try std.fmt.bufPrint(&path_buf, "{s}/work/src/link", .{base}), .{});
    const canon = try cwd.realPathFileAlloc(io, base, std.heap.page_allocator);
    defer std.heap.page_allocator.free(canon);
    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .decision = "allow" },
    } };
    const trap_path = try std.fmt.bufPrint(&path_buf, "{s}/work/src/link/secret", .{canon});
    var k: usize = 1;
    while (k <= 12) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), cfg, true) catch continue;
        defer fpp.deinit();
        _ = fpp.forExec(true); // even yolo + allow-all must not pass a trap path on OOM
        const v = fpp.checkToolVerdict("read_file", canon, &.{trap_path});
        try testing.expectEqual(Decision.deny, v.decision);
        freeToolDeny(&fpp, v.reason);
    }
}

test "OOM in the protected check fails closed" {
    // red state: a normLex OOM in the protected-path loop `catch continue`d
    // past the check (the write ran under an allow rule) and isProtected's
    // own OOM reads read "not protected" — the session-dir blk read false
    // the same way. Every sweep index must come back deny.
    const allow_all: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .decision = "allow" },
    } };
    var pp = try Policy.init(std.heap.page_allocator, allow_all, false);
    defer pp.deinit();
    const p = &pp;
    _ = p.forExec(true); // even yolo+allow-unmatched must not open.kabli
    var kbuf: [512]u8 = undefined;
    const bad = try std.fmt.bufPrint(&kbuf, "{s}/settings.toml", .{p.kabli_home.?});
    var sbuf: [256]u8 = undefined;
    const sess = try std.fmt.bufPrint(&sbuf, "{s}/sessions", .{p.kabli_home.?});
    var k: usize = 1;
    while (k <= 16) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), allow_all, true) catch continue;
        defer fpp.deinit();
        _ = fpp.forExec(true);
        _ = fpp.withSessionDir(sess);
        const v = fpp.checkToolVerdict("write_file", "/w", &.{ bad, sess });
        try testing.expectEqual(Decision.deny, v.decision);
    }
}

test "OOM in rule path matching cannot open the gate" {
    // red state: pathAnyForm OOM read "no match", so a matched deny rule
    // was skipped and exec+yolo+allow-unmatched ran the write.
    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .path = "src/*", .decision = "deny" },
    } };
    var pp = try Policy.init(std.heap.page_allocator, cfg, true);
    defer pp.deinit();
    const p = &pp;
    _ = p.forExec(true);
    var k: usize = 1;
    while (k <= 16) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), cfg, true) catch continue;
        defer fpp.deinit();
        _ = fpp.forExec(true);
        const v = fpp.checkToolVerdict("read_file", "/w", &.{"/w/src/f"});
        try testing.expectEqual(Decision.deny, v.decision);
    }
}

test "empty pattern rule never matches" {
    // an empty pattern would match-everything (vacuous prefix)
    // without the guard
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: PolicyCfg = .{ .rules = &.{.{ .pattern = &.{}, .decision = "allow" }} };
    const p = try Policy.init(a, cfg, false);
    try testing.expectEqual(Decision.ask, p.decide("ls"));
}

test "glob" {
    try testing.expect(globMatch("*", "anything"));
    try testing.expect(globMatch("curl*", "curl -x"));
    try testing.expect(globMatch("git?tool", "gitXtool"));
    try testing.expect(globMatch("git?tool", "gitttool")); // ? eats a t, aligned
    try testing.expect(!globMatch("git?tool", "gitt1tool")); // length 9 != 8, no star
    try testing.expect(globMatch("a*b*c", "axxbyyc"));
    try testing.expect(!globMatch("ab", "abc"));
}

test "skill store unwritable even stacked optins" {
    // the agent's own skill store is audit-trail-
    // adjacent: write-class tools deny on $HOME/.kabli/** in repl AND
    // exec, immune to yolo and --allow-unmatched. Same-module struct
    // literal so no process-env mutation in a parallel test run.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const home = "/work-fake-home/.kabli";
    const target = "/work-fake-home/.kabli/skills/evil/SKILL.md";
    const cwd = "/work-fake-home/work";
    var stacked = try Policy.init(a, .{}, true);
    _ = stacked.forExec(true);
    stacked.setKabliHomeBorrowed(home);
    for ([_][]const u8{ "write_file", "apply_patch" }) |tool| {
        try testing.expectEqual(
            Decision.deny,
            stacked.checkToolVerdict(tool, cwd, &.{target}).decision,
        );
    }
    var repl = try Policy.init(a, .{}, false);
    repl.setKabliHomeBorrowed(home);
    try testing.expectEqual(
        Decision.deny,
        repl.checkToolVerdict("write_file", cwd, &.{target}).decision,
    );
    // reads of the store carry no rule: the unmatched default asks in
    // repl — the store stays reviewable through the ask prompt
    try testing.expectEqual(
        Decision.ask,
        repl.checkToolVerdict("read_file", cwd, &.{target}).decision,
    );
}

test "init derives kabli_home from the environment, like Policy::new" {
    // Policy.init sets kabli_home from config.kabliHome, so the protection
    // is live without any caller wiring. The value reads the real process
    // env (the path is environment-dependent; the "skill store" test above
    // hard-sets the field too).
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try Policy.init(a, .{}, false);
    const home = p.kabli_home orelse return error.TestUnexpectedResult; // HOME set in every test process
    try testing.expect(std.mem.endsWith(u8, home, ".kabli"));
    // the derived home is protected with no caller wiring at all
    const target = try a.print("{s}/config.toml", .{home});
    try testing.expectEqual(
        Decision.deny,
        p.checkToolVerdict("write_file", "/tmp", &.{target}).decision,
    );
}

// the Answer layer (/// The answer: a verdict plus operator-facing lines.
/// result of a `--how-to` probe. `verdict` is the first line, always one word;
/// `lines` are the explanation lines that follow it.
pub const Answer = struct {
    verdict: []const u8,
    lines: std.ArrayList([]const u8) = .empty,
    a: Allocator,

    pub fn init(a: Allocator, verdict: []const u8) Allocator.Error!Answer {
        return .{ .verdict = try a.dupe(u8, verdict), .a = a };
    }

    /// `add` mutates in place.
    pub fn add(self: *Answer, s: []const u8) Allocator.Error!void {
        try self.lines.append(self.a, try self.a.dupe(u8, s));
    }

    /// one formatted line into the answer block
    pub fn print(self: *Answer, comptime fmt: []const u8, args: anytype) Allocator.Error!void {
        try self.add(try self.a.print(fmt, args));
    }

    /// The full answer for the operator, verdict first.
    pub fn render(self: *const Answer, a: Allocator) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        try out.appendSlice(a, self.verdict);
        for (self.lines.items) |l| {
            try out.append(a, '\n');
            try out.appendSlice(a, l);
        }
        return out.toOwnedSlice(a);
    }

    pub fn deinit(self: *Answer) void {
        for (self.lines.items) |l| self.a.free(l);
        self.lines.deinit(self.a);
        self.a.free(self.verdict);
        self.verdict = "";
        self.lines = .empty;
    }
};

/// The config key a bare word names, and the section it belongs under. A
/// misplaced key is a hard error naming a list of fields the operator did not
/// write; this is the same fact in the direction they need: which header it
/// goes under.
fn keySection(word: []const u8) ?[]const u8 {
    for (config.TOP_SCALARS) |k| {
        if (std.mem.eql(u8, k, word)) {
            return "a top-level key: write it BEFORE any [table] header, directly in the config";
        }
    }
    for (config.TUNING_KEYS) |k| {
        if (std.mem.eql(u8, k, word)) {
            return "a [tuning] key: write it under the [tuning] header";
        }
    }
    return null;
}

/// Quote a pattern list the way the operator would write it.
fn patternDisplay(a: Allocator, pattern: []const []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.append(a, '[');
    for (pattern, 0..) |p, i| {
        if (i != 0) try out.appendSlice(a, ", ");
        try out.append(a, '"');
        try out.appendSlice(a, p);
        try out.append(a, '"');
    }
    try out.append(a, ']');
    return out.toOwnedSlice(a);
}

fn ruleSnippet(a: Allocator, rules: []const Rule) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    for (rules, 0..) |r, i| {
        if (i != 0) try out.append(a, '\n');
        const pd = try patternDisplay(a, r.pattern);
        defer a.free(pd);
        try out.print(a, "[[policy.rules]]\npattern = {s}\ndecision = \"{s}\"", .{ pd, r.decision });
    }
    return out.toOwnedSlice(a);
}

/// The rule that would allow this segment, as the operator should write it.
/// The program is the first word. A second word that is not a flag is taken
/// too, because the house example is a script path (`["sh", "/tools/x.sh"]`)
/// and a two-word pattern is still narrow.
fn allowRule(a: Allocator, seg: []const u8) Allocator.Error!Rule {
    var it = std.mem.tokenizeAny(u8, seg, " \t\r\n");
    const first = it.next() orelse "";
    var words: std.ArrayList([]const u8) = .empty;
    errdefer words.deinit(a);
    if (first.len != 0) try words.append(a, try a.dupe(u8, first));
    if (it.next()) |second| {
        if (second[0] != '-') try words.append(a, try a.dupe(u8, second));
    }
    return .{ .pattern = try words.toOwnedSlice(a), .decision = "allow" };
}

/// The near-miss that cost a team 25 model calls: a rule carrying the tool
/// name as its first element. `["shell", "wc"]` can never match `wc -l f`,
/// because the gate matches raw command tokens and a shell command has no
/// prefix. `["mcp",...]` is the exception and is NOT reported, because an
/// MCP label is built with that prefix, so such a rule is correct.
fn prefixNearMiss(cfg: *const PolicyCfg) ?Rule {
    for (cfg.rules) |r| {
        if (r.pattern.len != 0 and std.mem.eql(u8, r.pattern[0], "shell")) return r;
    }
    return null;
}

// how-to entry points
fn verdictWord(d: Decision) []const u8 {
    return switch (d) {
        .allow => "allow",
        .ask => "ask",
        .deny => "deny",
    };
}

/// `--how-to` for a shell command, decided in the exec context because
/// that is where an unmatched call costs a run its steps.
pub fn howToCommand(self: *const Policy, a: Allocator, cmd_in: []const u8) Allocator.Error!Answer {
    // A probe written `shell <cmd>` is accepted because that is how an
    // operator thinks of the call, and the leading word is not part of
    // the command the gate sees. Saying so is part of the answer.
    var cmd = std.mem.trim(u8, cmd_in, " \t\r\n");
    var quoted = false;
    if (std.mem.startsWith(u8, cmd, "shell ")) {
        cmd = std.mem.trim(u8, cmd["shell ".len..], " \t\r\n");
        quoted = true;
    }
    var ans = if (cmd.len == 0)
        try Answer.init(a, "empty")
    else
        try Answer.init(a, verdictWord(self.decideVerdict(cmd).decision));
    errdefer ans.deinit();
    if (cmd.len == 0) {
        try ans.add("give a command, e.g. --how-to 'wc -l f'");
        return ans;
    }
    if (quoted) {
        try ans.add("you typed a leading `shell`; the gate decides on the command alone, without the tool name.");
    }
    if (prefixNearMiss(&self.cfg)) |r| {
        const pd = try patternDisplay(a, r.pattern);
        defer a.free(pd);
        // tokens of the command, comma-joined, as the gate sees them
        var toks: std.ArrayList(u8) = .empty;
        defer toks.deinit(a);
        var it = std.mem.tokenizeAny(u8, cmd, " \t\r\n");
        while (it.next()) |t| {
            if (toks.items.len != 0) try toks.appendSlice(a, ", ");
            try toks.appendSlice(a, t);
        }
        try ans.print(
            \\your rule pattern = {s} can never match this command.
            \\ patterns are matched against the raw command tokens, and a shell command carries no "shell" prefix: `{s}` is decided as [{s}].
            \\ drop the leading "shell" from the pattern.
        , .{ pd, cmd, toks.items });
    }
    const v = self.decideVerdict(cmd);
    if (v.reason) |reason| {
        switch (reason) {
            .rule_deny => |rd| try ans.print(
                \\a rule with pattern [{s}] denies this segment; run a different command, or change the rule.
            , .{rd.pattern}),
            .redirect_to_file => |seg| {
                try ans.print("segment `{s}` writes a file through the shell.", .{seg.seg});
                try ans.add(
                    \\in exec that is denied whatever the rules say, because a shell redirect bypasses the file-tool gate.
                    \\ write the file with write_file or apply_patch, or give the program its own output flag (e.g. `-o FILE`).
                );
            },
            .unmatched => |u| {
                if (u.subst) {
                    try ans.print("segment `{s}` contains $() or backticks.", .{u.seg});
                    try ans.add(
                        \\a substitution never rule-matches, so no pattern will allow this segment.
                        \\ write it without $() or backticks, or put the work in a script and allow that one command.
                    );
                } else {
                    try ans.print("segment `{s}` matches no rule; exec denies unmatched commands by default.", .{u.seg});
                    const snip = try ruleSnippet(a, &.{try allowRule(a, u.seg)});
                    defer a.free(snip);
                    try ans.add(try a.print("to allow it:\n{s}", .{snip}));
                    try ans.add(
                        \\or run with --yolo, and with --allow-unmatched to cover commands that match nothing.
                    );
                }
            },
        }
    } else {
        switch (v.decision) {
            .allow => if (self.shell_open)
                try ans.add("shell mode is open: no policy gate on this command (explicit deny rules, the key-file check, the file-tool gate and MCP still apply).")
            else
                try ans.add("every segment matches a rule that allows it."),
            .ask => try ans.add(if (self.shell_open)
                \\a rule asks about this command. shell mode is open, so an unmatched command would run — but an explicit ask rule still asks: exec denies it automatically unless --yolo is set; from the repl or acp it prompts the human.
            else
                \\a rule asks about this command. in exec an ask is denied automatically unless --yolo is set; from the repl it prompts.
            ),
            .deny => try ans.add("denied."),
        }
    }
    return ans;
}

/// `--how-to` for a file-tool call, in the same shape the runtime denial
/// prints.
pub fn howToFileTool(self: *const Policy, a: Allocator, tool: []const u8, path: []const u8, cwd: PathView) Allocator.Error!Answer {
    // A real call resolves a relative path against the cwd before the
    // gate sees it (`tools/::resolve`). Deciding on the raw spelling
    // instead would report the symlink trap on every relative path,
    // because `src/` and the absolute form it resolves to are two
    // different strings — a wrong answer, not a stricter one.
    const resolved = if (std.fs.path.isAbsolute(path))
        (try pathClone(a, path)).items
    else
        try std.fs.path.join(a, &.{ cwd, path });
    defer a.free(resolved);
    const v = self.checkToolVerdict(tool, cwd, &.{resolved});
    var ans = try Answer.init(a, verdictWord(v.decision));
    errdefer ans.deinit();
    if (v.reason) |reason| {
        switch (reason) {
            .protected_path => |pp| try ans.print(
                \\`{s}` is protected: VCS internals, the kabli home and the session log are never writable by file tools.
            , .{pp}),
            .key_file => |kp| try ans.print(
                \\`{s}` is the API key file; kabli reads it at startup and never gives it back to the model's tools. No flag lifts this.
            , .{kp}),
            .symlink_trap => |st| try ans.print(
                \\`{s}` spells a different path than the disk holds (`{s}`); no rule lifts this.
            , .{ st.given, st.on_disk }),
            .oom_deny => |what| try ans.print(
                \\an allocation failed while {s}; the gate refuses rather than guess (retry, or free memory).
            , .{what}),
            .permission_denied => |pp| try ans.print(
                \\`{s}` cannot be resolved: a directory on the way is not readable or searchable by this process (permission denied).
            , .{pp}),
            .rule_deny => |rd| try ans.print(
                \\a tool_rule denies it (tool = {s}, path = {s}).
            , .{ rd.tool, rd.path orelse "*" }),
            .unmatched_in_exec => |ue| {
                try ans.add("no tool_rule matches, and exec denies file tools by default.");
                try ans.print(
                    \\to allow this tool for this path:
                    \\[[policy.tool_rules]]
                    \\tool = "{s}"
                    \\path = "{s}"
                    \\decision = "allow"
                    \\
                , .{ tool, ue });
                try ans.add(
                    \\the path glob is tried relative to the cwd first, then absolute, so a portable pattern like "src/*" works too.
                );
            },
            .repeat_loop => |rl| if (rl.same_digest) try ans.print(
                \\`{s}` already ran {d} times this turn with the same digest; that is the repeat guard, not a policy decision.
            , .{ rl.tool, rl.count }) else try ans.print(
                \\`{s}` already ran {d} times this turn with no write-capable call between the runs; that is the repeat guard, not a policy decision.
            , .{ rl.tool, rl.count }),
        }
    } else {
        try ans.add("a tool_rule matches and allows it.");
    }
    return ans;
}

/// `--how-to` for an operator text-tool BODY: every segment needs its own
/// rule, and this names the ones that are missing.
pub fn howToTextBody(self: *const Policy, a: Allocator, body: []const u8) Allocator.Error!Answer {
    // segments's RAW strings feed decide_verdict
    // [src: ]: quote-stripped text re-splits differently
    // and the shown segment is not what the operator wrote.
    const segs = try segments(a, body);
    defer a.free(segs);
    var uncovered: std.ArrayList([]const u8) = .empty;
    defer uncovered.deinit(a);
    for (segs) |seg| {
        const v = self.decideVerdict(seg);
        if (v.decision != .allow or v.reason != null) {
            try uncovered.append(a, seg);
        }
    }
    var ans = try Answer.init(a, if (uncovered.items.len == 0) "allow" else "deny");
    errdefer ans.deinit();
    try ans.print(
        \\a tool body is split like a shell line, and in exec EVERY segment needs its own [[policy.rules]] entry ({d} segment(s) here).
    , .{segs.len});
    for (uncovered.items) |s| {
        try ans.print("segment `{s}` needs:", .{s});
        const snip = try ruleSnippet(a, &.{try allowRule(a, s)});
        defer a.free(snip);
        try ans.add(snip);
    }
    return ans;
}

/// `--how-to` for an operator text-tool CALL. The body is the tool file's
/// own template, which only the tool itself knows, so the caller supplies
/// the renderer: rendering first is not a shortcut, it is the fact being
/// asked about, because the gate decides the rendered command.
pub fn howToTextCall(
    self: *const Policy,
    a: Allocator,
    name: []const u8,
    args_json: []const u8,
    render: *const fn (name: []const u8, args: *const std.json.Value, err: *[]const u8) ?[]const u8,
) (Allocator.Error || AnswerErr)!Answer {
    const parsed = std.json.parseFromSlice(std.json.Value, a, args_json, .{}) catch {
        return error.NotValidJson;
    };
    defer parsed.deinit();
    var err_msg: []const u8 = "";
    const rendered = render(name, &parsed.value, &err_msg) orelse {
        last_howto_render_err = a.print("no tool file named `{s}` is loaded. --how-to renders the call with the tool as loaded (tool_paths and --tool), so only a loaded tool can be answered about.", .{name}) catch "";
        return error.RenderFailed;
    };
    var body = try howToTextBody(self, a, rendered);
    errdefer body.deinit();
    // the rendered command goes first, before the per-segment verdicts
    var first: std.ArrayList(u8) = .empty;
    defer first.deinit(a);
    try first.print(a, "{s} renders this command:\n {s}", .{ name, rendered });
    const first_line = try first.toOwnedSlice(a);
    defer a.free(first_line);
    try body.lines.insert(a, 0, try a.dupe(u8, first_line));
    return body;
}

/// The whole `--how-to` dispatch: one probe, one answer, chosen by the
/// shape the probe has.
pub fn howTo(
    self: *const Policy,
    a: Allocator,
    probe_in: []const u8,
    cwd: PathView,
    render: *const fn (name: []const u8, args: *const std.json.Value, err: *[]const u8) ?[]const u8,
) (Allocator.Error || AnswerErr)!Answer {
    const probe = std.mem.trim(u8, probe_in, " \t\r\n");
    if (probe.len == 0) return error.EmptyProbe;
    // A config key is a bare word; asking where a key belongs is the same
    // question as asking what a command will do, and cheaper to answer.
    if (std.mem.indexOfAny(u8, probe, " \t\r\n") == null) {
        if (keySection(probe)) |section| {
            var ans = try Answer.init(a, "key");
            errdefer ans.deinit();
            try ans.print("`{s}` is {s}.", .{ probe, section });
            try ans.add(
                \\a key written after a [table] header belongs to that table, which is why a misplaced key fails naming a field list that looks unrelated.
            );
            return ans;
        }
    }
    // A tool call carries its arguments as JSON. Check this shape before
    // the command branch, so `web_fetch {...}` is read as a call and not
    // as a shell command with braces.
    if (std.mem.indexOfScalar(u8, probe, '{')) |brace| {
        // the JSON starts AT the brace, not after it
        const tail = probe[brace..];
        if (std.mem.indexOfScalar(u8, tail, '}') == null) {
            return error.UnclosedJson;
        }
        var head_it = std.mem.tokenizeAny(u8, probe[0..brace], " \t\r\n");
        var name: ?[]const u8 = null;
        while (head_it.next()) |w| name = w;
        if (name) |n| {
            return howToTextCall(self, a, n, tail, render);
        }
    }
    var it = std.mem.tokenizeAny(u8, probe, " \t\r\n");
    const first = it.next() orelse "";
    for (FILE_TOOLS) |ft| {
        if (std.mem.eql(u8, ft, first)) {
            const path = it.next() orelse ".";
            return howToFileTool(self, a, first, path, cwd);
        }
    }
    return howToCommand(self, a, probe);
}

/// Errors surfaced by the `--how-to` dispatch and the text-call branch.
pub const AnswerErr = error{
    NotValidJson,
    RenderFailed,
    UnclosedJson,
    EmptyProbe,
};

// (command visibility + denial text) ----

/// CmdVisibility — whether denial text may quote the command.
pub const CmdVisibility = enum {
    shown,
    /// the opaque visibility class (`opaque` is a Zig keyword)
    withheld,
};

fn echoCmd(vis: CmdVisibility, text: []const u8) []const u8 {
    return switch (vis) {
        .shown => text,
        // a text tool's rendered command can carry injected values: say we
        // will not quote it, and why.
        .withheld => "<withheld: this tool's output can contain injected values>",
    };
}

/// A shell command that shadows a first-class tool: the command name, the
/// tool to use instead, and the capability the tool already has — so the
/// deny teaches at the moment the model reaches for the shell.
const ShadowTool = struct { cmd: []const u8, tool: []const u8, hint: []const u8 };

/// The shadow table. Read/search commands only: writes through the shell are
/// already caught by the redirect_to_file variant, and the audit allowlist
/// (ls/head/tail/wc/diff) never reaches.unmatched, so it is absent here.
const shadow_tools = [_]ShadowTool{
    .{ .cmd = "grep", .tool = "grep", .hint = "it takes a directory, searches recursively, and has `max_matches` (no need for `| head`) — and its hits are already `file:line:text`" },
    .{ .cmd = "cat", .tool = "read_file", .hint = "pass `path` plus optional `offset`/`limit`" },
    .{ .cmd = "tee", .tool = "write_file", .hint = "writes go through path policy" },
};

/// shadowToolOf — the head word of a shell segment (first whitespace token,
/// with a leading path stripped to its basename, e.g. `/usr/bin/grep`), looked
/// up in the shadow table. Same tokenization decideSingle uses, so a redirect
/// fires for exactly the forms the rule matcher would have seen.
fn shadowToolOf(seg: []const u8) ?ShadowTool {
    var it = std.mem.tokenizeAny(u8, seg, " \t\r\n");
    const first = it.next() orelse return null;
    const word = if (std.mem.lastIndexOfScalar(u8, first, '/')) |i| first[i + 1 ..] else first;
    for (shadow_tools) |s| if (std.mem.eql(u8, s.cmd, word)) return s;
    return null;
}

/// cmd_deny_message — every refusal names its cause; a text
/// tool's body cannot be fixed by the model, and the message says so.
pub fn cmdDenyMessage(
    a: Allocator,
    label: []const u8,
    cmd: []const u8,
    vis: CmdVisibility,
    reason: ?CmdDeny,
) Allocator.Error![]const u8 {
    // GAP: the same doctrine as the file-tool denies — denies whose only
    // remedy is an operator action (a rule the model cannot add, a flag the
    // model cannot pass, or a file tool the model should have used instead)
    // carry one model-addressed line; a matched deny keeps its own advice.
    const stop_line = "\n You cannot change policy: tell the user and stop.";
    const r = reason orelse return a.print("{s}: blocked by policy", .{label});
    switch (r) {
        .rule_deny => |d| return a.print(
            "{s}: blocked by your policy rule.\n rule matches: {s}\n Run a different command, or ask the operator to change the rule.",
            .{ label, d.pattern },
        ),
        .redirect_to_file => |rd| return a.print(
            "{s}: blocked — this command writes a file through the shell.\n segment: {s}\n File tools are gated; shell redirects bypass that gate, so exec denies them.\n Write the file with write_file or apply_patch instead.{s}",
            .{ label, echoCmd(vis, rd.seg), stop_line },
        ),
        .unmatched => |u| {
            if (u.subst) {
                if (vis == .withheld) return a.print(
                    "{s}: blocked — this tool's command contains $() or backticks, which never match a policy rule.\n segment: {s}\n command: {s}\n The model cannot change this tool. The operator can move its body into a script and allow that one command, or rerun with --yolo --allow-unmatched.{s}",
                    .{ label, echoCmd(vis, u.seg), echoCmd(vis, cmd), stop_line },
                );
                return a.print(
                    "{s}: blocked — command substitution is never rule-matched.\n segment: {s}\n command: {s}\n Write it without $() or backticks, or add a rule for the outer command.{s}",
                    .{ label, echoCmd(vis, u.seg), echoCmd(vis, cmd), stop_line },
                );
            }
            if (shadowToolOf(u.seg)) |s| return a.print(
                "{s}: blocked — `{s}` through the shell is not allowed (the shell bypasses path policy).\n Use the `{s}` tool instead: {s}.\n To allow the shell command anyway, ask the operator to add a [[policy.rules]] entry with pattern = [\"{s}\"], decision = \"allow\".",
                .{ label, s.cmd, s.tool, s.hint, s.cmd },
            );
            return a.print(
                "{s}: blocked — no policy rule matches this command, and exec mode denies by default.\n command: {s}\n segment: {s}\n Add a [[policy.rules]] entry with pattern = [\"...\"], decision = \"allow\", or rerun with --yolo --allow-unmatched.{s}",
                .{ label, echoCmd(vis, cmd), echoCmd(vis, u.seg), stop_line },
            );
        },
    }
}

test "the shell gate still denies redirects and substitution in exec" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"echo"}, .decision = "allow" },
    } };
    var p = try Policy.init(a, cfg, false);
    p.exec = true;
    const v1 = p.decideVerdict("echo hi > f.txt");
    try testing.expectEqual(Decision.deny, v1.decision);
    try testing.expect(v1.reason != null and v1.reason.? == .redirect_to_file);
    const v2 = p.decideVerdict("echo $(boom)");
    try testing.expectEqual(Decision.deny, v2.decision);
    try testing.expect(v2.reason != null and v2.reason.?.unmatched.subst);
}

test "an ask-matched segment with a file redirect denies under exec (round-7)" {
    // red state: decideSingle returned.ask BEFORE consulting the
    // redirect classifier, and exec+yolo auto-allows matched asks
    // (:505-509) — `cat notes > /etc/passwd` with an ask rule on `cat`
    // wrote through the shell in the one mode that runs unattended. The
    // redirect deny is yolo-immune (:119-123) for asks the same as for
    // allows.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"cat"}, .decision = "ask" },
    } };
    var p = try Policy.init(a, cfg, true);
    p.exec = true;
    const v = p.decideVerdict("cat notes > /etc/passwd");
    try testing.expectEqual(Decision.deny, v.decision);
    try testing.expect(v.reason != null and v.reason.? == .redirect_to_file);
    // repl keeps the ask: the approval prompt shows the redirect
    var r = try Policy.init(a, cfg, false);
    r.exec = false;
    try testing.expectEqual(Decision.ask, r.decide("cat notes > /etc/passwd"));
}

test "the mcp gate variant ignores shell shape; the shell gate keeps it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{ "mcp", "t" }, .decision = "allow" },
    } };
    var p = try Policy.init(a, cfg, false);
    p.exec = true;
    // a bare-string argument renders without quotes (render_args), so a `>`
    // inside a model-supplied value lands unquoted in the gate text
    const label = "mcp t expression=a%20>%20b";
    // the shell-shaped gate denies it today: the data is read as a redirect
    try testing.expectEqual(Decision.deny, p.decideVerdict(label).decision);
    // the data-shaped gate must pass it
    const v = p.decideVerdictData(label);
    try testing.expectEqual(Decision.allow, v.decision);
}

test "operator-only exec denies carry the model stop-line; rule denies keep their advice" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const stop = "You cannot change policy";
    // redirect-to-file: the fix is a file tool, not a rule the model can add
    const m1 = try cmdDenyMessage(a, "shell", "echo hi > f.txt", .shown, .{ .redirect_to_file = .{ .seg = "> f.txt" } });
    try testing.expect(std.mem.indexOf(u8, m1, stop) != null);
    // substitution, withheld and shown
    const m2 = try cmdDenyMessage(a, "web", "cmd", .withheld, .{ .unmatched = .{ .seg = "$(x)", .subst = true } });
    try testing.expect(std.mem.indexOf(u8, m2, stop) != null);
    const m3 = try cmdDenyMessage(a, "shell", "cmd", .shown, .{ .unmatched = .{ .seg = "$(x)", .subst = true } });
    try testing.expect(std.mem.indexOf(u8, m3, stop) != null);
    // unmatched: the remedy is a rule the model cannot add
    const m4 = try cmdDenyMessage(a, "shell", "ls", .shown, .{ .unmatched = .{ .seg = "ls", .subst = false } });
    try testing.expect(std.mem.indexOf(u8, m4, stop) != null);
    // a matched deny keeps its own advice: run a different command
    const m5 = try cmdDenyMessage(a, "shell", "ls", .shown, .{ .rule_deny = .{ .pattern = "rm *" } });
    try testing.expect(std.mem.indexOf(u8, m5, stop) == null);
}

test "an unmatched shell command that shadows a tool redirects to the tool" {
    // a model reaches for shell `grep`/`cat`/`tee` for pipes and flags the
    // tool also offers; the deny should name the tool, not send it hunting
    // for a rule it cannot add. The tool resolves it, so the operator
    // stop-line must NOT appear.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // grep -> grep tool
    const g = try cmdDenyMessage(a, "shell", "grep -n foo src", .shown, .{ .unmatched = .{ .seg = "grep -n foo src", .subst = false } });
    try testing.expect(std.mem.indexOf(u8, g, "`grep` tool") != null);
    try testing.expect(std.mem.indexOf(u8, g, "recursive") != null);
    // cat -> read_file, tee -> write_file
    const c = try cmdDenyMessage(a, "shell", "cat src/a.zig", .shown, .{ .unmatched = .{ .seg = "cat src/a.zig", .subst = false } });
    try testing.expect(std.mem.indexOf(u8, c, "read_file") != null);
    const t = try cmdDenyMessage(a, "shell", "tee out.txt", .shown, .{ .unmatched = .{ .seg = "tee out.txt", .subst = false } });
    try testing.expect(std.mem.indexOf(u8, t, "write_file") != null);
    // basename form redirects the same
    const b = try cmdDenyMessage(a, "shell", "/usr/bin/grep -n foo src", .shown, .{ .unmatched = .{ .seg = "/usr/bin/grep -n foo src", .subst = false } });
    try testing.expect(std.mem.indexOf(u8, b, "`grep` tool") != null);
    // a non-shadow command keeps the rule advice and the stop-line
    const ls = try cmdDenyMessage(a, "shell", "ls", .shown, .{ .unmatched = .{ .seg = "ls", .subst = false } });
    try testing.expect(std.mem.indexOf(u8, ls, "[[policy.rules]]") != null);
    // substitution stays a substitution deny, never a redirect
    const sub = try cmdDenyMessage(a, "shell", "grep $(x)", .shown, .{ .unmatched = .{ .seg = "grep $(x)", .subst = true } });
    try testing.expect(std.mem.indexOf(u8, sub, "substitution") != null);
}

test "a session grant answers regardless of path order" {
    // +269 — both sides of the (tool, paths) key are sorted,
    // so replaying a granted call with its arguments in another order
    // cannot make an identical call look new.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, .{}, false);
    try p.allowToolForSession("write_file", &.{ "/work/b.txt", "/work/a.txt" });
    try testing.expect(p.isToolAllowedForSession("write_file", &.{ "/work/a.txt", "/work/b.txt" }));
    try testing.expect(p.isToolAllowedForSession("write_file", &.{ "/work/b.txt", "/work/a.txt" }));
    // a different path is a different call
    try testing.expect(!p.isToolAllowedForSession("write_file", &.{ "/work/a.txt", "/work/c.txt" }));
}

test "a session-dir sibling is not the audit trail" {
    // norm_lex(p).starts_with(norm_lex(d)) is
    // component-wise: /x/sessions-old must not read as inside /x/sessions.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, .{}, false);
    _ = p.withSessionDir("/x/sessions");
    // the real audit trail stays denied
    try testing.expectEqual(
        Decision.deny,
        p.checkToolVerdict("write_file", "/x", &.{"/x/sessions/log/1.json"}).decision,
    );
    // a sibling whose name merely extends the dir string is NOT the
    // trail: it does not deny — the unmatched default asks in repl
    try testing.expectEqual(
        Decision.ask,
        p.checkToolVerdict("write_file", "/x", &.{"/x/sessions-old/notes.txt"}).decision,
    );
}

test "a cwd that is a string prefix of a sibling does not widen rules" {
    // strip_prefix is component-wise: cwd /work/a must not
    // turn /work/ab/x into the relative candidate ab/x... wait, it must
    // NOT strip at all, so the glob sees the absolute path only.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "read_file", .path = "b*", .decision = "deny" },
    } };
    const p = try Policy.init(a, cfg, false);
    // cwd=/work/a, path=/work/ab/f: the bogus strip would yield "b/f"
    // and deny; component-wise there is no strip, so the glob matches
    // neither "b*" nor the absolute form — the verdict is the unmatched
    // ask, not the deny a bogus strip would produce
    try testing.expectEqual(
        Decision.ask,
        checkOneToolPublicForTest(&p, "read_file", "/work/a", "/work/ab/f").decision,
    );
    // the real strip still works: cwd=/work, path=/work/b/f matches "b*"
    try testing.expectEqual(
        Decision.deny,
        checkOneToolPublicForTest(&p, "read_file", "/work", "/work/b/f").decision,
    );
}

test "segments drops the empty tail a tool body ends with" {
    // the gate skips empty segments, so the loader
    // must too; counting the newline tail would warn on 100% of tools.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one = try segments(a, "echo hi\n");
    defer a.free(one);
    try testing.expectEqual(@as(usize, 1), one.len);
    try testing.expectEqualStrings("echo hi", std.mem.trimEnd(u8, one[0], " \t\r\n"));
    const two = try segments(a, "git add. && git commit\n");
    defer a.free(two);
    try testing.expectEqual(@as(usize, 2), two.len);
}

test "an unmatched file tool asks in repl and allows under yolo" {
    // red state: the file gate hardcoded.allow for the unmatched
    // default in non-exec contexts, while the command gate's documented
    // triad ("exec fails closed, yolo allows, repl/ACP ask") asks. In a
    // non-yolo repl/acp session an unmatched write_file ran silently
    // while the same session asked for unmatched shell commands —
    // backwards. The gate now consults the same triad.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg: PolicyCfg = .{ .tool_rules = &.{} };
    const p = try Policy.init(a, cfg, false);
    try testing.expectEqual(Decision.ask, checkOneToolPublicForTest(&p, "write_file", "/w", "/w/f").decision);
    try testing.expectEqual(Decision.ask, checkOneToolPublicForTest(&p, "read_file", "/w", "/w/f").decision);
    // yolo keeps the allow
    const py = try Policy.init(a, cfg, true);
    try testing.expectEqual(Decision.allow, checkOneToolPublicForTest(&py, "write_file", "/w", "/w/f").decision);
}

test "an empty tool name in a rule matches nothing" {
    // only "*" and the exact tool match. A rule with
    // an empty tool must not become a catch-all. With exec false and no
    // yolo the unmatched default is ask, so "matched nothing" reads
    // as ask: the proof is that the OTHER rule still fires beside it.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the empty rule alone fires on nothing: both tools fall through
    // to the unmatched default
    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "", .decision = "deny" },
    } };
    const p = try Policy.init(a, cfg, false);
    try testing.expectEqual(Decision.ask, checkOneToolPublicForTest(&p, "read_file", "/w", "/w/f").decision);
    try testing.expectEqual(Decision.ask, checkOneToolPublicForTest(&p, "write_file", "/w", "/w/f").decision);
    // beside a real rule, the real rule still works and the empty one
    // neither widens nor shadows it
    const cfg2: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "", .decision = "deny" },
        .{ .tool = "write_file", .decision = "deny" },
        .{ .tool = "read_file", .decision = "allow" },
    } };
    const p2 = try Policy.init(a, cfg2, false);
    try testing.expectEqual(Decision.deny, checkOneToolPublicForTest(&p2, "write_file", "/w", "/w/f").decision);
    try testing.expectEqual(Decision.allow, checkOneToolPublicForTest(&p2, "read_file", "/w", "/w/f").decision);
}

test "the gate fails closed when the command split cannot allocate" {
    // the operator decision (batch 2): a split OOM is routed as one
    // unmatched segment — exec denies, repl asks. The old shape returned
    //.ok(.allow): an allocation failure silently opened the gate.
    var fail = std.testing.FailingAllocator.init(std.heap.page_allocator, .{ .fail_index = 0 });
    const a = fail.allocator();
    var pp = try Policy.init(std.heap.page_allocator, .{}, false);
    defer pp.deinit();
    const p = &pp;
    _ = p.forExec(false);
    try testing.expectEqual(Decision.deny, p.decideWithAllocatorForTest(a, "git status && rm -rf /"));
    var repl = try Policy.init(std.heap.page_allocator, .{}, false);
    defer repl.deinit();
    try testing.expectEqual(Decision.ask, repl.decideWithAllocatorForTest(a, "git status"));
}

test "OOM in the gate never frees borrowed segment bytes: miss" {
    // red state: the miss dupe fallback `catch u.seg` stored a slice INTO
    // the segs allocation; the allow/ask exit freed it while the segs
    // defer freed the same region again — invalid free, OOM only. The
    // red run panics the binary at the corrupting index (Invalid free);
    // the green run sweeps every index clean — the runner's leak check on
    // the testing allocator is the corruption+leak verdict.
    var pp = try Policy.init(std.heap.page_allocator, .{}, false);
    defer pp.deinit();
    const p = &pp;
    _ = p.forExec(false); // repl: the unmatched default asks
    var k: usize = 1;
    while (k <= 16) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), .{}, false) catch continue;
        defer fpp.deinit();
        const v = fpp.decideVerdict("git status");
        // the unmatched routing never opens the gate, whatever OOM hit
        try testing.expect(v.decision == .ask or v.decision == .deny);
        freeCmdDeny(&fpp, v.reason);
    }
}

test "OOM in the gate never frees borrowed segment bytes: deny" {
    // red state: the redirect-to-file dupe fallback `catch
    // r.redirect_to_file.seg` handed the consumer a slice into the segs
    // allocation after the defer had freed it; freeCmdDeny then freed the
    // interior pointer again. Same sweep, deny path.
    const cfg: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"echo"}, .decision = "allow" },
    } };
    var pp = try Policy.init(std.heap.page_allocator, cfg, false);
    defer pp.deinit();
    const p = &pp;
    _ = p.forExec(false);
    var k: usize = 1;
    while (k <= 16) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), cfg, false) catch continue;
        defer fpp.deinit();
        const v = fpp.decideVerdict("echo hi > f.txt");
        try testing.expect(v.decision != .allow);
        freeCmdDeny(&fpp, v.reason);
    }
}

test "HEADLINE: key_path spelling alias cannot bypass the key guard (macOS /var vs /private/var)" {
    // The hole: isKeyPath compared lexical spellings, so a key stored as
    // /var/...  and a request for /private/var/... (the same file on macOS)
    // were different strings and the read was NOT denied. This test must
    // FAIL on the old code and pass once the guard compares canonical paths.
    const b = @import("builtin");
    if (b.os.tag != .macos) return error.SkipZigTest; // the alias is macOS-only
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cwd = std.Io.Dir.cwd();
    // $TMPDIR is /var/folders/.../T/ on macOS — its lexically-spelled path is
    // the alias; realpath yields /private/var/.... That is exactly the pair.
    const tmp_env: []const u8 = if (std.c.getenv("TMPDIR")) |z| std.mem.span(z) else "/tmp";
    const tmp_trim = std.mem.trimEnd(u8, tmp_env, "/");
    var name_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const base = try std.fmt.bufPrint(&name_buf, "{s}/kabli-alias-{d}", .{ tmp_trim, std.Thread.getCurrentId() });
    cwd.deleteTree(std.testing.io, base) catch {};
    defer cwd.deleteTree(std.testing.io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(std.testing.io, try std.fmt.bufPrint(&pb, "{s}/s", .{base}));
    // write the key via the LEXICAL /var spelling (works on macOS)
    var wb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.writeFile(std.testing.io, .{ .sub_path = try std.fmt.bufPrint(&wb, "{s}/s/kabli_key", .{base}), .data = "k" });
    // the physical (/private/var) spelling of the same file
    const canondir = try cwd.realPathFileAlloc(std.testing.io, try std.fmt.bufPrint(&pb, "{s}/s", .{base}), a);
    var cb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const canon_key = try std.fmt.bufPrint(&cb, "{s}/kabli_key", .{canondir});
    var lb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const lexical_key = try std.fmt.bufPrint(&lb, "{s}/s/kabli_key", .{base});

    var exec = try Policy.init(a, .{}, true);
    _ = exec.forExec(true);
    // store the LEXICAL spelling, request the CANONICAL one
    _ = exec.withKeyPath(lexical_key);
    try testing.expectEqual(Decision.deny, exec.checkToolVerdict("read_file", canondir, &.{canon_key}).decision);
    // and the reverse: store canonical, request lexical
    var exec2 = try Policy.init(a, .{}, true);
    _ = exec2.forExec(true);
    _ = exec2.withKeyPath(canon_key);
    try testing.expectEqual(Decision.deny, exec2.checkToolVerdict("read_file", canondir, &.{lexical_key}).decision);
}

test "key guard: symlink to the key, and .. / ./ spellings, are denied (read and write)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var nb: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/kabli-kguard-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&pb, "{s}/s", .{base}));
    const key = try std.fmt.bufPrint(&pb, "{s}/s/kabli_key", .{base});
    try cwd.writeFile(io, .{ .sub_path = key, .data = "k" });
    const canon = try cwd.realPathFileAlloc(io, base, a);
    var kb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const ckey = try std.fmt.bufPrint(&kb, "{s}/s/kabli_key", .{canon});

    // a symlink inside the workspace pointing at the key
    var lb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const link = try std.fmt.bufPrint(&lb, "{s}/peek", .{canon});
    try cwd.symLink(io, ckey, link, .{});

    var pol = try Policy.init(a, .{}, true);
    _ = pol.forExec(true);
    _ = pol.withRootCanon(canon);
    _ = pol.withKeyPath(ckey);
    // through the symlink
    try testing.expectEqual(Decision.deny, pol.checkToolVerdict("read_file", canon, &.{link}).decision);
    //.. /. spellings of the key
    var db: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dotdot = try std.fmt.bufPrint(&db, "{s}/s/../s/./kabli_key", .{canon});
    try testing.expectEqual(Decision.deny, pol.checkToolVerdict("read_file", canon, &.{dotdot}).decision);
    // write side reaches the key too
    try testing.expectEqual(Decision.deny, pol.checkToolVerdict("write_file", canon, &.{ckey}).decision);
    try testing.expectEqual(Decision.deny, pol.checkToolVerdict("apply_patch", canon, &.{ckey}).decision);
}

test "key guard: a hard link to the key (other name) is denied by inode" {
    const b = @import("builtin");
    if (b.os.tag == .windows) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var nb: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/kabli-hl-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, base);
    const key = try std.fmt.bufPrint(&pb, "{s}/kabli_key", .{base});
    try cwd.writeFile(io, .{ .sub_path = key, .data = "k" });
    const canon = try cwd.realPathFileAlloc(io, base, a);
    var kb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const ckey = try std.fmt.bufPrint(&kb, "{s}/kabli_key", .{canon});
    // a hard link with an unrelated name
    var hb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const hard = try std.fmt.bufPrint(&hb, "{s}/notes.txt", .{canon});
    std.Io.Dir.hardLink(std.Io.Dir.cwd(), ckey, std.Io.Dir.cwd(), hard, io, .{}) catch return error.SkipZigTest;
    const nl = config.keyFileNlink(ckey, io) orelse return error.SkipZigTest;
    var pol = try Policy.init(a, .{}, true);
    _ = pol.forExec(true);
    _ = pol.withRootCanon(canon);
    _ = pol.withKeyPath(ckey);
    _ = pol.withKeyNlink(nl);
    try testing.expectEqual(Decision.deny, pol.checkToolVerdict("read_file", canon, &.{hard}).decision);
}

test "hash: /privatefoo is not inside root /foo (component boundary)" {
    // the containment check is component-wise, not a raw string prefix
    try testing.expect(!pathPrefixMatchFold("/foo", "/privatefoo/bar"));
    try testing.expect(!pathPrefixMatch("/foo", "/foobar"));
    try testing.expect(pathPrefixMatch("/foo", "/foo/bar"));
}

test "shell key guard is best-effort: the /private spelling of the key is NOT caught (documents the limit)" {
    // This records the honest boundary in code: the shell segment check is
    // lexical/basename. On macOS a key stored as /var/... and cat'd as
    // /private/var/... is the same file but a different string, and this
    // substring/basename check does not see it. The kernel-sandbox follow-up
    // (a separate uid / broker) is the real boundary; if it lands, this test
    // flips to expecting a deny.
    const stored = "/var/secret/kabli_key";
    try testing.expect(!segNamesKey("cat /private/var/secret/other_name", stored)); // different basename
    // the basename alone IS caught regardless of directory spelling:
    try testing.expect(segNamesKey("cat /private/var/secret/kabli_key", stored));
    try testing.expect(segNamesKey("cat kabli_key", stored));
}

test "macOS dir-case: realpath returns on-disk spelling so canonical compare agrees (measurement)" {
    // Reviewer 7: on a case-insensitive volume the DIRECTORY case can differ
    // too. realpath returns the on-disk spelling, so two spellings of the same
    // existing dir canonicalize equal. This is a measurement on the host: on a
    // case-SENSITIVE volume the two paths are genuinely different files and
    // this is skipped.
    const b = @import("builtin");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var nb: [96]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/kabli-case-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&pb, "{s}/Work", .{base}));
    var ub: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const lower = try std.fmt.bufPrint(&ub, "{s}/work", .{base});
    // Does a lowercase spelling resolve to the same dir on this volume?
    const lr = cwd.realPathFileAlloc(io, lower, a) catch {
        if (b.os.tag == .macos) return error.SkipZigTest; // case-sensitive APFS
        return error.SkipZigTest;
    };
    var wb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const wr = try cwd.realPathFileAlloc(io, try std.fmt.bufPrint(&wb, "{s}/Work", .{base}), a);
    // If both resolve, realpath normalizes the case → canonical forms agree.
    try testing.expect(std.mem.eql(u8, lr, wr));
}

test "the macOS /private alias handling is inert on non-macOS targets" {
    // Reviewer 13: on a Linux (container) target a literal /private/var path is
    // a real path, NOT an alias of /var. pathEq/baseEql fold only on macOS, so
    // on Linux these must compare distinct. On this macOS host the branch is
    // the opposite; the assertion documents the intended cross-platform rule.
    const b = @import("builtin");
    if (b.os.tag == .macos) {
        // macOS: a /var vs /private/var pair is the same file; baseEql folds
        // only case, not the prefix — the canonicalization (realpath) is what
        // unifies them, so plain string compare here still differs.
        try testing.expect(!pathEq("/var/x", "/private/var/x"));
    } else {
        try testing.expect(!pathEq("/var/x", "/private/var/x"));
    }
}

test "shell key guard: --file= and bracket splittings reach the key basename" {
    const key = "/srv/secret/kabli_key";
    // plain
    try testing.expect(segNamesKey("cat /srv/secret/kabli_key", key));
    // --file=<path> style (the '=' must split the token)
    try testing.expect(segNamesKey("tool --file=/srv/secret/kabli_key", key));
    // bracket/brace contexts
    try testing.expect(segNamesKey("run [/srv/secret/kabli_key]", key));
    // basename-only token still hits
    try testing.expect(segNamesKey("cat kabli_key", key));
    // an unrelated path with a different basename does not
    try testing.expect(!segNamesKey("cat /srv/secret/notes.txt", key));
}

test "isProtected: a symlink whose real target is inside .git is protected" {
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var nb: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/kabli-vcs-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&pb, "{s}/.git", .{base}));
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&pb, "{s}/.git/HEAD", .{base}), .data = "ref" });
    var tb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var sb2: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.symLink(io, try std.fmt.bufPrint(&tb, "{s}/.git", .{base}), try std.fmt.bufPrint(&sb2, "{s}/link", .{base}), .{});
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var lb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const link_head = try std.fmt.bufPrint(&lb, "{s}/link/HEAD", .{base});
    //... but isProtected resolves it (canonical target is inside.git) and denies
    try testing.expect(!hasVcsComponent(link_head));
    try testing.expect(isProtected(a, link_head, null));
    // direct lexical.git denies too
    try testing.expect(isProtected(a, try std.fmt.bufPrint(&lb, "{s}/.git/HEAD", .{base}), null));
}

test "realPath is tri-state: existing resolves, absent is enoent (not a resolution failure)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var nb: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/kabli-rp-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, base);
    // existing path resolves
    switch (realPath(io, a, base)) {
        .resolved => |c| {
            var cc = c;
            cc.deinit(a);
        },
        else => return error.TestUnexpectedResult,
    }
    // absent path is.enoent, not.oom (so callers walk up rather than fail closed)
    switch (realPath(io, a, try std.fmt.bufPrint(&pb, "{s}/does-not-exist", .{base}))) {
        .enoent => {},
        else => return error.TestUnexpectedResult,
    }
}

test "unreadable directory reports permission denied, not OOM" {
    // An EACCES from realpath used to be reported as "an allocation failed
    // while the symlink-trap resolution". It is a permission failure and the
    // gate must say so (still fail closed).
    if (std.c.getuid() == 0) return error.SkipZigTest;
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    var nb: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/kabli-perm-{d}", .{std.Thread.getCurrentId()});
    cwd.deleteTree(io, base) catch {};
    defer cwd.deleteTree(io, base) catch {};
    try cwd.createDirPath(io, base);
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try cwd.createDirPath(io, try std.fmt.bufPrint(&pb, "{s}/locked", .{base}));
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&pb, "{s}/locked/x.c", .{base}), .data = "int x;" });
    const canon = try cwd.realPathFileAlloc(io, base, std.heap.page_allocator);
    defer std.heap.page_allocator.free(canon);
    // remove search permission on the dir (0700 -> 0000)
    var zb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const locked = try std.fmt.bufPrint(&zb, "{s}/locked", .{canon});
    try std.Io.Dir.cwd().setFilePermissions(io, locked, .fromMode(0), .{});
    defer std.Io.Dir.cwd().setFilePermissions(io, locked, .fromMode(0o755), .{}) catch {};

    const cfg: PolicyCfg = .{ .tool_rules = &.{
        .{ .tool = "*", .path = "/*", .decision = "allow" },
    } };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var pp = try Policy.init(arena.allocator(), cfg, false);
    _ = pp.forExec(true);
    pp.yolo = true;
    var fb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const target = try std.fmt.bufPrint(&fb, "{s}/locked/x.c", .{canon});
    const v = pp.checkToolVerdict("read_file", canon, &.{target});
    try testing.expectEqual(Decision.deny, v.decision);
    const r = v.reason orelse return error.TestUnexpectedResult;
    try testing.expect(r == .permission_denied);
    freeToolDeny(&pp, v.reason);
}

// Open shell mode (`shell = "open"`): the lift and its limits ----

fn openCfg() PolicyCfg {
    return .{ .rules = &.{
        .{ .pattern = &.{"cargo"}, .decision = "allow" },
        .{ .pattern = &.{ "git", "push" }, .decision = "ask" },
        .{ .pattern = &.{ "rm", "-rf" }, .decision = "deny" },
    } };
}

test "open shell mode: lifts unmatched, redirect-to-file and substitution" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, openCfg(), false);
    p.setShellOpen(true);
    _ = p.forExec(false); // exec context, no human
    for ([_][]const u8{ "ls -la", "git status", "cargo test > /tmp/x", "echo $(cat x > f)", "echo `id`" }) |cmd| {
        try testing.expectEqual(Decision.allow, p.decide(cmd));
    }
    // a rule-ask in exec with no human is allowed, like yolo
    try testing.expectEqual(Decision.allow, p.decide("git push origin main"));
    // same exec result with yolo off in the default gated mode is a deny
    var gated = try Policy.init(a, openCfg(), false);
    _ = gated.forExec(false);
    try testing.expectEqual(Decision.deny, gated.decide("ls -la"));
    try testing.expectEqual(Decision.deny, gated.decide("cargo test > /tmp/x"));
}

test "open shell mode keeps explicit deny rules, the key check and the file gate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, openCfg(), false);
    p.setShellOpen(true);
    _ = p.forExec(false);
    const dv = p.decideVerdict("rm -rf /tmp/x");
    try testing.expectEqual(Decision.deny, dv.decision);
    try testing.expect(dv.reason != null and dv.reason.? == .rule_deny);
    freeCmdDeny(&p, dv.reason);
    // a deny rule still binds on a segment the gate can see, after another one
    try testing.expectEqual(Decision.deny, p.decide("ls; rm -rf /tmp/x"));
    // the file-tool gate is untouched by open shell mode: protected path deny,
    // and an unmatched real file call still follows the context default (ask
    // here, not lifted to allow by the shell gate)
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tdir = try a.dupe(u8, tbuf[0..try tmp.dir.realPath(testing.io, &tbuf)]);
    const fx = try std.fs.path.join(a, &.{ tdir, "x.zig" });
    const git_head = try std.fs.path.join(a, &.{ tdir, ".git/HEAD" });
    try testing.expectEqual(Decision.deny, p.checkToolVerdict("write_file", tdir, &.{git_head}).decision);
    // exec-class policy, open shell: a file tool with no matching tool_rule
    // is still denied — open is a shell gate lift, not a file-gate lift
    try testing.expectEqual(Decision.deny, p.checkToolVerdict("read_file", tdir, &.{fx}).decision);
    // the key-file check stays first and binding in open mode (a REAL key file
    // so isKeyPath's stat succeeds)
    const kf = try std.fs.path.join(a, &.{ tdir, "thekey" });
    try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = kf, .data = "k" });
    _ = p.withKeyPath(kf);
    const kv = p.decideVerdict(try a.print("cat {s}", .{kf}));
    try testing.expectEqual(Decision.deny, kv.decision);
    try testing.expect(kv.reason != null and kv.reason.? == .rule_deny);
    freeCmdDeny(&p, kv.reason);
}

test "open shell mode: an explicit ask rule still asks in repl and acp, allows in exec" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var repl = try Policy.init(a, openCfg(), false);
    repl.setShellOpen(true);
    // repl: a human is attached → an operator ask rule still asks
    try testing.expectEqual(Decision.ask, repl.decide("git push origin main"));
    // repl: unmatched and redirect are lifted (no question, no policy objection)
    try testing.expectEqual(Decision.allow, repl.decide("ls -la"));
    try testing.expectEqual(Decision.allow, repl.decide("cargo test > /tmp/x"));
    try testing.expectEqual(Decision.allow, repl.decide("echo $(cat x > f)"));
    // repl: an ask rule mixed with an unmatched segment still asks
    try testing.expectEqual(Decision.ask, repl.decide("git push; ls"));
    // repl: deny still denies
    try testing.expectEqual(Decision.deny, repl.decide("rm -rf /"));
    // exec: no human → the ask rule is allowed, exactly as exec+yolo
    var exec = try Policy.init(a, openCfg(), false);
    exec.setShellOpen(true);
    _ = exec.forExec(false);
    try testing.expectEqual(Decision.allow, exec.decide("git push origin main"));
}

test "open shell mode never opens the MCP data gate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, openCfg(), false);
    p.setShellOpen(true);
    _ = p.forExec(false);
    // data gate: no shell shape checks, so a bare `>` in an argument is payload,
    // but an unmatched data call is still an exec deny (open is shell-only)
    try testing.expectEqual(Decision.deny, p.decideVerdictData("mcp t expression=a%20>%20b").decision);
    try testing.expectEqual(Decision.allow, p.decideVerdictData("cargo").decision);
}

test "open gate fails closed on OOM (allocation failure is never an allow)" {
    // the OOM route in decideVerdictImpl calls unmatched() directly; the open
    // lift is applied at the unmatched-default point further down, so OOM
    // still denies in exec whatever the mode.
    const cfg: PolicyCfg = .{ .rules = &.{
        .{ .pattern = &.{"echo"}, .decision = "allow" },
    } };
    var pp = try Policy.init(std.heap.page_allocator, cfg, false);
    defer pp.deinit();
    pp.setShellOpen(true);
    _ = pp.forExec(false);
    var k: usize = 1;
    while (k <= 16) : (k += 1) {
        var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = k });
        var fpp = Policy.init(fail.allocator(), cfg, false) catch continue;
        defer fpp.deinit();
        fpp.setShellOpen(true);
        _ = fpp.forExec(false);
        const v = fpp.decideVerdict("git status");
        if (fail.has_induced_failure) try testing.expectEqual(Decision.deny, v.decision);
        freeCmdDeny(&fpp, v.reason);
    }
}

test "how-to in open mode reports deny and key hits, and names the open gate on allow" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var p = try Policy.init(a, openCfg(), false);
    p.setShellOpen(true);
    _ = p.withKeyPath("/home/u/.kabli/key");
    var ok = try howToCommand(&p, a, "ls -la");
    defer ok.deinit();
    try testing.expectEqualStrings("allow", ok.verdict);
    try testing.expect(std.mem.indexOf(u8, try ok.render(a), "shell mode is open") != null);
    var dr = try howToCommand(&p, a, "rm -rf /");
    defer dr.deinit();
    try testing.expectEqualStrings("deny", dr.verdict);
    try testing.expect(std.mem.indexOf(u8, try dr.render(a), "denies this segment") != null);
    var kr = try howToCommand(&p, a, "cat /home/u/.kabli/key");
    defer kr.deinit();
    try testing.expectEqualStrings("deny", kr.verdict);
}
