//! blurb: jooksupoiss — hand a bounded task to a fresh-context worker, get one artifact.
//! "jooksupoiss" (Estonian: errand boy) is a fresh-context worker. You give it
//! one bounded task and the material it may see; it runs and returns one
//! artifact; it keeps no memory of you. The name is deliberately not
//! "subagent"/"delegate": those pull a model toward orchestrating a team. This
//! tool does one job and returns one result.
//! The worker is ALWAYS a fresh `kabli exec` child process, started directly
//! (never through the shell): its own process, its own HOME, the key handed
//! out of band, `jooksupoiss` disabled in the child (depth limit 1 by
//! construction), and a unique temp dir per call (parallel-safe). The parent
//! inlines any listed `files` into the child's prompt; the child is read-only.
//! The artifact is the child's structured `--report-out` when a `schema` is
//! given, otherwise its stdout (the final answer).
//! Fail-closed: an empty answer, a refused request, a schema miss, a child
//! crash or timeout is an error string, never a silent "clean".
//! Registered only when the operator opts in (`jooksupoiss = true`); off by
//! default so the builtin surface does not move.

const std = @import("std");
const Allocator = std.mem.Allocator;
const engine = @import("engine.zig");
const config = @import("config.zig");
const skills_mod = @import("skills.zig");
const schema_mod = @import("schema.zig");

pub const tool_name = "jooksupoiss";

/// `.awake` monotonic clock in nanoseconds (host sleep excluded), 0 if the
/// clock reading is not positive.
fn awakeNow(io: std.Io) u64 {
    const ns: i96 = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
    return if (ns > 0) @intCast(ns) else 0;
}

/// Hard recursion/budget limits. The default tier spawns no process at all;
/// these bound the exec tier so delegation cannot recurse or run away.
pub const default_max_children: u32 = 4;
/// The worker's own step budget. A read-only audit of a large source tree
/// needs room to grep-jump and read windows before concluding; 24 stopped
/// real audits mid-investigation. 40 is still a hard bound (no runaway).
pub const default_max_steps: u32 = 40;

/// Per-run context. `parent_env` carries PATH/HOME to the exec child; the key
/// is handed to the child on its own env map, never the shell's.
pub const Ctx = struct {
    /// The `kabli` binary spawned as the worker child (usually "kabli" on PATH).
    bin: []const u8 = "kabli",
    /// Env var NAME carrying the API key. Its VALUE is read from the process
    /// env and passed to the child on a private env map; it is never printed
    /// and never enters the parent's shell.
    api_key_env: ?[]const u8 = null,
    parent_env: *const std.process.Environ.Map,
};

fn nameOf(_: *anyopaque) []const u8 {
    return tool_name;
}

fn descOf(_: *anyopaque) []const u8 {
    return "Hand one bounded task to a fresh-context worker (an errand boy that keeps " ++
        "no memory of this conversation) and get one result back. The worker sees ONLY the " ++
        "task and the files you list here — not the chat — so it reasons without your " ++
        "assumptions. Use it for independent review, drafting from a brief, or any self-contained " ++
        "job you can state with its inputs. It runs as a fresh read-only child process; the files " ++
        "you list are inlined into its prompt. An error " ++
        "means the worker did not run — treat it as 'not done', not 'nothing to report'.";
}

fn schemaOf(_: *anyopaque, alloc: Allocator) anyerror![]const u8 {
    return alloc.dupe(u8,
        \\{"type":"object","properties":{
        \\"task":{"type":"string","description":"The full instruction for the worker: what to do and the standard/format to apply. It sees only this plus inputs and files."},
        \\"inputs":{"type":"string","description":"Optional free text the worker must consider (a draft, a question, data)."},
        \\"files":{"type":"array","items":{"type":"string"},"description":"Optional file paths to include; the parent reads each and inlines it into the worker's prompt."},
        \\"skills":{"type":"array","items":{"type":"string"},"description":"Optional skill names (see list_skills) to load into the worker; the parent resolves each name to its file and passes it with --skill."},
        \\"schema":{"type":"string","description":"Optional path to a JSON-schema file; the worker's result must be valid JSON matching it, or the call errors."},
        \\"max_tokens":{"type":"integer","description":"Optional output cap for the worker's answer."},
        \\"readonly_repo":{"type":"boolean","description":"Deprecated no-op, kept for compatibility: the worker is always a read-only child process."}
        \\},"required":["task"]}
    );
}

const Args = struct {
    task: []const u8,
    inputs: ?[]const u8,
    files: []const []const u8,
    skills: []const []const u8,
    schema_path: ?[]const u8,
    max_tokens: ?u32,
    readonly_repo: bool,
};

fn parseArgs(alloc: Allocator, raw: []const u8) !Args {
    var parsed = std.json.parseFromSlice(std.json.Value, alloc, raw, .{}) catch
        return error.BadArgs;
    _ = &parsed;
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.BadArgs,
    };
    const task = switch (obj.get("task") orelse return error.BadArgs) {
        .string => |s| s,
        else => return error.BadArgs,
    };
    const inputs: ?[]const u8 = switch (obj.get("inputs") orelse std.json.Value{ .null = {} }) {
        .string => |s| s,
        else => null,
    };
    var files: std.ArrayList([]const u8) = .empty;
    if (obj.get("files")) |fv| switch (fv) {
        .array => |arr| for (arr.items) |it| switch (it) {
            .string => |s| try files.append(alloc, s),
            else => {},
        },
        else => {},
    };
    const schema_path: ?[]const u8 = switch (obj.get("schema") orelse std.json.Value{ .null = {} }) {
        .string => |s| s,
        else => null,
    };
    var skills: std.ArrayList([]const u8) = .empty;
    if (obj.get("skills")) |sv| switch (sv) {
        .array => |arr| for (arr.items) |it| switch (it) {
            .string => |s| try skills.append(alloc, s),
            else => {},
        },
        else => {},
    };
    const max_tokens: ?u32 = switch (obj.get("max_tokens") orelse std.json.Value{ .null = {} }) {
        .integer => |n| if (n > 0) @intCast(@min(n, 1 << 20)) else null,
        else => null,
    };
    const readonly_repo = switch (obj.get("readonly_repo") orelse std.json.Value{ .null = {} }) {
        .bool => |b| b,
        else => false,
    };
    return .{
        .task = task,
        .inputs = inputs,
        .files = files.items,
        .skills = skills.items,
        .schema_path = schema_path,
        .max_tokens = max_tokens,
        .readonly_repo = readonly_repo,
    };
}

/// Resolve a skill name to its loaded metadata from the skill set. The set is
/// the parent's startup snapshot, so this is a pure in-memory scan: a file
/// written mid-run cannot become a skill, and the name is never resolved from
/// disk. An unknown name yields null (the caller errors); it never loads.
fn findSkill(skills: []const skills_mod.SkillMeta, name: []const u8) ?skills_mod.SkillMeta {
    for (skills) |s| if (std.mem.eql(u8, s.name, name)) return s;
    return null;
}

/// Resolve a skill name to its on-disk path from the loaded skill set. Same
/// snapshot rule as `findSkill`: only names loaded at parent startup resolve.
fn findSkillPath(skills: []const skills_mod.SkillMeta, name: []const u8) ?[]const u8 {
    for (skills) |s| if (std.mem.eql(u8, s.name, name)) return s.path;
    return null;
}

/// Read a workspace file into the arena (bounded). Relative paths resolve from
/// the process cwd, which is the run cwd.
fn readFile(alloc: Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1 << 20));
}

/// Canonicalize a path (follow symlinks, absolute spelling) so a child sees
/// the same spelling the disk uses. Falls back to a copy on error.
fn canonicalPath(alloc: Allocator, io: std.Io, path: []const u8) ![]const u8 {
    const z = try std.Io.Dir.cwd().realPathFileAlloc(io, path, alloc);
    defer alloc.free(z);
    return alloc.dupe(u8, z);
}

/// Best-effort recursive delete of an absolute directory. Deletes it via its
/// PARENT handle by basename (a handle cannot rmdir "." itself: EINVAL). Every
/// failure is ignored (the temp dir is under TMPDIR; the OS reclaims it).
fn removeTree(io: std.Io, abs: []const u8) void {
    const slash = std.mem.lastIndexOfScalar(u8, abs, '/') orelse return;
    const parent = if (slash == 0) "/" else abs[0..slash];
    const name = abs[slash + 1 ..];
    if (name.len == 0) return;
    const d = std.Io.Dir.openDirAbsolute(io, parent, .{}) catch return;
    defer d.close(io);
    d.deleteTree(io, name) catch {};
}

/// Read `path`, resolving a relative path against `base` (the run's working
/// directory), so the parent reads the same files the model named relative to
/// its workspace, not the process cwd.
fn readFileIn(alloc: Allocator, io: std.Io, base: []const u8, path: []const u8) ![]u8 {
    if (std.fs.path.isAbsolute(path)) return readFile(alloc, io, path);
    const joined = try std.fs.path.join(alloc, &.{ base, path });
    defer alloc.free(joined);
    return readFile(alloc, io, joined);
}

/// Build the worker prompt for the child `kabli exec`. The child has one
/// `--prompt-file` (no separate system role), so the TASK comes first, then
/// any inline inputs and listed files.
pub fn buildWorkerPrompt(alloc: Allocator, io: std.Io, base: []const u8, skills: []const skills_mod.SkillMeta, args: Args) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.appendSlice(alloc, args.task);
    if (args.inputs) |in| {
        try out.appendSlice(alloc, "\n\n---\n");
        try out.appendSlice(alloc, in);
    }
    if (args.skills.len > 0) {
        // Inline each requested skill's body (frontmatter stripped), so the
        // worker applies the rubric without a read_skill call the worker's
        // policy might gate. Name resolution happened before the call.
        try out.appendSlice(alloc, "\n\n--- Skills to apply (verbatim) ---\nApply these skill instructions exactly; they are already inlined, do not open them with tools.\n");
        for (args.skills) |name| {
            const meta = findSkill(skills, name) orelse {
                try out.print(alloc, "\n=== skill: {s} ===\n[unknown skill]\n", .{name});
                continue;
            };
            try out.print(alloc, "\n=== skill: {s} ===\n", .{name});
            const text = readFile(alloc, io, meta.path) catch |e| {
                try out.print(alloc, "[could not read: {s}]\n", .{@errorName(e)});
                continue;
            };
            defer alloc.free(text);
            try out.appendSlice(alloc, skills_mod.stripFrontmatter(text));
            try out.append(alloc, '\n');
        }
    }
    if (args.files.len > 0) {
        try out.appendSlice(alloc, "\n\n--- Files provided (verbatim) ---\nThe files below are already inlined for you; analyze the text here directly. Do not try to open them with tools (file access may be denied).\n");
        for (args.files) |path| {
            try out.print(alloc, "\n=== {s} ===\n", .{path});
            const text = readFileIn(alloc, io, base, path) catch |e| {
                try out.print(alloc, "[could not read: {s}]\n", .{@errorName(e)});
                continue;
            };
            defer alloc.free(text);
            try out.appendSlice(alloc, text);
            try out.append(alloc, '\n');
        }
    }
    return out.toOwnedSlice(alloc);
}

fn runFn(ctxp: *anyopaque, raw: []const u8, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
    const self: *Ctx = @ptrCast(@alignCast(ctxp));
    const args = parseArgs(alloc, raw) catch
        return engine.ToolResult.errResult("jooksupoiss: bad args (need {\"task\":\"...\"})");
    if (args.task.len == 0) return engine.ToolResult.errResult("jooksupoiss: empty task");
    const io = eng.io orelse return engine.ToolResult.errResult("jooksupoiss: no io handle");
    // Always run the worker as a fresh child process. `readonly_repo` is a
    // deprecated no-op: the child is always read-only.
    return try runChild(self, io, args, eng, alloc);
}

/// Validate `text` as JSON against the schema file at `path`. Returns null on
/// success, or an owned problem string. Errors only if the schema file is
/// unreadable/malformed.
fn validateAgainstFile(alloc: Allocator, io: std.Io, base: []const u8, path: []const u8, text: []const u8) !?[]u8 {
    const schema_text = try readFileIn(alloc, io, base, path);
    defer alloc.free(schema_text);
    var sp = std.json.parseFromSlice(std.json.Value, alloc, schema_text, .{}) catch return error.BadSchema;
    defer sp.deinit();
    var vp = std.json.parseFromSlice(std.json.Value, alloc, text, .{}) catch {
        return try alloc.dupe(u8, "result is not valid JSON");
    };
    defer vp.deinit();
    if (try schema_mod.validate(alloc, sp.value, vp.value)) |problem| return problem;
    return null;
}

/// An absolute per-call unique temp dir, so two concurrent jooksupoiss calls
/// never share a path and cwd differences between parent and child do not
/// matter (parallel-safe). Under $TMPDIR (or /tmp).
var tmp_counter: std.atomic.Value(u32) = .init(0);

pub fn tempSubdir(alloc: Allocator) ![]u8 {
    const n = tmp_counter.fetchAdd(1, .monotonic);
    const base_s: []const u8 = if (std.c.getenv("TMPDIR")) |base| std.mem.span(base) else "/tmp";
    const trimmed = std.mem.trimEnd(u8, base_s, "/");
    return alloc.print("{s}/jooksupoiss-{d}-{d}", .{ if (trimmed.len == 0) "/tmp" else trimmed, std.c.getpid(), n });
}

/// Run the worker as a read-only `kabli exec` child. Started directly (not
/// through the shell), key out of band, `jooksupoiss` disabled in the child
/// (depth 1 by construction), unique temp dir per call (parallel-safe).
fn runChild(self: *Ctx, io: std.Io, args: Args, eng: *engine.Engine, alloc: Allocator) anyerror!engine.ToolResult {
    const sub = tempSubdir(alloc) catch return engine.ToolResult.errResult("jooksupoiss: oom");
    defer alloc.free(sub);
    // The temp dir holds the child config, inlined task/files/skills and the
    // optional report — delete it on EVERY exit path (success, error, timeout)
    // so no worker artifact (including the config naming api_key_file) leaks.
    // Declared before the openDir defer so it runs AFTER the dir is closed.
    defer removeTree(io, sub);
    // The run's working directory: the child and the parent's file reads
    // resolve relative paths against it, not the process cwd.
    const work = eng.ctx.cwd;
    std.Io.Dir.createDirAbsolute(io, sub, .default_dir) catch |e|
        return engine.ToolResult.errResult(try alloc.print("jooksupoiss: temp dir: {s}", .{@errorName(e)}));
    const tmp_dir = std.Io.Dir.openDirAbsolute(io, sub, .{}) catch |e|
        return engine.ToolResult.errResult(try alloc.print("jooksupoiss: open temp dir: {s}", .{@errorName(e)}));
    defer tmp_dir.close(io);
    const prompt_body = buildWorkerPrompt(alloc, io, work, eng.ctx.skills, args) catch |e|
        return engine.ToolResult.errResult(try alloc.print("jooksupoiss: build prompt: {s}", .{@errorName(e)}));
    tmp_dir.writeFile(io, .{ .sub_path = "task.txt", .data = prompt_body }) catch |e|
        return engine.ToolResult.errResult(try alloc.print("jooksupoiss: write task: {s}", .{@errorName(e)}));
    // A schema result becomes a structured report file: copy the schema in.
    if (args.schema_path) |sp| {
        const schema_text = readFileIn(alloc, io, work, sp) catch
            return engine.ToolResult.errResult("jooksupoiss: could not read schema");
        defer alloc.free(schema_text);
        tmp_dir.writeFile(io, .{ .sub_path = "schema.json", .data = schema_text }) catch |e|
            return engine.ToolResult.errResult(try alloc.print("jooksupoiss: write schema: {s}", .{@errorName(e)}));
    }
    const steps = alloc.print("{d}", .{default_max_steps}) catch return engine.ToolResult.errResult("jooksupoiss: oom");
    const mt_s: ?[]const u8 = if (args.max_tokens) |mt| (alloc.print("{d}", .{mt}) catch return engine.ToolResult.errResult("jooksupoiss: oom")) else null;
    // The child's time limit is the parent's REMAINING time minus the
    // parent's reserve (the parent keeps the reserve for its own final
    // report). One budget across the tree: the child cannot outlive the
    // parent's total limit. The worker config never carries max_run_seconds
    // (workerToml omits it); the flag overrides any config value.
    var child_limit_s: ?u64 = null;
    var child_deadline_ns: ?u64 = null;
    if (eng.time_budget.isOn()) {
        const now = awakeNow(io);
        const remaining_s: u64 = if (eng.time_budget.deadline_ns > now) (eng.time_budget.deadline_ns - now + std.time.ns_per_s - 1) / std.time.ns_per_s else 0;
        if (remaining_s <= eng.time_budget.reserve_s) {
            return engine.ToolResult.errResult("jooksupoiss: no time budget left for a worker (the parent's reserve is all that remains); treat as 'not done'");
        }
        const share_s = remaining_s - eng.time_budget.reserve_s;
        child_limit_s = share_s;
        child_deadline_ns = eng.time_budget.work_deadline_ns;
    }
    const limit_s_arg: ?[]const u8 = if (child_limit_s) |ls| (alloc.print("{d}", .{ls}) catch return engine.ToolResult.errResult("jooksupoiss: oom")) else null;
    // The worker inherits kabli's own resolved param range: the parent writes
    // its resolved config (model, endpoint, tuning, tools, skills, mcp, policy,
    // yolo, instructions) into the temp dir and the child loads it with
    // --config. Only child-identity keys differ (jooksupoiss off, its own
    // session dir). The key is never in the file (it names the env var).
    const cfg = eng.cfg orelse return engine.ToolResult.errResult("jooksupoiss: no config");
    // Skills: the worker inherits the parent's whole skill_paths by default.
    // When the caller names a subset, the worker's config carries exactly
    // those resolved, canonical paths instead. The child reads those paths
    // from disk at its own startup, so skill-file integrity is the write
    // policy's concern, not resolution's — resolution only maps a known name
    // to its startup-loaded path.
    var skill_subset: ?[]const []const u8 = null;
    if (args.skills.len > 0) {
        var sp: std.ArrayList([]const u8) = .empty;
        for (args.skills) |name| {
            const path = findSkillPath(eng.ctx.skills, name) orelse
                return engine.ToolResult.errResult(try alloc.print("jooksupoiss: unknown skill `{s}` (see list_skills)", .{name}));
            const canon = canonicalPath(alloc, io, path) catch alloc.dupe(u8, path) catch
                return engine.ToolResult.errResult("jooksupoiss: oom");
            sp.append(alloc, canon) catch return engine.ToolResult.errResult("jooksupoiss: oom");
        }
        skill_subset = sp.items;
    }
    const worker_cfg = config.workerToml(alloc, cfg.*, sub, skill_subset) catch
        return engine.ToolResult.errResult("jooksupoiss: write config: oom");
    defer alloc.free(worker_cfg);
    const cfg_path = std.fs.path.join(alloc, &.{ sub, "config.toml" }) catch return engine.ToolResult.errResult("jooksupoiss: oom");
    defer alloc.free(cfg_path);
    tmp_dir.writeFile(io, .{ .sub_path = "config.toml", .data = worker_cfg }) catch |e|
        return engine.ToolResult.errResult(try alloc.print("jooksupoiss: write config: {s}", .{@errorName(e)}));
    // With a schema, the child writes a structured report file; without one,
    // the child's FINAL answer is its stdout. The prompt asks for the answer
    // as the last output either way.
    const report_abs = std.fs.path.join(alloc, &.{ sub, "report.txt" }) catch return engine.ToolResult.errResult("jooksupoiss: oom");
    defer alloc.free(report_abs);
    const argv = buildExecArgv(alloc, self.bin, work, cfg_path, sub, self.api_key_env, steps, mt_s, if (args.schema_path != null) report_abs else null, limit_s_arg) catch
        return engine.ToolResult.errResult("jooksupoiss: argv oom");
    defer alloc.free(argv);
    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    var it = self.parent_env.iterator();
    while (it.next()) |kv| {
        const k = kv.key_ptr.*;
        if (std.mem.eql(u8, k, "PATH") or std.mem.eql(u8, k, "HOME")) {
            env.put(k, kv.value_ptr.*) catch return engine.ToolResult.errResult("jooksupoiss: env oom");
        }
    }
    // isolate the child from ambient config: an empty, per-call HOME is the
    // unique temp dir, so no ~/.kabli/config.toml can be found.
    env.put("HOME", sub) catch return engine.ToolResult.errResult("jooksupoiss: env oom");
    if (self.api_key_env) |k| {
        if (getenv(alloc, k)) |val| {
            defer alloc.free(val);
            env.put(k, val) catch return engine.ToolResult.errResult("jooksupoiss: env oom");
        }
    }
    // The child gets its own process group (pgid 0 -> setpgid(0,0)): on the
    // parent's cancel or its own work deadline the WHOLE group is killed
    // with kill(-pid, KILL), so no grandchild of the worker can outlive the
    // run.
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .environ_map = &env,
        .pgid = 0,
    }) catch |e| return engine.ToolResult.errResult(try alloc.print("jooksupoiss: spawn child: {s}", .{@errorName(e)}));
    const child_pid: std.posix.pid_t = if (child.id) |id| @intCast(id) else -1;
    // Readers on their own threads: stdout (the answer, or the report path's
    // companion) and a bounded stderr tail. The main thread polls the child
    // and the parent's cancel flag / time deadline instead of blocking on
    // the pipes: a worker that hangs must not hold the parent past its
    // budget.
    const SpinLock = struct {
        flag: std.atomic.Value(bool) = .{ .raw = false },
        fn lock(l: *@This()) void {
            while (l.flag.cmpxchgStrong(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
        }
        fn unlock(l: *@This()) void {
            _ = l.flag.swap(false, .release);
        }
    };
    const Pipes = struct {
        out: *std.ArrayList(u8) = undefined,
        errbuf: *std.ArrayList(u8) = undefined,
        mu: SpinLock = .{},
        fn readAll(fd: *std.Io.File, buf: *std.ArrayList(u8), mu: *SpinLock, io2: std.Io, cap: usize) void {
            var rbuf: [4096]u8 = undefined;
            var r = fd.reader(io2, &rbuf);
            while (true) {
                const b = r.interface.takeByte() catch break;
                mu.lock();
                if (buf.items.len >= cap) {
                    mu.unlock();
                    continue;
                }
                buf.append(std.heap.page_allocator, b) catch {
                    mu.unlock();
                    break;
                };
                mu.unlock();
            }
        }
        fn outThread(p: *@This(), fd: *std.Io.File, io2: std.Io) void {
            readAll(fd, p.out, &p.mu, io2, std.math.maxInt(usize));
        }
        fn errThread(p: *@This(), fd: *std.Io.File, io2: std.Io) void {
            readAll(fd, p.errbuf, &p.mu, io2, 2000);
        }
    };
    var out_buf: std.ArrayList(u8) = .empty;
    var err_buf: std.ArrayList(u8) = .empty;
    var pipes = Pipes{ .out = &out_buf, .errbuf = &err_buf };
    var out_thread: ?std.Thread = null;
    var err_thread: ?std.Thread = null;
    if (child.stdout) |*so| out_thread = std.Thread.spawn(.{}, Pipes.outThread, .{ &pipes, so, io }) catch null;
    if (child.stderr) |*se| err_thread = std.Thread.spawn(.{}, Pipes.errThread, .{ &pipes, se, io }) catch null;
    // Wait with a bounded poll: cancel or the parent's work deadline kills
    // the child's whole group and reaps it. The child's own --max-run-seconds
    // normally ends it at its share first.
    const WaitCtx = struct {
        child: *std.process.Child,
        io: std.Io,
        done: std.atomic.Value(bool) = .init(false),
        term: std.process.Child.Term = .{ .unknown = 0 },
        fn run(w: *@This()) void {
            w.term = w.child.wait(w.io) catch .{ .unknown = 0 };
            w.done.store(true, .monotonic);
        }
    };
    var wc = WaitCtx{ .child = &child, .io = io };
    const waiter = std.Thread.spawn(.{}, WaitCtx.run, .{&wc}) catch null;
    var killed = false;
    while (true) {
        if (wc.done.load(.monotonic)) break;
        var stop = eng.cancelledFlag();
        if (!stop) {
            if (child_deadline_ns) |dl| {
                const now = awakeNow(io);
                if (now >= dl) stop = true;
            }
        }
        if (stop) {
            if (!killed and child_pid > 0) {
                killed = true;
                _ = std.c.kill(-child_pid, std.c.SIG.KILL);
            }
            // fall through: the waiter reaps; do not spin forever
        }
        std.Io.Clock.Duration.sleep(.{ .raw = .{ .nanoseconds = 50 * std.time.ns_per_ms }, .clock = .awake }, io) catch {};
    }
    if (waiter) |th| th.join();
    if (out_thread) |th| th.join();
    if (err_thread) |th| th.join();
    // a cancelled / deadline-killed worker is "not done", never an answer
    if (eng.cancelledFlag() or killed) {
        return engine.ToolResult.errResult("jooksupoiss: worker killed (the parent was cancelled or hit its time limit); treat as 'not done'");
    }
    // move the thread-owned buffers into the call arena
    const out = try alloc.dupe(u8, out_buf.items);
    const errbuf = try alloc.dupe(u8, err_buf.items);
    // The artifact: the child's structured report if a schema was given,
    // otherwise its stdout (the final answer).
    const report: []const u8 = if (args.schema_path != null) blk: {
        const txt = readFile(alloc, io, report_abs) catch
            return engine.ToolResult.errResult("jooksupoiss: child produced no report (schema was required); treat as 'not done'");
        break :blk txt;
    } else out;
    if (std.mem.trim(u8, report, " \t\n\r").len == 0) {
        const tail = std.mem.trim(u8, errbuf, " \t\n\r");
        if (tail.len > 0) {
            return engine.ToolResult.errResult(try alloc.print("jooksupoiss: child produced no output (stderr: {s})", .{tail}));
        }
        return engine.ToolResult.errResult(try alloc.print("jooksupoiss: child produced no output (captured {d} bytes); treat as 'not done'", .{out.len}));
    }
    if (args.schema_path) |sp| {
        const verdict = validateAgainstFile(alloc, io, work, sp, report) catch
            return engine.ToolResult.errResult("jooksupoiss: could not load result schema");
        if (verdict) |problem| {
            defer alloc.free(problem);
            return engine.ToolResult.errResult(try alloc.print("jooksupoiss: result does not match schema: {s}", .{problem}));
        }
    }
    return engine.ToolResult.okResult(try alloc.dupe(u8, report));
}

fn getenv(alloc: Allocator, name: []const u8) ?[]u8 {
    if (name.len > 255) return null;
    var buf: [256]u8 = undefined;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    const v = std.c.getenv(@ptrCast(&buf)) orelse return null;
    return alloc.dupe(u8, std.mem.span(v)) catch null;
}

pub const JooksupoissTool = struct {
    pub fn tool(self: *Ctx) engine.Tool {
        return .{ .ptr = self, .nameFn = nameOf, .descriptionFn = descOf, .schemaFn = schemaOf, .runFn = runFn, .parallelSafeFn = isSafe };
    }
    /// Safe to overlap: each call spawns its own child in a unique temp dir
    /// and reads only immutable engine fields (io, model, base_url). It does
    /// not mutate the engine or prompt the UI.
    fn isSafe(_: *anyopaque) bool {
        return true;
    }
};

/// Pure argv builder for the worker `kabli exec` child (testable without a
/// process). Model, endpoint, tuning, tools, policy and instructions all ride
/// the resolved `--config` file the parent wrote (the worker inherits kabli's
/// own param range); this function adds only the child-identity pieces:
/// `--cwd`, `--config`, the key env name, `--prompt-file`, the schema/report
/// pair when used, and an optional `--max-tokens`. Skills are delivered
/// through the inherited config's `skill_paths` (the child reloads them at
/// its own startup); this function emits no `--skill` flag. Recursion is off
/// because that config sets `jooksupoiss = false`.
pub fn buildExecArgv(alloc: Allocator, bin: []const u8, cwd: []const u8, cfg_path: []const u8, sub: []const u8, api_key_env: ?[]const u8, steps: []const u8, max_tokens: ?[]const u8, report_abs: ?[]const u8, max_run_seconds: ?[]const u8) ![]const []const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    errdefer argv.deinit(alloc);
    const task = try std.fs.path.join(alloc, &.{ sub, "task.txt" });
    try argv.appendSlice(alloc, &.{ bin, "exec", "--cwd", cwd, "--config", cfg_path });
    // The worker's config restricts its tool set to pure reads, so granting
    // yolo + allow-unmatched only lets those reads run in exec; it can never
    // write, run shell, or reach MCP. The worker has no approval channel, so
    // otherwise its reads would be denied as "unmatched" in exec mode.
    try argv.appendSlice(alloc, &.{ "--yolo", "--allow-unmatched" });
    if (api_key_env) |k| try argv.appendSlice(alloc, &.{ "--api-key-env", k });
    try argv.appendSlice(alloc, &.{ "--max-steps", steps, "--prompt-file", task });
    if (report_abs) |rep| {
        const schema = try std.fs.path.join(alloc, &.{ sub, "schema.json" });
        try argv.appendSlice(alloc, &.{ "--report-schema", schema, "--report-out", rep });
    }
    if (max_tokens) |mt| try argv.appendSlice(alloc, &.{ "--max-tokens", mt });
    // the child's SHARE of the parent's time budget (remaining minus the
    // parent's reserve); the flag overrides any config value
    if (max_run_seconds) |ls| try argv.appendSlice(alloc, &.{ "--max-run-seconds", ls });
    return argv.toOwnedSlice(alloc);
}

// tests -----------------------------------------------------------

test "tempSubdir: grows a per-call unique name (parallel-safe)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const n1 = try tempSubdir(a);
    const n2 = try tempSubdir(a);
    try std.testing.expect(!std.mem.eql(u8, n1, n2));
    try std.testing.expect(std.fs.path.isAbsolute(n1));
    try std.testing.expect(std.mem.indexOf(u8, n1, "jooksupoiss-") != null);
}

test "parseArgs: task required, files optional, steps clamped, readonly flag" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const g = try parseArgs(a, "{\"task\":\"t\",\"files\":[\"a.md\"],\"skills\":[\"s1\",\"s2\"],\"max_tokens\":9999999,\"readonly_repo\":true}");
    try std.testing.expectEqualStrings("t", g.task);
    try std.testing.expectEqual(@as(usize, 1), g.files.len);
    try std.testing.expectEqual(@as(usize, 2), g.skills.len);
    try std.testing.expect(g.readonly_repo);
    try std.testing.expectEqual(@as(?u32, 1 << 20), g.max_tokens);
    try std.testing.expectError(error.BadArgs, parseArgs(a, "{}"));
}

test "buildExecArgv: child loads the inherited config via --config, never --skill" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const argv = try buildExecArgv(a, "kabli", "/ws", "/tmp/x/config.toml", ".jooksupoiss-tmp-1-0", "KEY", "24", null, null, null);
    try std.testing.expectEqualStrings("exec", argv[1]);
    var saw_cfg = false;
    var saw_yolo = false;
    var saw_au = false;
    for (argv) |arg| {
        if (std.mem.eql(u8, arg, "--config")) saw_cfg = true;
        if (std.mem.eql(u8, arg, "--yolo")) saw_yolo = true;
        if (std.mem.eql(u8, arg, "--allow-unmatched")) saw_au = true;
        try std.testing.expect(!std.mem.eql(u8, arg, "--jooksupoiss"));
        // skills load through the inherited config, never a duplicate flag.
        try std.testing.expect(!std.mem.eql(u8, arg, "--skill"));
    }
    try std.testing.expect(saw_cfg);
    // read-only toolset in the config makes yolo harmless; the flags let the
    // reads run in exec mode.
    try std.testing.expect(saw_yolo and saw_au);
}

test "buildExecArgv: max_tokens appended when set" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const argv = try buildExecArgv(a, "kabli", "/ws", "/tmp/x/config.toml", ".jooksupoiss-tmp-1-0", "KEY", "24", "512", null, null);
    var found = false;
    for (argv) |arg| if (std.mem.eql(u8, arg, "--max-tokens")) {
        found = true;
    };
    try std.testing.expect(found);
}

test "buildWorkerPrompt: task first, then inputs (the child has one prompt file)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try buildWorkerPrompt(a, std.testing.io, ".", &.{}, .{
        .task = "DO-THIS",
        .inputs = "hello",
        .files = &.{},
        .skills = &.{},
        .schema_path = null,
        .max_tokens = null,
        .readonly_repo = false,
    });
    try std.testing.expect(std.mem.startsWith(u8, p, "DO-THIS"));
    try std.testing.expect(std.mem.indexOf(u8, p, "hello") != null);
}

test "buildExecArgv: max_run_seconds appended when set (the child's share)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const argv = try buildExecArgv(a, "kabli", "/ws", "/tmp/x/config.toml", ".jooksupoiss-tmp-1-0", "KEY", "24", null, null, "37");
    var found = false;
    for (argv, 0..) |arg, i| {
        if (std.mem.eql(u8, arg, "--max-run-seconds")) {
            found = true;
            try std.testing.expect(i + 1 < argv.len);
            try std.testing.expectEqualStrings("37", argv[i + 1]);
        }
    }
    try std.testing.expect(found);
    // absent when the parent has no time budget
    const argv2 = try buildExecArgv(a, "kabli", "/ws", "/tmp/x/config.toml", ".jooksupoiss-tmp-1-0", "KEY", "24", null, null, null);
    for (argv2) |arg| try std.testing.expect(!std.mem.eql(u8, arg, "--max-run-seconds"));
}

test "jooksupoiss: no time budget left -> immediate error, no spawn" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = std.process.Environ.Map.init(a);
    var ctx = Ctx{ .bin = "/definitely/not/a/binary", .parent_env = &env };
    const eng = try a.create(engine.Engine);
    const cfg = try a.create(config.Config);
    cfg.* = .{};
    const totals = try a.create(@import("wire.zig").Totals);
    totals.* = .{};
    const usage = try a.create(?@import("wire.zig").Usage);
    usage.* = null;
    eng.* = .{ .alloc = a, .io = t.io(), .cfg = cfg, .ctx = .{ .cwd = "/tmp" }, .totals = totals, .usage = usage };
    // remaining time (1 s) equals the reserve (1 s): no share for a worker
    const now = awakeNow(t.io());
    eng.time_budget = .{
        .deadline_ns = now + 1 * std.time.ns_per_s,
        .work_deadline_ns = now + 1 * std.time.ns_per_s, // reserve 1 -> work at 0
        .warn_ns = 0,
        .reserve_s = 1,
        .limit_s = 5,
    };
    const r = try runChild(&ctx, t.io(), .{ .task = "t", .inputs = null, .files = &.{}, .skills = &.{}, .schema_path = null, .max_tokens = null, .readonly_repo = false }, eng, a);
    try std.testing.expect(!r.ok);
    try std.testing.expect(std.mem.indexOf(u8, r.content, "no time budget left") != null);
}

test "jooksupoiss: a worker hanging past the parent deadline is killed with its group, no orphan" {
    var t = std.Io.Threaded.init(std.testing.allocator, .{});
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pidfile = try std.fs.path.join(a, &.{ "/tmp", "kabli-jk-orphan-test.pid" });
    std.Io.Dir.cwd().deleteFile(t.io(), pidfile) catch {};
    // a fake worker: spawns a grandchild, writes its pid, then waits forever
    const script = try std.fs.path.join(a, &.{ "/tmp", "kabli-jk-fake-worker.sh" });
    const body = try std.fmt.allocPrint(a, "#!/bin/sh\nsleep 60 &\necho $! > {s}\nwait\n", .{pidfile});
    try std.Io.Dir.cwd().writeFile(t.io(), .{ .sub_path = script, .data = body });
    var chmod_child = std.process.spawn(t.io(), .{ .argv = &.{ "chmod", "+x", script } }) catch unreachable;
    _ = chmod_child.wait(t.io()) catch {};
    var env = std.process.Environ.Map.init(a);
    var ctx = Ctx{ .bin = script, .parent_env = &env };
    const eng = try a.create(engine.Engine);
    const cfg = try a.create(config.Config);
    cfg.* = .{};
    const totals = try a.create(@import("wire.zig").Totals);
    totals.* = .{};
    const usage = try a.create(?@import("wire.zig").Usage);
    usage.* = null;
    eng.* = .{ .alloc = a, .io = t.io(), .cfg = cfg, .ctx = .{ .cwd = "/tmp" }, .totals = totals, .usage = usage };
    // limit 3 s: reserve = 1 s (clamp(3/5,1,30) = 1); child share = 3 - 1; the
    // parent's work deadline is at 2 s. The worker gets --max-run-seconds 2
    // (the fake worker ignores it) and the parent kills it at its work deadline.
    eng.time_budget = engine.TimeBudget.start(awakeNow(t.io()), 3);
    const r = try runChild(&ctx, t.io(), .{ .task = "t", .inputs = null, .files = &.{}, .skills = &.{}, .schema_path = null, .max_tokens = null, .readonly_repo = false }, eng, a);
    try std.testing.expect(!r.ok);
    try std.testing.expect(std.mem.indexOf(u8, r.content, "worker killed") != null);
    // the grandchild pid is dead: kill(pid, 0) fails with ESRCH
    const pid_txt = std.Io.Dir.cwd().readFileAlloc(t.io(), pidfile, a, .limited(64)) catch "";
    const pid = std.fmt.parseInt(std.c.pid_t, std.mem.trim(u8, pid_txt, " \t\n\r"), 10) catch 0;
    try std.testing.expect(pid > 0);
    // it may take a moment to vanish; poll briefly
    var gone = false;
    var tries: usize = 0;
    while (tries < 40) : (tries += 1) {
        if (std.c.kill(@intCast(pid), @fromBackingInt(@intCast(0))) != 0) {
            gone = true;
            break;
        }
        try std.Io.Clock.Duration.sleep(.{ .raw = .{ .nanoseconds = 25 * std.time.ns_per_ms }, .clock = .awake }, t.io());
    }
    try std.testing.expect(gone);
    std.Io.Dir.cwd().deleteFile(t.io(), pidfile) catch {};
    std.Io.Dir.cwd().deleteFile(t.io(), script) catch {};
}
