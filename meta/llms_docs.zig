//! llms_docs — emit llm-oriented text docs from the kabli source.
//! Reads the `//!` module headers and the `///` comments on public
//! declarations, and writes:
//!   <out>/llms.txt      the index, in dependency order from main
//!   <out>/<module>.md   one clean Markdown page per module
//! Input is `--source <dir>` (default `src`) or `--tar <path>` (a
//! sources.tar; only members under `kabli/` are read). Output is
//! deterministic: the module set and order come from the `@import` graph
//! rooted at src/main.zig (depth-first, children in source order), so the
//! gate that compares against the committed baseline is stable. Each
//! module declares its own one-line index summary with a `//! blurb:` tag;
//! the tool holds no per-module facts.
//! This tool is meta-tooling: it is not part of the kabli product build.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// The root module: the whole tree is discovered by following its imports.
const root_module = "main";

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;

    var source_dir: []const u8 = "src";
    var tar_path: []const u8 = "";
    var out_dir: []const u8 = "zig-out/llms";

    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, gpa);
    defer args_it.deinit();
    _ = args_it.skip(); // argv[0]
    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--source")) {
            source_dir = args_it.next() orelse return usage();
        } else if (std.mem.eql(u8, arg, "--tar")) {
            tar_path = args_it.next() orelse return usage();
        } else if (std.mem.eql(u8, arg, "--out")) {
            out_dir = args_it.next() orelse return usage();
        } else {
            return usage();
        }
    }

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // Load the tar once if given; otherwise read module files on demand.
    var tar_bytes: []const u8 = "";
    if (tar_path.len > 0) {
        tar_bytes = std.Io.Dir.cwd().readFileAlloc(io, tar_path, a, .limited(512 << 20)) catch |e| {
            std.debug.print("llms_docs: cannot read tar {s}: {s}\n", .{ tar_path, @errorName(e) });
            return 1;
        };
    }

    const cwd = std.Io.Dir.cwd();
    cwd.createDirPath(io, out_dir) catch |e| {
        std.debug.print("llms_docs: cannot create {s}: {s}\n", .{ out_dir, @errorName(e) });
        return 1;
    };

    const loader = Loader{
        .a = a,
        .io = io,
        .cwd = cwd,
        .source_dir = source_dir,
        .tar_path = tar_path,
        .tar_bytes = tar_bytes,
    };

    // Discover the module set and order from the import graph rooted at main.
    const main_src = loader.read(root_module) orelse {
        std.debug.print("llms_docs: cannot read root module {s}\n", .{root_module});
        return 1;
    };
    // A module becomes a page only when it declares itself: a `//!` header
    // AND at least one pub declaration. main itself must qualify.
    var order: std.ArrayList([]const u8) = .empty;
    var seen: std.StringHashMap(void) = .init(a);
    collectOrder(a, &order, &seen, &loader, root_module, main_src) catch |e| {
        std.debug.print("llms_docs: discovery failed: {s}\n", .{@errorName(e)});
        return 1;
    };

    // Cache each documented module's source so we read it once.
    var sources: std.StringHashMap([]const u8) = .init(a);
    var pages: std.ArrayList(Page) = .empty;
    for (order.items) |name| {
        const src = if (std.mem.eql(u8, name, root_module)) main_src else loader.read(name) orelse continue;
        if (!isDocumented(src)) continue;
        try sources.put(name, src);
        try pages.append(a, .{ .name = name, .blurb = parseBlurb(src) });
    }

    var written: usize = 0;
    for (pages.items) |p| {
        const src = sources.get(p.name).?;
        const page = try renderModule(a, p.name, src);
        const path = try std.fmt.allocPrint(a, "{s}/{s}.md", .{ out_dir, p.name });
        cwd.writeFile(io, .{ .sub_path = path, .data = page }) catch |e| {
            std.debug.print("llms_docs: cannot write {s}: {s}\n", .{ path, @errorName(e) });
            return 1;
        };
        written += 1;
    }

    const index = try renderIndex(a, pages.items);
    const index_path = try std.fmt.allocPrint(a, "{s}/llms.txt", .{out_dir});
    cwd.writeFile(io, .{ .sub_path = index_path, .data = index }) catch |e| {
        std.debug.print("llms_docs: cannot write {s}: {s}\n", .{ index_path, @errorName(e) });
        return 1;
    };

    std.debug.print("llms_docs: wrote llms.txt + {d} module pages into {s}\n", .{ written, out_dir });
    return 0;
}

fn usage() u8 {
    std.debug.print("usage: llms_docs [--source <dir>] [--tar <path>] [--out <dir>]\n", .{});
    return 2;
}

/// Reads a module's source text from the tar or the source directory.
const Loader = struct {
    a: Allocator,
    io: std.Io,
    cwd: std.Io.Dir,
    source_dir: []const u8,
    tar_path: []const u8,
    tar_bytes: []const u8,

    fn read(self: *const Loader, name: []const u8) ?[]const u8 {
        if (self.tar_path.len > 0) {
            const tn = std.fmt.allocPrint(self.a, "kabli/{s}.zig", .{name}) catch return null;
            return tarMember(self.a, self.tar_bytes, tn);
        }
        const path = std.fmt.allocPrint(self.a, "{s}/{s}.zig", .{ self.source_dir, name }) catch return null;
        return self.cwd.readFileAlloc(self.io, path, self.a, .limited(8 << 20)) catch null;
    }
};

/// Walk the `@import("x.zig")` graph from `name` in depth-first pre-order,
/// children in source order. First visit wins, so DAG cross-links do not
/// reorder or duplicate. Appends each module name once.
fn collectOrder(
    a: Allocator,
    order: *std.ArrayList([]const u8),
    seen: *std.StringHashMap(void),
    loader: anytype,
    name: []const u8,
    src: []const u8,
) !void {
    if (seen.contains(name)) return;
    try seen.put(name, {});
    try order.append(a, name);
    var it = ImportIter{ .src = src };
    while (it.next()) |child| {
        if (seen.contains(child)) continue;
        const child_src = loader.read(child) orelse continue;
        try collectOrder(a, order, seen, loader, child, child_src);
    }
}

/// Iterates `@import("x.zig")` sibling imports in source order. A name is
/// the stem before `.zig`; only single-file sibling imports are yielded
/// (no nested paths, no `std`).
const ImportIter = struct {
    src: []const u8,
    pos: usize = 0,

    fn next(self: *ImportIter) ?[]const u8 {
        const needle = "@import(\"";
        while (std.mem.indexOfPos(u8, self.src, self.pos, needle)) |at| {
            const start = at + needle.len;
            // the argument ends at the next quote
            const end = std.mem.indexOfPos(u8, self.src, start, "\"") orelse {
                self.pos = self.src.len;
                return null;
            };
            const raw = self.src[start..end];
            self.pos = end + 1;
            // only a sibling `NAME.zig`, no path separator, not std/builtin
            if (!std.mem.endsWith(u8, raw, ".zig")) continue;
            const name = raw[0 .. raw.len - 4];
            if (name.len == 0) continue;
            if (std.mem.indexOfScalar(u8, name, '/') != null) continue;
            if (std.mem.eql(u8, name, "std") or std.mem.eql(u8, name, "builtin")) continue;
            return name;
        }
        return null;
    }
};

/// A module is documented (worth a page) iff its source opens with a `//!`
/// header and declares at least one `pub fn|const|var`. Test files with
/// neither declare themselves out; no allowlist needed.
fn isDocumented(src: []const u8) bool {
    var has_header = false;
    var has_pub = false;
    var lines = std.mem.splitScalar(u8, src, '\n');
    while (lines.next()) |raw| {
        const t = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, t, "//!")) has_header = true;
        if (isPublicDecl(t)) has_pub = true;
    }
    return has_header and has_pub;
}

/// The module's index summary: the `//! blurb: <text>` tag in its header,
/// or the first prose line of the `//!` run when no tag is present.
fn parseBlurb(src: []const u8) []const u8 {
    var first_prose: []const u8 = "";
    var it = std.mem.splitScalar(u8, src, '\n');
    while (it.next()) |raw| {
        const t = std.mem.trimEnd(u8, raw, "\r");
        if (!std.mem.startsWith(u8, t, "//!")) {
            if (t.len == 0) continue;
            break; // header run ended
        }
        const text = std.mem.trimStart(u8, t[3..], " ");
        if (std.mem.startsWith(u8, text, "blurb:")) {
            return std.mem.trimStart(u8, text["blurb:".len..], " ");
        }
        if (first_prose.len == 0 and text.len != 0 and !isHeaderTag(text)) first_prose = text;
    }
    return first_prose;
}

/// A `//!` header line that is a structured tag (e.g. `blurb:`), not prose.
fn isHeaderTag(text: []const u8) bool {
    return std.mem.startsWith(u8, text, "blurb:");
}

const Page = struct {
    name: []const u8,
    blurb: []const u8,
};

/// Find one member of a tar archive by exact name and return its content.
/// A tiny hand parser: 512-byte headers, an all-zero header ends the
/// archive, the name is at offset 0, the size is octal at offset 124, and
/// the content follows the header padded to 512 bytes. Fine for the
/// compiler's sources.tar; it reads only regular files.
fn tarMember(a: Allocator, tar: []const u8, want: []const u8) ?[]const u8 {
    _ = a;
    var off: usize = 0;
    while (off + 512 <= tar.len) {
        const header = tar[off .. off + 512];
        var nonzero = false;
        for (header) |b| {
            if (b != 0) {
                nonzero = true;
                break;
            }
        }
        if (!nonzero) return null;

        var name_end: usize = 0;
        while (name_end < 100 and header[name_end] != 0) name_end += 1;
        const name = header[0..name_end];

        var size: usize = 0;
        for (header[124..136]) |c| {
            if (c < '0' or c > '7') continue;
            size = size * 8 + (c - '0');
        }

        const content_off = off + 512;
        const content_end = content_off + size;
        if (content_end > tar.len) return null;

        if (std.mem.eql(u8, name, want)) return tar[content_off..content_end];

        const padded = (size + 511) / 512 * 512;
        off = content_off + padded;
    }
    return null;
}

/// One module page: the `//!` header as prose (with any `blurb:`/tag lines
/// dropped), then each public declaration with its `///` comment and a
/// fenced signature line.
fn renderModule(a: Allocator, name: []const u8, src: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const w = &out;

    try w.print(a, "# {s}\n\n", .{name});

    // The leading //! run becomes the module prose; tag lines are omitted.
    var hdr: std.ArrayList(u8) = .empty;
    {
        var hit = std.mem.splitScalar(u8, src, '\n');
        var any = false;
        while (hit.next()) |raw| {
            const t = std.mem.trimEnd(u8, raw, "\r");
            if (std.mem.startsWith(u8, t, "//!")) {
                const text = std.mem.trimStart(u8, t[3..], " ");
                if (isHeaderTag(text)) continue;
                try hdr.appendSlice(a, text);
                try hdr.append(a, '\n');
                any = true;
            } else if (t.len == 0) {
                if (any) {
                    try hdr.append(a, '\n');
                } else continue;
            } else break;
        }
    }
    if (hdr.items.len > 0) {
        try w.appendSlice(a, hdr.items);
        try w.append(a, '\n');
    }

    var lines = std.mem.splitScalar(u8, src, '\n');
    var pending_doc: std.ArrayList(u8) = .empty;
    var in_doc = false;
    var wrote_any_decl = false;

    while (lines.next()) |line| {
        const trimmed = std.mem.trimEnd(u8, line, "\r");
        if (std.mem.startsWith(u8, trimmed, "///")) {
            const text = std.mem.trimStart(u8, trimmed[3..], " ");
            try pending_doc.appendSlice(a, text);
            try pending_doc.append(a, '\n');
            in_doc = true;
            continue;
        }
        if (isPublicDecl(trimmed)) {
            if (!wrote_any_decl) {
                try w.appendSlice(a, "## Declarations\n\n");
                wrote_any_decl = true;
            }
            const decl = declName(trimmed);
            try w.print(a, "### `{s}`\n\n", .{decl});
            if (in_doc and pending_doc.items.len > 0) {
                try w.appendSlice(a, pending_doc.items);
                try w.appendSlice(a, "\n");
            }
            try w.appendSlice(a, "```zig\n");
            try w.appendSlice(a, decl);
            try w.appendSlice(a, "\n```\n\n");
            pending_doc.clearRetainingCapacity();
            in_doc = false;
            continue;
        }
        if (trimmed.len != 0 and !std.mem.startsWith(u8, trimmed, "//")) {
            pending_doc.clearRetainingCapacity();
            in_doc = false;
        }
    }

    if (!wrote_any_decl) try w.appendSlice(a, "_No public declarations in this module's source are doc-commented._\n");
    return out.toOwnedSlice(a);
}

fn isPublicDecl(line: []const u8) bool {
    if (!std.mem.startsWith(u8, line, "pub ")) return false;
    const rest = line[4..];
    return std.mem.startsWith(u8, rest, "fn ") or
        std.mem.startsWith(u8, rest, "const ") or
        std.mem.startsWith(u8, rest, "var ");
}

fn declName(line: []const u8) []const u8 {
    var rest = line[4..];
    if (std.mem.startsWith(u8, rest, "fn ")) rest = rest[3..] else if (std.mem.startsWith(u8, rest, "const ")) rest = rest[6..] else if (std.mem.startsWith(u8, rest, "var ")) rest = rest[4..];
    var end: usize = 0;
    while (end < rest.len) : (end += 1) {
        const c = rest[end];
        if (!(std.ascii.isAlphanumeric(c) or c == '_')) break;
    }
    return rest[0..end];
}

/// The index: a single flat list in dependency order (the discover order).
fn renderIndex(a: Allocator, pages: []const Page) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const w = &out;
    try w.appendSlice(a,
        \\# kabli
        \\
        \\> An agent runtime: it runs a model against an OpenAI-compatible endpoint and executes the tool calls itself. The model decides what to do; kabli decides what is allowed, runs the tool, records the result, and sends it back.
        \\
        \\Base URL: (served docs origin, e.g. https://example.com/docs/)
        \\
        \\Important notes:
        \\- Behavior is the contract; the test suite and the gates define it. A choice that differs from a naive reading carries a GAP comment at the site.
        \\- These pages are generated from the `///` and `//!` doc comments in `src/`; the doc comment is the authoritative text.
        \\- Modules appear in dependency order from `main`: each module follows the one that imports it first.
        \\
        \\
    );
    for (pages) |p| {
        try w.print(a, "- [{s}]({s}.md): {s}\n", .{ p.name, p.name, p.blurb });
    }
    return out.toOwnedSlice(a);
}

// ---------------------------------------------------------------------------
// Tests: the pure parts of the renderer over in-memory sources.
// ---------------------------------------------------------------------------

const testing = std.testing;

/// An in-memory loader for tests: a name->source map behind `read`.
const MapLoader = struct {
    map: *const std.StringHashMap([]const u8),

    fn read(self: *const MapLoader, name: []const u8) ?[]const u8 {
        return self.map.get(name);
    }
};

test "discovery follows the import graph depth-first, children in source order" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var map = std.StringHashMap([]const u8).init(a);
    // main imports b then c; b imports d; c imports d (cross-link, first wins);
    // DFS pre-order must be main, b, d, c (d reached under b before c is visited).
    try map.put("main", "//! m\nconst b = @import(\"b.zig\");\nconst c = @import(\"c.zig\");\npub fn f() void {}\n");
    try map.put("b", "//! b\nconst d = @import(\"d.zig\");\npub fn f() void {}\n");
    try map.put("c", "//! c\nconst d = @import(\"d.zig\");\npub fn f() void {}\n");
    try map.put("d", "//! d\npub fn f() void {}\n");

    var order: std.ArrayList([]const u8) = .empty;
    var seen: std.StringHashMap(void) = .init(a);
    try collectOrder(a, &order, &seen, MapLoader{ .map = &map }, "main", map.get("main").?);
    try testing.expectEqualStrings("main", order.items[0]);
    try testing.expectEqualStrings("b", order.items[1]);
    try testing.expectEqualStrings("d", order.items[2]);
    try testing.expectEqualStrings("c", order.items[3]);
    try testing.expectEqual(@as(usize, 4), order.items.len);
}

test "isDocumented: needs a //! header and a pub decl" {
    try testing.expect(isDocumented("//! x\npub fn f() void {}\n"));
    try testing.expect(!isDocumented("const std = @import(\"std\");\ntest \"t\" {}\n")); // no header, no pub
    try testing.expect(!isDocumented("//! x\nconst y = 1;\n")); // header but no pub
    try testing.expect(!isDocumented("pub fn f() void {}\n")); // pub but no header
}

test "parseBlurb: blurb tag wins, else first prose line, tag lines skipped" {
    try testing.expectEqualStrings("The driver.", parseBlurb("//! blurb: The driver.\n//! main.zig — more.\npub fn f() void {}\n"));
    try testing.expectEqualStrings("first prose", parseBlurb("//! first prose\n//! second\npub fn f() void {}\n"));
}

test "ImportIter yields sibling .zig imports in order, skips std and paths" {
    var it = ImportIter{ .src = "const a = @import(\"wire.zig\");\nconst s = @import(\"std\");\nconst p = @import(\"sub/x.zig\");\nconst b = @import(\"engine.zig\");\n" };
    try testing.expectEqualStrings("wire", it.next().?);
    try testing.expectEqualStrings("engine", it.next().?);
    try testing.expect(it.next() == null);
}
