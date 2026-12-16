//! kabli build graph. std + libc only; no build.zig.zon (enforced below).
//!
//! This is a Zig 0.17.x port. The 0.17.1 API facts that postdate LLM training
//! data live in the pinned submodule `deps/zig-0-17-scaffold` (its
//! `skills/zig-0-17/SKILL.md`), pointed at from docs/HACKING.md. That reference is
//! read-only and NOT a build dependency: nothing here @imports it and there is
//! no build.zig.zon, so we neither copy nor fork it — we consume it the way we
//! consume Zig itself.
//!
//! The compiler is the source of truth: docs are rendered from `///` and `//!`
//! comments by `zig build docs` / `zig build llms`, never hand-maintained.

const std = @import("std");

pub fn build(b: *std.Build) void {
    // Gate: std + libc only. A build.zig.zon would mark this port as a
    // dependency consumer and drag external fetches into an otherwise
    // self-contained graph. Fail fast if one appears. (With no manifest, this
    // check is the only thing standing between us and a silently-added dep.)
    if (std.Io.Dir.cwd().access(b.graph.io, "build.zig.zon", .{})) |_| {
        @panic("build.zig.zon found: kabli is std + libc only; do not add a dependency manifest");
    } else |_| {}

    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // One private root module: the modules import each other by file path
    // (@import("wire.zig")), so a single module holds the whole tree.
    const kabli = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    // link_libc: the port calls std.c.getpid and, on darwin, std.c.fstatat;
    // linux targets must declare the libc dependency explicitly.
    kabli.link_libc = true;

    const exe = b.addExecutable(.{
        .name = "kabli",
        .root_module = kabli,
    });
    // Debug keeps DWARF so the crash-handler stack trace resolves frames to
    // src:line; ReleaseFast/ReleaseSafe default to stripping to save size,
    // which is why --stacktrace resolves frames to addresses on a stripped
    // binary. Override: zig build -Dstrip=false.
    kabli.strip = b.option(bool, "strip", "strip debug symbols") orelse (optimize != .debug);
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run kabli");
    run_step.dependOn(&run_cmd.step);

    // Docs: the compiler renders doc comments to a static site. The source is
    // the documentation; there is no separate hand-written API reference.
    const install_docs = b.addInstallDirectory(.{
        .source_dir = exe.getEmittedDocs(),
        .install_dir = .prefix,
        .install_subdir = "docs",
    });
    const docs_step = b.step("docs", "Render doc comments into zig-out/docs");
    docs_step.dependOn(&install_docs.step);

    // Tests root at main.zig, whose top-level test block pokes every module
    // (_ = guard; _ = compact_fold; _ = uni; ...) so their tests link and run.
    // INVARIANT: a new module must be added to that block or its tests are
    // silently skipped. Confirm the covered set with `zig build test --summary all`.
    // Tests do not rebuild zig-out/bin/kabli (they link the root module + std
    // only), so the suite cannot mask a broken install artifact.
    const unit_tests = b.addTest(.{ .name = "kabli-test", .root_module = kabli });
    const run_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);

    // llms: LLM-oriented text docs (llms.txt + one .md per module) rendered
    // from `//!` and `///` comments. Meta-tooling: a second exe, never installed.
    const llms_mod = b.createModule(.{
        .root_source_file = b.path("meta/llms_docs.zig"),
        .target = target,
        .optimize = .Debug,
    });
    const llms_tool = b.addExecutable(.{ .name = "llms_docs", .root_module = llms_mod });
    const run_llms = b.addRunArtifact(llms_tool);
    run_llms.setCwd(b.path("."));
    run_llms.addArgs(&.{ "--source", "src", "--out", "zig-out/llms" });
    const llms_step = b.step("llms", "Generate llms.txt + per-module Markdown into zig-out/llms");
    llms_step.dependOn(&run_llms.step);

    // The llms renderer's own tests run with the product suite.
    const llms_tests = b.addTest(.{ .name = "llms-test", .root_module = llms_mod });
    const run_llms_tests = b.addRunArtifact(llms_tests);
    test_step.dependOn(&run_llms_tests.step);
}
