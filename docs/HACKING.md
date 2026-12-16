# HACKING

Zig 0.17.1, std + libc only, no `build.zig.zon` (the build fails if one appears).

## Build and check

    zig build
    zig build test --summary all
    zig fmt --check build.zig src meta

## Where the docs are

Each module's `//!` header and `///` comments are the docs; they are never
hand-maintained. Two steps render them:

- `zig build llms` → `zig-out/llms/llms.txt` (the index, in dependency order
  from `main`) plus one `zig-out/llms/<module>.md` per module. This is the
  LLM-oriented doc set; each module's one-line index summary comes from its
  `//! blurb:` tag. The renderer is `meta/llms_docs.zig` (meta-tooling, not in
  the product binary, never installed); it also accepts `--source <dir>` or
  `--tar <sources.tar>`. Its tests run inside `zig build test --summary all`.
- `zig build docs` → the compiler's doc render of the same comments into
  `zig-out/docs/`.

Other pointers:
- Zig 0.17.1 API facts that postdate LLM training data: `deps/zig-0-17-scaffold/skills/zig-0-17/SKILL.md` (pinned submodule, read-only, not a build dependency).
- `README.md` is the product overview; `docs/FIRST-RUN.md` is how a caller drives kabli.

## Tests

Tests live in the module file next to the code (`src/*.zig`); there is no `tests/` directory. `meta/llms_docs.zig` is meta-tooling and its tests run as part of the product suite (`zig build test --summary all`).
