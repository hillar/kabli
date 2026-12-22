## What changed in v0.1.4

- `apply_patch`: `*** End of File` now closes the final hunk and anchors its match at the file's last line. An EOF-marked hunk matches only at the file tail (a text that is not the tail fails with a "not found at end of file" error); nothing but blank lines and the operation's terminator may follow the marker. Unknown constructs are no longer silently reinterpreted or skipped: unknown top-level lines, stray unprefixed hunk lines and misplaced markers are named `UnexpectedLine` errors; `*** Move to`'s error suggests `Delete File` + `Add File`; `@@ <hint>` text stays ignored. The system prompt states the marker and the unsupported constructs (`*** Move to`, `*** Environment ID`). `docs/PECULIARITIES.md` records the accepted grammar and the rule that a rejected patch is recoverable while a silently misread one may not.
- Compaction ledger: `apply_patch` tool-call arguments are read under the tool's `input` key, so patched paths reach the fold summary again.
- Wire parsing: negative token counters are dropped (left at their default) and a tool-call `index` is clamped to 1024 instead of hitting a trapping integer cast — fixes the "integer does not fit in destination type" crash on malformed server data.
- Policy: an unreadable directory on the way (EACCES) is reported as `permission_denied`, not as an allocation failure; it still fails closed.

## What changed in v0.1.3

- Time limit soft note: the note now fires at `min(80 %, limit − 2·reserve)` when the limit is at least 30 s, so at least one reserve of work time remains after it. Before, for limits of 30 to 150 s the 80 % point was the work stop itself, and the note went out back to back with the final report request. The number `N` in the note is the time to the work deadline. If the work deadline has already passed, the note is not sent.
- `docs/PECULIARITIES.md`: the time-limit section matches the code; section 8 states what the dumpable flag does not protect (the key file, native macOS); section 9 describes the current symlink trap (a target outside the canonical workspace root); section 7.3 names the `repeat_error_stop` tool set (write-class only, shell excluded); new sections 10 (`shell = "gated" | "open"`) and 11 (ACP clients narrow, `--acp-allow-escalation` raises); section 2 notes the borrowed default header name.

## What changed in v0.1.2

- `max_run_seconds` (top-level key, `--max-run-seconds`, `KABLI_MAX_RUN_SECONDS`; default 0 = off): a total limit for the run's model work, counted in active time (the clock does not count host sleep). The last part of the limit is reserved for the final report (`min(30 s, limit/5)`, at least 1 s): the work stops at `limit − reserve`, the report is requested once inside the reserve, and the process exits by the limit. The request, connect, write, head, body, compaction and shell timeouts are clamped to the time left, so a silent endpoint cannot overrun the limit. A soft note (`[Time limit: about Ns left. ...]`) goes out at 80 % when the limit is at least 30 s. A stop is `timeout`, exit 9 (not `timeout(1)`'s 124). The session log has a `time_budget` event and the `end` row names `report: delivered|missing`; the report file is written only if the report arrived. The checks do not run on a timeout stop and `--checks-out` says `skipped`. ACP: `cancelled` with `_meta["kabli/stop"] = "timeout"` and a visible chunk. Each repl/ACP prompt and a `--resume` get their own limit.
- `jooksupoiss`: a worker gets a share of the parent's time budget (the parent's remaining time minus its reserve; an error if none is left). The worker config never holds `max_run_seconds`; the share goes on the command line. The worker runs in its own process group and the group is killed at the parent's deadline or on cancel.
- The Tests workflow runs only on source changes (`paths`) and `workflow_dispatch`; the macOS job needs the Linux job, so it is skipped, not queued, when Linux fails.
- `docs/PECULIARITIES.md` (how kabli works with the endpoint: session header, prefix cache, `extra_body`, reasoning, repetition guards, the time limit) and `docs/FIRST-RUN.md` (driving kabli headless: run shape, exit codes, verify-first instruction, read-only setup, the step and time limits). `AGENTS.md` is a one-page router.

## What changed in v0.1.1

- `shell = "gated" | "open"` (config key, or `--shell-open` / `--shell-gated`): the operator authority switch. Open lifts unmatched shell commands, redirect-to-file and command substitution; explicit `deny` rules, the api-key-file check, the file-tool gate, MCP and jooksupoiss stay gated. Startup only, no ACP method, no env route; open mode prints one warning line at startup and is recorded in the session log.
- On Linux the process clears its dumpable flag right after the key is read (`prctl(PR_SET_DUMPABLE, 0)`), so a shell child can no longer read the API key from `/proc/<ppid>/environ`.
- `AGENTS.md` router, `docs/HACKING.md` and `docs/FIRST-RUN.md` (driving kabli headless: run shape, exit codes, `extra_body` per-model parameters, `--dump-wire`). `--help` points at the guide; the exec summary says when a run has no report schema (a budget stop, exit 4, is silent without one).

## Downloads

`<tag>` below is this release's tag (e.g. `v0.1.0`).
Each archive contains `kabli`, `README.md` and `LICENSE`.

| platform | asset | runtime |
|---|---|---|
| Linux x86_64 | `kabli-<tag>-linux-x86_64-musl.tar.gz` | static musl, no libc dependency (runs on Alpine and glibc) |
| Linux aarch64 | `kabli-<tag>-linux-aarch64-musl.tar.gz` | static musl, no libc dependency |
| macOS arm64 | `kabli-<tag>-macos-arm64.tar.gz` | unsigned |
| macOS x86_64 | `kabli-<tag>-macos-x86_64.tar.gz` | unsigned |

Checksums: `kabli-<tag>-sha256sums.txt` — in the download directory run
`sha256sum -c kabli-<tag>-sha256sums.txt`.

## Container image

`ghcr.io/hillar/kabli:<tag>` — multi-arch OCI image (`linux/amd64`, `linux/arm64`),
built from `Containerfile` on `alpine:3.25` with the same static binary. Runs as
uid `65532` with `HOME=/home/kabli` and `ENTRYPOINT ["kabli"]`.
`:latest` is moved only for non-prerelease tags.
