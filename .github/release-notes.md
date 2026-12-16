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
