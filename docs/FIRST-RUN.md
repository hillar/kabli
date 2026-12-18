# FIRST-RUN

How to drive `kabli` from a script, a harness or another agent.
`kabli --help` is the full reference; this page is the run shape and the
pitfalls. If a section is too long for you, jump to the `docs/HOWTO-*.md`
link in its heading. For wire-level surprises (no session id, prefix
caching, system prompt, repetition detection), read
[PECULIARITIES.md](PECULIARITIES.md).

kabli is a headless runner: it takes a prompt, talks to an
OpenAI-compatible chat endpoint, runs tools, and **reports through exit
codes, files and a session log — not through a chat window.** Nothing it
prints on stdout is part of the result contract.

## 1. One run, end to end

```sh
cat > k.toml <<'EOF'
model = "my-model"
base_url = "http://127.0.0.1:8000/v1"
api_key_env = "MY_KEY"          # the NAME of the env var, never the key
max_steps = 32
EOF

printf 'Do the task. Report what you did.' > prompt.txt

cat > report.schema.json <<'EOF'
{"type":"object","properties":{"summary":{"type":"string"},
 "status":{"enum":["done","blocked","impossible"]}},
 "required":["summary","status"]}
EOF

kabli --config k.toml exec \
  --prompt-file prompt.txt \
  --report-schema report.schema.json --report-out report.json \
  --dump-wire
```

What to read afterwards:

| Where | What |
|---|---|
| exit code | the outcome (section 2) |
| `report.json` | the validated report, one JSON line (only with `--report-schema`) |
| `<session-dir>/<id>.jsonl` | the session log: first row `meta` (mode, model, base_url, shell), then events and messages (`--session-dir`, default `~/.kabli/sessions`) |
| `<session-dir>/wire-<id>-<n>.json` | with `--dump-wire`: the exact request body and the reply text + reasoning, one file per request |

`kabli --config k.toml --print-config` prints the fully-resolved config
and, in comments, which surface supplied every value (`file`, `env`,
`default`). Missing endpoint, bad key-file combination and a first
request that cannot fit the context window are startup errors (exit 2) —
a run never starts half-configured.

`exec` auto-denies approvals. Tools are gated (section 4); for a
first run with no rules at all, add `--yolo --allow-unmatched`.

## 2. Exit codes are the contract → [HOWTO-REPORT.md](HOWTO-REPORT.md)

| code | meaning |
|---|---|
| 0 | the model finished |
| 1 | the run failed, or the config could not be loaded |
| 2 | bad `--tool`/`--skill`/`--mcp`/`--prompt-file`, or the first request exceeds the context window |
| 3 | the reply was cut by the output limit |
| 4 | **stopped by a budget** (steps, repeated calls, no progress) before finishing |
| 5 | ended without a valid report (only with `--report-schema`) |
| 6 | a check (contract or gate) was broken at the end of the run |
| 7 | the same answer kept repeating |
| 8 | the work needs more context than the window holds |
| 130 / 143 | interrupted (SIGINT / SIGTERM) |

**The one that bites: exit 4 is silent unless you gave a report schema.**
After a budget stop kabli makes one extra request with only the `report`
tool available so the model can say why it stopped. With
`--report-schema` that tool exists, the model answers, and
`--report-out` is written — still exit 4. **Without a schema there is no
report tool, so the run ends with no report and no final assistant text**
(and the JSONL holds no reasoning either): a harness that waits for a
message sees nothing. Either pass a schema, or treat exit code 4 plus
the `stop` kind in the session log as the machine-readable result.

A report can also arrive *during* the run (the model calls `report` when
it is done): that ends the run with exit 0 and `--report-out` written.
If the model puts the answer in the report text, read the schema field,
not the prose.

`max_steps` (default 32) caps model requests. A build-heavy run can hit
the cap and still deliver a report: exit 4 plus `--report-schema` gives
the report. Raise `--max-steps` for those runs.

`max_run_seconds` (default 0 = off) caps the run's total time. It counts
active model work from the first request, not startup, and not host
sleep: the clock pauses while a laptop sleeps, so this is active time,
not wall-clock. `--resume` and each repl/ACP prompt get their own limit.
The last part of the limit is reserved for the final report
(`min(30 s, limit/5)`, at least 1 s): the work stops at
`limit − reserve`, the report is requested inside the reserve, and the
process exits by the limit. The request, connect, write and shell
timeouts are clamped to the time left, so a silent endpoint cannot
overrun it. A soft note (`[Time limit: about Ns left. ...]`) is sent
once when the limit is at least 30 s, at 80% but no later than one
reserve before the work stop, so at least one reserve of work time
remains after it. `N` is the time to the work deadline. Stop is
`timeout`, exit 9
(not `timeout(1)`'s 124): the session file has an `end` row with
`stop: timeout` and `report: delivered|missing`, and the report file is
written only if the report arrived. The session log records a
`time_budget` event with the start time, the limit and the reserve, so a
reader computes the real window. The run's checks are not run on a
timeout stop and `--checks-out` says `skipped`. Coordinators that count
from process launch should leave a margin for startup.

## 3. Per-model parameters live in `extra_body` → [HOWTO-THINKING.md](HOWTO-THINKING.md)

kabli has no `--thinking` flag and no vendor-compat table. Whatever the
server wants goes into `extra_body`, merged verbatim into the request
body, last (so it can override `temperature` or `max_tokens`):

```toml
extra_body = { chat_template_kwargs = { enable_thinking = true } }
```

The parameter name is a property of the **server**, not of kabli:
`chat_template_kwargs.enable_thinking`, plain `thinking`, or
`reasoning_effort` — they differ, and some servers ignore the wrong one.
**A wrong key is silent: HTTP 200, no error, exit 0, just no reasoning
tokens.** Keep the per-provider map in the harness.

To verify thinking is actually on, run with `--dump-wire` and read the
wire file: the request body shows what you sent, the reply shows the
reasoning text — empty reasoning means the model was not thinking. See
[PECULIARITIES.md](PECULIARITIES.md) section 4.

## 4. Policy you will trip on → [HOWTO-POLICY.md](HOWTO-POLICY.md)

- `exec` has no human: approvals auto-deny. `--yolo` auto-allows matched
  rules; rule-less commands still need `--allow-unmatched` (with
  `--yolo`).
- File tools (`read_file`, `write_file`, `apply_patch`, `grep`,
  `read_skill`) are gated as much as the shell: in `exec` they need a
  matching `[[policy.tool_rules]]`, or `--yolo --allow-unmatched`.
- `shell = "gated"` (default): every shell command must match a policy
  rule. `shell = "open"` (or `--shell-open`): unmatched commands,
  redirect-to-file and `$()` are allowed; explicit `deny` rules, the
  key-file check, the file-tool gate and MCP stay gated. Ask rules still
  ask in `repl`/`acp` even when open; in `exec` open they allow. Open
  mode prints one warning line at startup.
- To limit a run to reads: name only read tools in `--tools` and allow
  their paths in `[[policy.tool_rules]]`. See
  [PECULIARITIES.md](PECULIARITIES.md) section 9.
- If a run can run again on the same machine, tell the model to check the
  current state first. Example: `--instructions verify.txt` with "Before
  any change or restart, check the current state. If it already matches,
  change nothing." Without that line, a run that asks to change a value
  can restart an already healthy service. The implicit form fails; the
  explicit form passes.
- `--how-to '<cmd>'` / `--how-to 'read_file path'` answers "what would
  this be decided as, and what rule changes it" offline — no model call,
  same gate the run uses.

## 5. Verify the run was real

- `--dump-wire` is the only record of the request body and the model's
  reasoning. Check it before trusting a comparison.
- The session log's first row says `mode`, `model`, `base_url` and
  `shell`; the `this run:` summary line on stderr gives calls, requests,
  tokens and wall time.
- `--print-config` shows every resolved value and its source.

## 6. As an ACP server

`kabli acp` speaks Agent Client Protocol v1 on stdin/stdout (for an
editor such as Zed — the snippet is in `kabli acp --help`). Policy is
repl-class, stdout is protocol-only; the shell gate mode comes from the
config file / startup flag and cannot be raised over ACP.
