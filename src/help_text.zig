//! blurb: Byte-exact operator-facing help text.
//! Byte-exact operator-facing help renderings
//! (pipe output = fixed 100-col layout; a tty rewraps interactively —
//! static text is the documented GAP).

const std = @import("std");
const strings = @import("strings.zig");

pub const HELP_LONG = (
    \\minimal (terminal) agent: the boring, inspectable, crash-tolerant, budget-capped, doing one core job predictably. A car with breaks;)
    \\
    \\First time driving kabli from a script or harness? docs/FIRST-RUN.md (run shape, exit codes, extra_body, --dump-wire).
    \\ --help below is the full reference; --how-to <probe> answers one policy question offline.
    \\
    \\Usage: kabli [OPTIONS] [COMMAND]
    \\
    \\Commands:
    \\ exec One-shot non-interactive task (approvals auto-deny; use --yolo to allow; the file tools read_file, write_file, apply_patch, grep and read_skill need matching [[policy.tool_rules]] or --yolo --allow-unmatched — reading is gated as much as writing). The task is the PROMPT argument, or --prompt-file (`-` reads stdin). Exit status: 0 the model finished; 1 the run failed, or the config file could not be loaded; 2 a --tool, --skill, --mcp, --tools, --instructions or --prompt-file name or file is invalid, or the first request cannot fit the context window; 3 the reply was cut by the output limit; 4 stopped by a budget (steps, repeated calls, no progress) before finishing, even if a report was delivered after the stop; 5 ended without a valid report (only with --report-schema); 6 a check (contract or gate) was broken when the run ended; 7 the same answer kept repeating, 8 the work needs more context than the window holds; 9 stopped at the time limit (max_run_seconds), not timeout(1)'s 124 — the session end row and the report still exist; 130 interrupted, 143 interrupted by SIGTERM
    \\ repl Interactive REPL
    \\ sessions List past sessions
    \\ acp Serve the Agent Client Protocol (ACP v1) over stdin/stdout, e.g. for Zed: {"agent_servers": {"kabli": {"command": "kabli", "args": ["acp"]}}}. Policy is repl-class: shell asks via the editor's permission UI (--yolo auto-allows), file tools gate by the repl triad (matched rules decide; unmatched ask unless --yolo), stdout is protocol-only. A client may narrow the mode but not raise it past the startup default: enabling yolo at runtime needs --acp-allow-escalation, and a raise is logged
    \\ help Print format docs (`tool`, `skill`) or a subcommand's help; with no topic, the general help
    \\
    \\Options:
    \\ --config <CONFIG>
    \\ path to config.toml (default ~/.kabli/config.toml)
    \\ --tools <TOOLS>
    \\ comma-separated tool allowlist (default: every tool). Unknown names fail at startup; the set is frozen per session and can only remove capabilities, never add
    \\ --tool <TOOL>
    \\ text-defined tool file (`+++` TOML frontmatter + shell body), repeatable. Loaded before `--tools` validation; missing files, bad names, and builtin collisions fail at startup. full format: `kabli help tool`
    \\ --skill <SKILL>
    \\ skill file (`---` frontmatter + markdown body) or a directory containing `SKILL.md`, repeatable. No directory scanning — a skill the operator did not name can never load. full format: `kabli help skill`
    \\ --mcp <MCP>
    \\ enable a server ALREADY declared under `[mcp.<name>]` in the config, repeatable. This flag only switches one on; it never defines a server. Nothing is enabled without naming it here: no autodiscovery, and a project-local `.mcp.json` is never read. Omit and not one of that server's tools is in the registry; with it, every tool it advertises is, by its own name and schema
    \\ --print-config
    \\ print the fully-resolved config (file + KABLI_TUNE_* env + defaults) as TOML and exit. use it to see every accepted [tuning] key with its real value, or to check what env overrides actually did. secrets are never printed — only the NAME of the env var that holds one. a `# network:` line names the one host kabli dials (the model endpoint); MCP servers are local children and their egress is their own
    \\ --how-to <PROBE>
    \\ answer one question about this config's policy, offline, and exit: what a command, a file tool or a text-tool call would be DECIDED as, and the exact rule to write to change it. The verdict comes from the same gate a run uses, so it cannot disagree with one. Examples: --how-to 'wc -l f' | 'read_file src/main.rs' | 'web_fetch {"url":"https://example.com"}' | no_progress_warn_steps
    \\ --stacktrace
    \\ print a full stack trace on a panic or a failed run (env KABLI_STACKTRACE=1). the shipped binary is stripped, so frames show addresses only; build with -Dstrip=false or -Doptimize=Debug for source lines. the default is a terse one-line thread-N-panic message
    \\ --dump-wire
    \\ the only record of what was actually sent and what the model actually thought: each model request and its streamed reply go to <session-dir>/wire-<id>-<n>.json, one file per request (env KABLI_DUMP_WIRE=1): the exact request body (so a server-specific key in extra_body can be checked) plus the reply text and reasoning (empty reasoning = the model was not thinking). the active api key is redacted. off by default; a side channel that never changes the run
    \\ --instructions <INSTRUCTIONS>
    \\ file whose text is appended to the system message: the standing instructions for this run. Config key `instructions`; flag and file only (no env route). A missing, unreadable or empty file is a startup error (exit 2). A resumed session keeps the system message from its log and warns when these instructions differ from it
    \\ --report-schema <REPORT_SCHEMA>
    \\ JSON Schema file for the result: the run gets a `report` tool whose parameters are this schema, validates every call inside the run, and ends on a valid one. Supported keywords: type, properties, required, enum, items, additionalProperties, description; anything else is a startup error (exit 2). Config key `report_schema`; flag and file only. WITHOUT a schema a budget stop (exit 4) produces no report and no final text: the extra request after a stop needs the report tool to exist
    \\ --check-file <CHECK_FILE>
    \\ a file of [[check]] tables (name, kind = contract | gate | flag, command, timeout_s), repeatable; joined with the config file's [[check]] tables. exec only. A contract: the command's output must stay what it was at the start. A gate: must exit 0 before a result is accepted. A flag: run at the end and recorded, never blocks. Checks run in a fresh process from the starting directory with a cleared environment, never in the agent's shell. A check that calls a project script trusts that script: guard it with a contract of its own
    \\ --session-dir <SESSION_DIR>
    \\ directory for session logs (default ~/.kabli/sessions); config key session_dir, env KABLI_SESSION_DIR. Moves only the logs: KABLI_HOME also moves the config file. File tools can never write into it, but the persistent shell runs as the same user and can: for a log the agent cannot alter, put the directory where the agent's processes cannot write
    \\ --model <MODEL>
    \\ model id (overrides the config file and KABLI_MODEL)
    \\ --base-url <BASE_URL>
    \\ OpenAI-compatible base URL (overrides the config file and KABLI_BASE_URL). There is no default: an unconfigured endpoint is a loud startup error, never a silent probe
    \\ --api-key-env <API_KEY_ENV>
    \\ name of the env var holding the API key. NEVER the key itself
    \\ --api-key-file <API_KEY_FILE>
    \\ path to a file holding the API key, read once at startup (KABLI_API_KEY_FILE). filesystem permissions are the operator's job; kabli warns only if the file is world-readable. setting this AND the api_key_env variable is a startup error that names both
    \\ --temperature <TEMPERATURE>
    \\ sampling temperature
    \\ --context-window <CONTEXT_WINDOW>
    \\ tokens assumed for compaction math (a TRIGGER, not a recall claim)
    \\ --max-tokens <MAX_TOKENS>
    \\ output budget per request
    \\ --max-continuations <MAX_CONTINUATIONS>
    \\ auto-continuations allowed per turn when a reply hits the output limit
    \\ --max-steps <MAX_STEPS>
    \\ tool-calling steps allowed per turn
    \\ --max-run-seconds <MAX_RUN_SECONDS>
    \\ total time limit for the run's model work, seconds; 0 = off (default). Active time, not wall-clock (host sleep is not counted); startup and --resume replay are not counted. The last part of the limit is reserved for the final report. Stop = timeout, exit 9
    \\ -h, --help
    \\ Print help
    \\ -V, --version
    \\ Print version
    \\
    \\Tuning keys:
    \\ --shell-bin <SHELL_BIN>
    \\ shell used for the persistent shell ([tuning] key `shell_bin`)
    \\ --shell-default-timeout-s <SHELL_DEFAULT_TIMEOUT_S>
    \\ default per-command timeout, seconds ([tuning] key `shell_default_timeout_s`)
    \\ --shell-max-timeout-s <SHELL_MAX_TIMEOUT_S>
    \\ ceiling a single command may request, seconds ([tuning] key `shell_max_timeout_s`)
    \\ --shell-env-passthrough <SHELL_ENV_PASSTHROUGH>
    \\ env names forwarded into the shell (repeatable) ([tuning] key `shell_env_passthrough`; repeatable)
    \\ --read-max-lines <READ_MAX_LINES>
    \\ max lines read_file returns ([tuning] key `read_max_lines`)
    \\ --grep-max-matches <GREP_MAX_MATCHES>
    \\ max matches grep returns ([tuning] key `grep_max_matches`)
    \\ --grep-max-line-chars <GREP_MAX_LINE_CHARS>
    \\ max chars of context per grep match ([tuning] key `grep_max_line_chars`)
    \\ --grep-max-dirs <GREP_MAX_DIRS>
    \\ max directories grep walks ([tuning] key `grep_max_dirs`)
    \\ --grep-max-files <GREP_MAX_FILES>
    \\ max files grep walks ([tuning] key `grep_max_files`)
    \\ --grep-skip-dir <GREP_SKIP_DIRS>
    \\ directories grep never descends into (repeatable) ([tuning] key `grep_skip_dirs`; repeatable)
    \\ --skill-max-chars <SKILL_MAX_CHARS>
    \\ max chars a skill body may hold ([tuning] key `skill_max_chars`)
    \\ --result-max-chars <RESULT_MAX_CHARS>
    \\ max chars kept per tool result ([tuning] key `result_max_chars`)
    \\ --read-max-file-bytes <READ_MAX_FILE_BYTES>
    \\ ceiling on RAW bytes read_file loads ([tuning] key `read_max_file_bytes`) — a big file that renders small still gets read
    \\ --read-max-bytes <READ_MAX_BYTES>
    \\ max bytes read_file returns ([tuning] key `read_max_bytes`)
    \\ --shell-inflight-chars <SHELL_INFLIGHT_CHARS>
    \\ chars kept from a running command ([tuning] key `shell_inflight_chars`)
    \\ --shell-inflight-keep <SHELL_INFLIGHT_KEEP>
    \\ tail chars kept when truncating output ([tuning] key `shell_inflight_keep`)
    \\ --acp-max-frame-bytes <ACP_MAX_FRAME_BYTES>
    \\ max ACP frame size ([tuning] key `acp_max_frame_bytes`)
    \\ --acp-replay-max-chars <ACP_REPLAY_MAX_CHARS>
    \\ max chars of replayed session text on ACP session/load ([tuning] key `acp_replay_max_chars`, default 8000)
    \\ --await-reply-s <AWAIT_REPLY_S>
    \\ seconds to wait for the ACP editor's reply; 0 = unbounded (the shipped default) ([tuning] key `await_reply_s`)
    \\ --parallel-max <PARALLEL_MAX>
    \\ how many parallel-safe tool calls run at once; 1 = serial, the default ([tuning] key `parallel_max`)
    \\ --parallel-jooksupoiss-max <PARALLEL_JOOKSUPOISS_MAX>
    \\ a tighter at-once cap for jooksupoiss worker children ([tuning] key `parallel_jooksupoiss_max`)
    \\ --post-timeout-s <POST_TIMEOUT_S>
    \\ whole-request timeout, seconds ([tuning] key `post_timeout_s`)
    \\ --stall-timeout-s <STALL_TIMEOUT_S>
    \\ max gap between stream chunks, seconds ([tuning] key `stall_timeout_s`)
    \\ --post-json-timeout-s <POST_JSON_TIMEOUT_S>
    \\ timeout for non-streaming calls, seconds ([tuning] key `post_json_timeout_s`)
    \\ --chat-retries <CHAT_RETRIES>
    \\ attempts per chat request ([tuning] key `chat_retries`)
    \\ --retry-backoff-s <RETRY_BACKOFF_S>
    \\ backoff between attempts, seconds ([tuning] key `retry_backoff_s`)
    \\ --retry-max-wait-s <RETRY_MAX_WAIT_S>
    \\ ceiling on a wait taken from a server's Retry-After, seconds ([tuning] key `retry_max_wait_s`)
    \\ --chat-retry-budget-s <CHAT_RETRY_BUDGET_S>
    \\ seconds one chat call may spend waiting out declared windows, 0 = no budget ([tuning] key `chat_retry_budget_s`)
    \\ --text-repeat-limit <TEXT_REPEAT_LIMIT>
    \\ 0 turns the stream repetition detector off ([tuning] key `text_repeat_limit`)
    \\ --stream-words-n <STREAM_WORDS_N>
    \\ window length N: one window starts at each word position ([tuning] key `stream_words_n`)
    \\ --stream-span-a <STREAM_SPAN_A>
    \\ Rule A span: three occurrences of one key within it fire ([tuning] key `stream_span_a`)
    \\ --stream-span-b <STREAM_SPAN_B>
    \\ Rule B span and the cluster-reset distance ([tuning] key `stream_span_b`)
    \\ --stream-capacity <STREAM_CAPACITY>
    \\ tracker window-key capacity; must exceed the larger span plus N ([tuning] key `stream_capacity`)
    \\ --stream-sep-run <STREAM_SEP_RUN>
    \\ punctuation-or-symbol scalars per reserved word in a run ([tuning] key `stream_sep_run`)
    \\ --stream-reply-strictness-pct <STREAM_REPLY_STRICTNESS_PCT>
    \\ percent the reply instance's spans scale by, stricter than thinking ([tuning] key `stream_reply_strictness_pct`)
    \\ --compact-pct <COMPACT_PCT>
    \\ hard backstop: percent of window that forces compaction ([tuning] key `compact_pct`)
    \\ --compact-headroom <COMPACT_HEADROOM>
    \\ tokens held back from the window ([tuning] key `compact_headroom`)
    \\ --compact-floor <COMPACT_FLOOR>
    \\ never compact below this many tokens ([tuning] key `compact_floor`)
    \\ --compact-keep-pct <COMPACT_KEEP_PCT>
    \\ percent of the window kept after compaction ([tuning] key `compact_keep_pct`)
    \\ --compact-replay-max-bytes <COMPACT_REPLAY_MAX_BYTES>
    \\ above this, summarise instead of replaying ([tuning] key `compact_replay_max_bytes`)
    \\ --compact-soft-pct <COMPACT_SOFT_PCT>
    \\ percent of the window where the soft incremental fold starts; 0 disables it ([tuning] key `compact_soft_pct`)
    \\ --compact-min-fold-pct <COMPACT_MIN_FOLD_PCT>
    \\ smallest increment a soft fold will summarize, percent of window ([tuning] key `compact_min_fold_pct`)
    \\ --compact-summary-budget-pct <COMPACT_SUMMARY_BUDGET_PCT>
    \\ summary text the zone may hold, percent of window ([tuning] key `compact_summary_budget_pct`)
    \\ --prompt-budget-bytes <PROMPT_BUDGET_BYTES>
    \\ byte ceiling for the fixed prompt, the system message plus tool definitions, serialized as sent; over it the run refuses at startup ([tuning] key `prompt_budget_bytes`)
    \\ --verify-exempt <VERIFY_EXEMPT>
    \\ tool names exempted from the verification precondition gate: a passing re-run dispatches without being refused first ([tuning] key `verify_exempt`)
    \\ --step-repeat-limit <STEP_REPEAT_LIMIT>
    \\ 0 keeps the step-level repetition detector off (section 14 ships disabled) ([tuning] key `step_repeat_limit`)
    \\ --step-repeat-jaccard-pct <STEP_REPEAT_JACCARD_PCT>
    \\ Jaccard percent for consecutive action sets after a continuation ([tuning] key `step_repeat_jaccard_pct`)
    \\ --step-repeat-cycle-len <STEP_REPEAT_CYCLE_LEN>
    \\ a cycle of up to this many step outcomes counts ([tuning] key `step_repeat_cycle_len`)
    \\ --step-repeat-cycles <STEP_REPEAT_CYCLES>
    \\ repetitions of the cycle that make one strike ([tuning] key `step_repeat_cycles`)
    \\ --step-repeat-error-steps <STEP_REPEAT_ERROR_STEPS>
    \\ the same error ending this many steps in a row ([tuning] key `step_repeat_error_steps`)
    \\ always on, no knob: an autonomous loop guard catches one action shape repeated with only a counter changing (epipe1, epipe2, ...); it warns once, then stops the run, even when section 14 above is off
    \\ --spill-max-bytes <SPILL_MAX_BYTES>
    \\ largest tool result kept on disk when cut ([tuning] key `spill_max_bytes`)
    \\ --repeat-call-limit <REPEAT_CALL_LIMIT>
    \\ identical pure-reads allowed per signature ([tuning] key `repeat_call_limit`)
    \\ --repeat-stop-after <REPEAT_STOP_AFTER>
    \\ refused repeats before the turn stops ([tuning] key `repeat_stop_after`)
    \\ --no-progress-warn-steps <NO_PROGRESS_WARN_STEPS>
    \\ consecutive silent steps before no-progress warning ([tuning] key `no_progress_warn_steps`)
    \\ --shell-repeat-limit <SHELL_REPEAT_LIMIT>
    \\ identical shell calls allowed per signature ([tuning] key `shell_repeat_limit`)
    \\ --repeat-exec-limit <REPEAT_EXEC_LIMIT>
    \\ same command executions allowed with no write between, whatever the output; 0 = off
    \\ ([tuning] key `repeat_exec_limit`)
    \\
    \\ --verify-fail-warn <VERIFY_FAIL_WARN>
    \\ consecutive failures of one command before a "keeps failing" note ([tuning] key `verify_fail_warn`)
    \\
    \\ --verify-fail-stop <VERIFY_FAIL_STOP>
    \\ consecutive failures of one command across edits before it is stopped as a loop; 0 = off
    \\ ([tuning] key `verify_fail_stop`)
    \\
    \\ --repeat-run-limit <REPEAT_RUN_LIMIT>
    \\ total runs of one command (digit-insensitive) per turn before it is stopped as a loop; 0 = off
    \\ ([tuning] key `repeat_run_limit`)
    \\ --repeat-error-stop <REPEAT_ERROR_STOP>
    \\ consecutive failures of one write tool with the same error (arguments may vary) before it is stopped as a loop; 0 = off
    \\ ([tuning] key `repeat_error_stop`)
    \\ --stream-loop-run-strikes <STREAM_LOOP_RUN_STRIKES>
    \\ thinking-stream strikes across the whole run before the turn is stopped as a loop; 0 = off
    \\ ([tuning] key `stream_loop_run_strikes`)
    \\ --repetition-penalty-milli <REPETITION_PENALTY_MILLI>
    \\ strike-retry repetition penalty in milli-units, 1100 = 1.1; 0 = off
    \\ ([tuning] key `repetition_penalty_milli`)
    \\ --frequency-penalty-milli <FREQUENCY_PENALTY_MILLI>
    \\ strike-retry frequency penalty in milli-units, 300 = 0.3; 0 = off
    \\ ([tuning] key `frequency_penalty_milli`)
    \\ --presence-penalty-milli <PRESENCE_PENALTY_MILLI>
    \\ strike-retry presence penalty in milli-units, 300 = 0.3; 0 = off
    \\ ([tuning] key `presence_penalty_milli`)
    \\ --session-header-name <SESSION_HEADER_NAME>
    \\ name of the per-conversation routing-affinity header ([tuning] key `session_header_name`; not a protocol session id)
    \\ --session-header
    \\ send the per-conversation routing-affinity header to pin a conversation to one worker ([tuning] key `session_header`; default on, so --no-session-header turns it off; not a protocol session id)
    \\ --no-session-header
    \\ do not send the per-conversation session header
    \\
    \\Endpoint (env beats the config file; there is no built-in
    \\default, so an unconfigured endpoint is a loud startup error):
    \\ KABLI_BASE_URL OpenAI-compatible base URL, e.g. https://host/v1
    \\ KABLI_MODEL model id sent to that endpoint
    \\ KABLI_API_KEY the API key. NEVER put a key in the config file —
    \\ the config only NAMES the variable to read
    \\ (api_key_env = "KABLI_API_KEY"), so the same config
    \\ works across environments without editing it.
    \\ KABLI_TUNE_SESSION_HEADER / KABLI_TUNE_SESSION_HEADER_NAME
    \\ extra header, for relays that need tenant routing
    \\
    \\Tuning overrides (each also settable under [tuning] in the config file):
    \\ KABLI_TUNE_<KEY> uppercased key of any [tuning] entry, e.g.
    \\ KABLI_TUNE_READ_MAX_LINES=4000. Same precedence as
    \\ the endpoint above: env wins, the config file fills
    \\ only the keys env leaves out — an env value set even
    \\ to the same value the file spells still wins, and
    \\ --print-config shows what was overridden. Run
    \\ --print-config for all 66 keys + values.
    \\
    \\Everywhere (each setting below is settable by flag AND config key,
    \\and --print-config reports which one won):
    \\ --model --base-url --temperature --context-window --max-tokens
    \\ --max-continuations --max-steps --api-key-env --session-dir
    \\ top-level scalars, also KABLI_<KEY> in the env
    \\ (KABLI_MAX_STEPS, KABLI_CONTEXT_WINDOW,...).
    \\ A flag beats env, env beats the file, the file beats
    \\ the default (--print-config marks the winner per key
    \\ and names what an env value overrode).
    \\ --tools the tool allow-list; config key tools. A server's
    \\ tools are named individually or all at once as
    \\ server/* (--mcp stub --tools 'shell,stub/*').
    \\ FLAG + FILE ONLY — replaces rather than merges, and has
    \\ NO KABLI_* env route.
    \\ --tool --skill --mcp paths and server names; the config key is
    \\ tool_paths / skill_paths / mcp_servers. These UNION
    \\ across surfaces rather than overriding: naming one
    \\ on the command line adds to the config, it never
    \\ discards it. No scanning, ever.
    \\ FLAG + FILE ONLY — these three, and --yolo below,
    \\ have NO KABLI_* env route; put
    \\ them in the config file instead.
    \\ --yolo skip approval prompts. Config key yolo; either
    \\ surface can turn it on, neither can turn it off.
    \\ --shell-open / --shell-gated the shell gate mode. Config key shell
    \\ (`gated`, the default, or `open`). `open` lifts
    \\ unmatched commands, redirect-to-file and command
    \\ substitution; explicit deny rules, the api-key-file
    \\ check, the file-tool gate and MCP still bind. An
    \\ ask rule still asks where a human is attached
    \\ (repl, acp); exec turns it into allow, like yolo.
    \\ Set at startup only: no runtime raise, no ACP control,
    \\ and a jooksupoiss worker is always gated.
    \\ FLAG + FILE ONLY — no KABLI_* env route.
    \\
    \\All 66 [tuning] keys are flags too — see the Tuning keys section below.
    \\Their names are the config key with underscores turned into dashes, so
    \\read-max-lines is the flag for read_max_lines. The two list keys
    \\(--grep-skip-dir, --shell-env-passthrough) are repeatable. A tuning flag
    \\REPLACES the file and env values rather than merging with them.
    \\
) ++ strings.TIMEOUTS ++ (
    \\
    \\Repetition of the model's own words is a different failure than an
    \\unreachable server, and the loop that bounds the calls cannot see it: an
    \\answer that re-prints the previous answer burns turns without a single
    \\tool call. Knobs bound the model's text:
    \\ --text-repeat-limit 0 turns the stream repetition detector off
    \\ (default 3 arms it — a documented value, like
    \\ compact-soft-pct).
    \\ --stream-words-n window length N (default 96); one window
    \\ starts at each word position.
    \\ --stream-span-a Rule A span (default 288): three occurrences
    \\ of one window key within it fire.
    \\ --stream-span-b Rule B span and the cluster-reset distance
    \\ (default 864): three keys with nine
    \\ non-overlapping occurrences inside it fire.
    \\ --stream-capacity tracker window-key capacity (default 2048);
    \\ must exceed the larger span plus N, checked at
    \\ load. Exit 7, stop kind stream_loop, so a
    \\ harness sees degeneration, not a finish.
    \\ --stream-sep-run punctuation-or-symbol scalars per reserved
    \\ word (default 16): a punctuation collapse stays
    \\ visible.
    \\ --stream-reply-strictness-pct percent the reply domain's spans scale
    \\ by (default 150): the text the operator reads
    \\ needs stricter spans than the thinking text.
    \\ --step-repeat-limit 0 keeps the step-level repetition detector
    \\ off (default 0: section 14 ships disabled —
    \\ enable it when the incident logs support it).
    \\--print-config shows which surface supplied every value.
    \\
    \\NOT everywhere, on purpose:
    \\ --config / KABLI_CONFIG bootstrap — a file cannot name its own path.
    \\ --print-config -V -h actions, not settings. print_config = true
    \\ in a file would mean the tool only ever prints config.
    \\ --api-key deliberately absent: a key on a command line
    \\ is world-readable via ps. Env only, and the
    \\ config only NAMES the variable.
    \\
) ++ strings.KNOBS ++ (
    \\ LOCAL MODEL SERVERS Point
    \\ base_url at your server (or let a UI resolve it and
    \\ pass --config). Nothing is probed, ever: an
    \\ unconfigured endpoint is a loud error, never a
    \\ silent remote.
    \\
    \\ extra_body backend-specific request keys, merged verbatim into
    \\ the request body. kabli knows no vendor dialect, so
    \\ anything server-specific goes here:
    \\ extra_body = { chat_template_kwargs
    \\ = { enable_thinking = false } }
    \\ Merged last (an entry can override temperature or
    \\ max_tokens). Omit to send nothing extra.
);

pub const HELP_BARE = (
    \\minimal (terminal) agent: the boring, inspectable, crash-tolerant, budget-capped, doing one core job predictably. A car with breaks;)
    \\
    \\First time driving kabli from a script or harness? docs/FIRST-RUN.md (run shape, exit codes, extra_body, --dump-wire).
    \\ --help below is the full reference; --how-to <probe> answers one policy question offline.
    \\
    \\Usage: kabli [OPTIONS] [COMMAND]
    \\
    \\Commands:
    \\ exec One-shot non-interactive task (approvals auto-deny; use --yolo to allow; the file tools read_file, write_file, apply_patch, grep and read_skill need matching [[policy.tool_rules]] or --yolo --allow-unmatched — reading is gated as much as writing). The task is the PROMPT argument, or --prompt-file (`-` reads stdin). Exit status: 0 the model finished; 1 the run failed, or the config file could not be loaded; 2 a --tool, --skill, --mcp, --tools, --instructions or --prompt-file name or file is invalid, or the first request cannot fit the context window; 3 the reply was cut by the output limit; 4 stopped by a budget (steps, repeated calls, no progress) before finishing, even if a report was delivered after the stop; 5 ended without a valid report (only with --report-schema); 6 a check (contract or gate) was broken when the run ended; 7 the same answer kept repeating, 8 the work needs more context than the window holds; 9 stopped at the time limit (max_run_seconds), not timeout(1)'s 124 — the session end row and the report still exist; 130 interrupted, 143 interrupted by SIGTERM
    \\ repl Interactive REPL
    \\ sessions List past sessions
    \\ acp Serve the Agent Client Protocol (ACP v1) over stdin/stdout, e.g. for Zed: {"agent_servers": {"kabli": {"command": "kabli", "args": ["acp"]}}}. Policy is repl-class: shell asks via the editor's permission UI (--yolo auto-allows), file tools gate by the repl triad (matched rules decide; unmatched ask unless --yolo), stdout is protocol-only. A client may narrow the mode but not raise it past the startup default: enabling yolo at runtime needs --acp-allow-escalation, and a raise is logged
    \\ help Print format docs (`tool`, `skill`) or a subcommand's help; with no topic, the general help
    \\
    \\Options:
    \\ --config <CONFIG>
    \\ path to config.toml (default ~/.kabli/config.toml)
    \\
    \\ --tools <TOOLS>
    \\ comma-separated tool allowlist (default: every tool). Unknown names fail at startup; the set is frozen per session and can only remove capabilities, never add
    \\
    \\ --tool <TOOL>
    \\ text-defined tool file (`+++` TOML frontmatter + shell body), repeatable. Loaded before `--tools` validation; missing files, bad names, and builtin collisions fail at startup. full format: `kabli help tool`
    \\
    \\ --skill <SKILL>
    \\ skill file (`---` frontmatter + markdown body) or a directory containing `SKILL.md`, repeatable. No directory scanning — a skill the operator did not name can never load. full format: `kabli help skill`
    \\
    \\ --mcp <MCP>
    \\ enable a server ALREADY declared under `[mcp.<name>]` in the config, repeatable. This flag only switches one on; it never defines a server. Nothing is enabled without naming it here: no autodiscovery, and a project-local `.mcp.json` is never read. Omit and not one of that server's tools is in the registry; with it, every tool it advertises is, by its own name and schema
    \\
    \\ --print-config
    \\ print the fully-resolved config (file + KABLI_TUNE_* env + defaults) as TOML and exit. use it to see every accepted [tuning] key with its real value, or to check what env overrides actually did. secrets are never printed — only the NAME of the env var that holds one. a `# network:` line names the one host kabli dials (the model endpoint); MCP servers are local children and their egress is their own
    \\
    \\ --how-to <PROBE>
    \\ answer one question about this config's policy, offline, and exit: what a command, a file tool or a text-tool call would be DECIDED as, and the exact rule to write to change it. The verdict comes from the same gate a run uses, so it cannot disagree with one. Examples: --how-to 'wc -l f' | 'read_file src/main.rs' | 'web_fetch {"url":"https://example.com"}' | no_progress_warn_steps
    \\ --stacktrace
    \\ print a full stack trace on a panic or a failed run (env KABLI_STACKTRACE=1). the shipped binary is stripped, so frames show addresses only; build with -Dstrip=false or -Doptimize=Debug for source lines. the default is a terse one-line thread-N-panic message
    \\ --dump-wire
    \\ the only record of what was actually sent and what the model actually thought: each model request and its streamed reply go to <session-dir>/wire-<id>-<n>.json, one file per request (env KABLI_DUMP_WIRE=1): the exact request body (so a server-specific key in extra_body can be checked) plus the reply text and reasoning (empty reasoning = the model was not thinking). the active api key is redacted. off by default; a side channel that never changes the run
    \\
    \\ --instructions <INSTRUCTIONS>
    \\ file whose text is appended to the system message: the standing instructions for this run. Config key `instructions`; flag and file only (no env route). A missing, unreadable or empty file is a startup error (exit 2). A resumed session keeps the system message from its log and warns when these instructions differ from it
    \\
    \\ --report-schema <REPORT_SCHEMA>
    \\ JSON Schema file for the result: the run gets a `report` tool whose parameters are this schema, validates every call inside the run, and ends on a valid one. Supported keywords: type, properties, required, enum, items, additionalProperties, description; anything else is a startup error (exit 2). Config key `report_schema`; flag and file only. WITHOUT a schema a budget stop (exit 4) produces no report and no final text: the extra request after a stop needs the report tool to exist
    \\
    \\ --check-file <CHECK_FILE>
    \\ a file of [[check]] tables (name, kind = contract | gate | flag, command, timeout_s), repeatable; joined with the config file's [[check]] tables. exec only. A contract: the command's output must stay what it was at the start. A gate: must exit 0 before a result is accepted. A flag: run at the end and recorded, never blocks. Checks run in a fresh process from the starting directory with a cleared environment, never in the agent's shell. A check that calls a project script trusts that script: guard it with a contract of its own
    \\
    \\ --session-dir <SESSION_DIR>
    \\ directory for session logs (default ~/.kabli/sessions); config key session_dir, env KABLI_SESSION_DIR. Moves only the logs: KABLI_HOME also moves the config file. File tools can never write into it, but the persistent shell runs as the same user and can: for a log the agent cannot alter, put the directory where the agent's processes cannot write
    \\
    \\ --model <MODEL>
    \\ model id (overrides the config file and KABLI_MODEL)
    \\
    \\ --base-url <BASE_URL>
    \\ OpenAI-compatible base URL (overrides the config file and KABLI_BASE_URL). There is no default: an unconfigured endpoint is a loud startup error, never a silent probe
    \\
    \\ --api-key-env <API_KEY_ENV>
    \\ name of the env var holding the API key. NEVER the key itself
    \\ --api-key-file <API_KEY_FILE>
    \\ path to a file holding the API key, read once at startup (KABLI_API_KEY_FILE). filesystem permissions are the operator's job; kabli warns only if the file is world-readable. setting this AND the api_key_env variable is a startup error that names both
    \\
    \\ --temperature <TEMPERATURE>
    \\ sampling temperature
    \\
    \\ --context-window <CONTEXT_WINDOW>
    \\ tokens assumed for compaction math (a TRIGGER, not a recall claim)
    \\
    \\ --max-tokens <MAX_TOKENS>
    \\ output budget per request
    \\
    \\ --max-continuations <MAX_CONTINUATIONS>
    \\ auto-continuations allowed per turn when a reply hits the output limit
    \\
    \\ --max-steps <MAX_STEPS>
    \\ tool-calling steps allowed per turn
    \\ --max-run-seconds <MAX_RUN_SECONDS>
    \\ total time limit for the run's model work, seconds; 0 = off (default). Active time, not wall-clock (host sleep is not counted); startup and --resume replay are not counted. The last part of the limit is reserved for the final report. Stop = timeout, exit 9
    \\
    \\ -h, --help
    \\ Print help
    \\
    \\ -V, --version
    \\ Print version
    \\
    \\Tuning keys:
    \\ --shell-bin <SHELL_BIN>
    \\ shell used for the persistent shell ([tuning] key `shell_bin`)
    \\
    \\ --shell-default-timeout-s <SHELL_DEFAULT_TIMEOUT_S>
    \\ default per-command timeout, seconds ([tuning] key `shell_default_timeout_s`)
    \\
    \\ --shell-max-timeout-s <SHELL_MAX_TIMEOUT_S>
    \\ ceiling a single command may request, seconds ([tuning] key `shell_max_timeout_s`)
    \\
    \\ --shell-env-passthrough <SHELL_ENV_PASSTHROUGH>
    \\ env names forwarded into the shell (repeatable) ([tuning] key `shell_env_passthrough`; repeatable)
    \\
    \\ --read-max-lines <READ_MAX_LINES>
    \\ max lines read_file returns ([tuning] key `read_max_lines`)
    \\
    \\ --grep-max-matches <GREP_MAX_MATCHES>
    \\ max matches grep returns ([tuning] key `grep_max_matches`)
    \\
    \\ --grep-max-line-chars <GREP_MAX_LINE_CHARS>
    \\ max chars of context per grep match ([tuning] key `grep_max_line_chars`)
    \\
    \\ --grep-max-dirs <GREP_MAX_DIRS>
    \\ max directories grep walks ([tuning] key `grep_max_dirs`)
    \\
    \\ --grep-max-files <GREP_MAX_FILES>
    \\ max files grep walks ([tuning] key `grep_max_files`)
    \\
    \\ --grep-skip-dir <GREP_SKIP_DIRS>
    \\ directories grep never descends into (repeatable) ([tuning] key `grep_skip_dirs`; repeatable)
    \\
    \\ --skill-max-chars <SKILL_MAX_CHARS>
    \\ max chars a skill body may hold ([tuning] key `skill_max_chars`)
    \\
    \\ --result-max-chars <RESULT_MAX_CHARS>
    \\ max chars kept per tool result ([tuning] key `result_max_chars`)
    \\
    \\ --read-max-file-bytes <READ_MAX_FILE_BYTES>
    \\ ceiling on RAW bytes read_file loads ([tuning] key `read_max_file_bytes`) — a big file that renders small still gets read
    \\
    \\ --read-max-bytes <READ_MAX_BYTES>
    \\ max bytes read_file returns ([tuning] key `read_max_bytes`)
    \\
    \\ --shell-inflight-chars <SHELL_INFLIGHT_CHARS>
    \\ chars kept from a running command ([tuning] key `shell_inflight_chars`)
    \\
    \\ --shell-inflight-keep <SHELL_INFLIGHT_KEEP>
    \\ tail chars kept when truncating output ([tuning] key `shell_inflight_keep`)
    \\
    \\ --acp-max-frame-bytes <ACP_MAX_FRAME_BYTES>
    \\ max ACP frame size ([tuning] key `acp_max_frame_bytes`)
    \\ --acp-replay-max-chars <ACP_REPLAY_MAX_CHARS>
    \\ max chars of replayed session text on ACP session/load ([tuning] key `acp_replay_max_chars`, default 8000)
    \\
    \\ --await-reply-s <AWAIT_REPLY_S>
    \\ seconds to wait for the ACP editor's reply; 0 = unbounded (the shipped default) ([tuning] key `await_reply_s`)
    \\ --parallel-max <PARALLEL_MAX>
    \\ how many parallel-safe tool calls run at once; 1 = serial, the default ([tuning] key `parallel_max`)
    \\ --parallel-jooksupoiss-max <PARALLEL_JOOKSUPOISS_MAX>
    \\ a tighter at-once cap for jooksupoiss worker children ([tuning] key `parallel_jooksupoiss_max`)
    \\
    \\ --post-timeout-s <POST_TIMEOUT_S>
    \\ whole-request timeout, seconds ([tuning] key `post_timeout_s`)
    \\
    \\ --stall-timeout-s <STALL_TIMEOUT_S>
    \\ max gap between stream chunks, seconds ([tuning] key `stall_timeout_s`)
    \\
    \\ --post-json-timeout-s <POST_JSON_TIMEOUT_S>
    \\ timeout for non-streaming calls, seconds ([tuning] key `post_json_timeout_s`)
    \\
    \\ --chat-retries <CHAT_RETRIES>
    \\ attempts per chat request ([tuning] key `chat_retries`)
    \\
    \\ --retry-backoff-s <RETRY_BACKOFF_S>
    \\ backoff between attempts, seconds ([tuning] key `retry_backoff_s`)
    \\
    \\ --retry-max-wait-s <RETRY_MAX_WAIT_S>
    \\ ceiling on a wait taken from a server's Retry-After, seconds ([tuning] key `retry_max_wait_s`)
    \\
    \\ --chat-retry-budget-s <CHAT_RETRY_BUDGET_S>
    \\ seconds one chat call may spend waiting out declared windows, 0 = no budget ([tuning] key `chat_retry_budget_s`)
    \\
    \\ --text-repeat-limit <TEXT_REPEAT_LIMIT>
    \\ 0 turns the stream repetition detector off ([tuning] key `text_repeat_limit`)
    \\
    \\ --stream-words-n <STREAM_WORDS_N>
    \\ window length N: one window starts at each word position ([tuning] key `stream_words_n`)
    \\
    \\ --stream-span-a <STREAM_SPAN_A>
    \\ Rule A span: three occurrences of one key within it fire ([tuning] key `stream_span_a`)
    \\
    \\ --stream-span-b <STREAM_SPAN_B>
    \\ Rule B span and the cluster-reset distance ([tuning] key `stream_span_b`)
    \\
    \\ --stream-capacity <STREAM_CAPACITY>
    \\ tracker window-key capacity; must exceed the larger span plus N ([tuning] key `stream_capacity`)
    \\
    \\ --stream-sep-run <STREAM_SEP_RUN>
    \\ punctuation-or-symbol scalars per reserved word in a run ([tuning] key `stream_sep_run`)
    \\
    \\ --stream-reply-strictness-pct <STREAM_REPLY_STRICTNESS_PCT>
    \\ percent the reply instance's spans scale by, stricter than thinking ([tuning] key `stream_reply_strictness_pct`)
    \\
    \\ --compact-pct <COMPACT_PCT>
    \\ hard backstop: percent of window that forces compaction ([tuning] key `compact_pct`)
    \\
    \\ --compact-headroom <COMPACT_HEADROOM>
    \\ tokens held back from the window ([tuning] key `compact_headroom`)
    \\
    \\ --compact-floor <COMPACT_FLOOR>
    \\ never compact below this many tokens ([tuning] key `compact_floor`)
    \\
    \\ --compact-keep-pct <COMPACT_KEEP_PCT>
    \\ percent of the window kept after compaction ([tuning] key `compact_keep_pct`)
    \\
    \\ --compact-replay-max-bytes <COMPACT_REPLAY_MAX_BYTES>
    \\ above this, summarise instead of replaying ([tuning] key `compact_replay_max_bytes`)
    \\
    \\ --compact-soft-pct <COMPACT_SOFT_PCT>
    \\ percent of the window where the soft incremental fold starts; 0 disables it ([tuning] key `compact_soft_pct`)
    \\
    \\ --compact-min-fold-pct <COMPACT_MIN_FOLD_PCT>
    \\ smallest increment a soft fold will summarize, percent of window ([tuning] key `compact_min_fold_pct`)
    \\
    \\ --compact-summary-budget-pct <COMPACT_SUMMARY_BUDGET_PCT>
    \\ summary text the zone may hold, percent of window ([tuning] key `compact_summary_budget_pct`)
    \\
    \\ --prompt-budget-bytes <PROMPT_BUDGET_BYTES>
    \\ byte ceiling for the fixed prompt, the system message plus tool definitions, serialized as sent; over it the run refuses at startup ([tuning] key `prompt_budget_bytes`)
    \\ --verify-exempt <VERIFY_EXEMPT>
    \\ tool names exempted from the verification precondition gate: a passing re-run dispatches without being refused first ([tuning] key `verify_exempt`)
    \\ --step-repeat-limit <STEP_REPEAT_LIMIT>
    \\ 0 keeps the step-level repetition detector off (section 14 ships disabled) ([tuning] key `step_repeat_limit`)
    \\ --step-repeat-jaccard-pct <STEP_REPEAT_JACCARD_PCT>
    \\ Jaccard percent for consecutive action sets after a continuation ([tuning] key `step_repeat_jaccard_pct`)
    \\ --step-repeat-cycle-len <STEP_REPEAT_CYCLE_LEN>
    \\ a cycle of up to this many step outcomes counts ([tuning] key `step_repeat_cycle_len`)
    \\ --step-repeat-cycles <STEP_REPEAT_CYCLES>
    \\ repetitions of the cycle that make one strike ([tuning] key `step_repeat_cycles`)
    \\ --step-repeat-error-steps <STEP_REPEAT_ERROR_STEPS>
    \\ the same error ending this many steps in a row ([tuning] key `step_repeat_error_steps`)
    \\ always on, no knob: an autonomous loop guard catches one action shape repeated with only a counter changing (epipe1, epipe2, ...); it warns once, then stops the run, even when section 14 above is off
    \\ --spill-max-bytes <SPILL_MAX_BYTES>
    \\ largest tool result kept on disk when cut ([tuning] key `spill_max_bytes`)
    \\
    \\ --repeat-call-limit <REPEAT_CALL_LIMIT>
    \\ identical pure-reads allowed per signature ([tuning] key `repeat_call_limit`)
    \\
    \\ --repeat-stop-after <REPEAT_STOP_AFTER>
    \\ refused repeats before the turn stops ([tuning] key `repeat_stop_after`)
    \\
    \\ --no-progress-warn-steps <NO_PROGRESS_WARN_STEPS>
    \\ consecutive silent steps before no-progress warning ([tuning] key `no_progress_warn_steps`)
    \\
    \\ --shell-repeat-limit <SHELL_REPEAT_LIMIT>
    \\ identical shell calls allowed per signature ([tuning] key `shell_repeat_limit`)
    \\
    \\ --repeat-exec-limit <REPEAT_EXEC_LIMIT>
    \\ same command executions allowed with no write between, whatever the output; 0 = off
    \\ ([tuning] key `repeat_exec_limit`)
    \\
    \\ --verify-fail-warn <VERIFY_FAIL_WARN>
    \\ consecutive failures of one command before a "keeps failing" note ([tuning] key `verify_fail_warn`)
    \\
    \\ --verify-fail-stop <VERIFY_FAIL_STOP>
    \\ consecutive failures of one command across edits before it is stopped as a loop; 0 = off
    \\ ([tuning] key `verify_fail_stop`)
    \\
    \\ --repeat-run-limit <REPEAT_RUN_LIMIT>
    \\ total runs of one command (digit-insensitive) per turn before it is stopped as a loop; 0 = off
    \\ ([tuning] key `repeat_run_limit`)
    \\ --repeat-error-stop <REPEAT_ERROR_STOP>
    \\ consecutive failures of one write tool with the same error (arguments may vary) before it is stopped as a loop; 0 = off
    \\ ([tuning] key `repeat_error_stop`)
    \\ --stream-loop-run-strikes <STREAM_LOOP_RUN_STRIKES>
    \\ thinking-stream strikes across the whole run before the turn is stopped as a loop; 0 = off
    \\ ([tuning] key `stream_loop_run_strikes`)
    \\
    \\ --repetition-penalty-milli <REPETITION_PENALTY_MILLI>
    \\ strike-retry repetition penalty in milli-units, 1100 = 1.1; 0 = off
    \\ ([tuning] key `repetition_penalty_milli`)
    \\ --frequency-penalty-milli <FREQUENCY_PENALTY_MILLI>
    \\ strike-retry frequency penalty in milli-units, 300 = 0.3; 0 = off
    \\ ([tuning] key `frequency_penalty_milli`)
    \\ --presence-penalty-milli <PRESENCE_PENALTY_MILLI>
    \\ strike-retry presence penalty in milli-units, 300 = 0.3; 0 = off
    \\ ([tuning] key `presence_penalty_milli`)
    \\ --session-header-name <SESSION_HEADER_NAME>
    \\ name of the per-conversation routing-affinity header ([tuning] key `session_header_name`; not a protocol session id)
    \\
    \\ --session-header
    \\ send the per-conversation routing-affinity header to pin a conversation to one worker ([tuning] key `session_header`; default on, so --no-session-header turns it off; not a protocol session id)
    \\
    \\ --no-session-header
    \\ do not send the per-conversation session header
    \\
    \\Endpoint (env beats the config file; there is no built-in
    \\default, so an unconfigured endpoint is a loud startup error):
    \\ KABLI_BASE_URL OpenAI-compatible base URL, e.g. https://host/v1
    \\ KABLI_MODEL model id sent to that endpoint
    \\ KABLI_API_KEY the API key. NEVER put a key in the config file —
    \\ the config only NAMES the variable to read
    \\ (api_key_env = "KABLI_API_KEY"), so the same config
    \\ works across environments without editing it.
    \\ KABLI_TUNE_SESSION_HEADER / KABLI_TUNE_SESSION_HEADER_NAME
    \\ extra header, for relays that need tenant routing
    \\
    \\Tuning overrides (each also settable under [tuning] in the config file):
    \\ KABLI_TUNE_<KEY> uppercased key of any [tuning] entry, e.g.
    \\ KABLI_TUNE_READ_MAX_LINES=4000. Same precedence as
    \\ the endpoint above: env wins, the config file fills
    \\ only the keys env leaves out — an env value set even
    \\ to the same value the file spells still wins, and
    \\ --print-config shows what was overridden. Run
    \\ --print-config for all 66 keys + values.
    \\
    \\Everywhere (each setting below is settable by flag AND config key,
    \\and --print-config reports which one won):
    \\ --model --base-url --temperature --context-window --max-tokens
    \\ --max-continuations --max-steps --api-key-env --session-dir
    \\ top-level scalars, also KABLI_<KEY> in the env
    \\ (KABLI_MAX_STEPS, KABLI_CONTEXT_WINDOW,...).
    \\ A flag beats env, env beats the file, the file beats
    \\ the default (--print-config marks the winner per key
    \\ and names what an env value overrode).
    \\ --tools the tool allow-list; config key tools. A server's
    \\ tools are named individually or all at once as
    \\ server/* (--mcp stub --tools 'shell,stub/*').
    \\ FLAG + FILE ONLY — replaces rather than merges, and has
    \\ NO KABLI_* env route.
    \\ --tool --skill --mcp paths and server names; the config key is
    \\ tool_paths / skill_paths / mcp_servers. These UNION
    \\ across surfaces rather than overriding: naming one
    \\ on the command line adds to the config, it never
    \\ discards it. No scanning, ever.
    \\ FLAG + FILE ONLY — these three, and --yolo below,
    \\ have NO KABLI_* env route; put
    \\ them in the config file instead.
    \\ --yolo skip approval prompts. Config key yolo; either
    \\ surface can turn it on, neither can turn it off.
    \\ --shell-open / --shell-gated the shell gate mode. Config key shell
    \\ (`gated`, the default, or `open`). `open` lifts
    \\ unmatched commands, redirect-to-file and command
    \\ substitution; explicit deny rules, the api-key-file
    \\ check, the file-tool gate and MCP still bind. An
    \\ ask rule still asks where a human is attached
    \\ (repl, acp); exec turns it into allow, like yolo.
    \\ Set at startup only: no runtime raise, no ACP control,
    \\ and a jooksupoiss worker is always gated.
    \\ FLAG + FILE ONLY — no KABLI_* env route.
    \\
    \\All 66 [tuning] keys are flags too — see the Tuning keys section below.
    \\Their names are the config key with underscores turned into dashes, so
    \\read-max-lines is the flag for read_max_lines. The two list keys
    \\(--grep-skip-dir, --shell-env-passthrough) are repeatable. A tuning flag
    \\REPLACES the file and env values rather than merging with them.
    \\
) ++ strings.TIMEOUTS ++ (
    \\
    \\Repetition of the model's own words is a different failure than an
    \\unreachable server, and the loop that bounds the calls cannot see it: an
    \\answer that re-prints the previous answer burns turns without a single
    \\tool call. Knobs bound the model's text:
    \\ --text-repeat-limit 0 turns the stream repetition detector off
    \\ (default 3 arms it — a documented value, like
    \\ compact-soft-pct).
    \\ --stream-words-n window length N (default 96); one window
    \\ starts at each word position.
    \\ --stream-span-a Rule A span (default 288): three occurrences
    \\ of one window key within it fire.
    \\ --stream-span-b Rule B span and the cluster-reset distance
    \\ (default 864): three keys with nine
    \\ non-overlapping occurrences inside it fire.
    \\ --stream-capacity tracker window-key capacity (default 2048);
    \\ must exceed the larger span plus N, checked at
    \\ load. Exit 7, stop kind stream_loop, so a
    \\ harness sees degeneration, not a finish.
    \\ --stream-sep-run punctuation-or-symbol scalars per reserved
    \\ word (default 16): a punctuation collapse stays
    \\ visible.
    \\ --stream-reply-strictness-pct percent the reply domain's spans scale
    \\ by (default 150): the text the operator reads
    \\ needs stricter spans than the thinking text.
    \\ --step-repeat-limit 0 keeps the step-level repetition detector
    \\ off (default 0: section 14 ships disabled —
    \\ enable it when the incident logs support it).
    \\--print-config shows which surface supplied every value.
    \\
    \\NOT everywhere, on purpose:
    \\ --config / KABLI_CONFIG bootstrap — a file cannot name its own path.
    \\ --print-config -V -h actions, not settings. print_config = true
    \\ in a file would mean the tool only ever prints config.
    \\ --api-key deliberately absent: a key on a command line
    \\ is world-readable via ps. Env only, and the
    \\ config only NAMES the variable.
    \\
) ++ strings.KNOBS ++ (
    \\ LOCAL MODEL SERVERS Point
    \\ base_url at your server (or let a UI resolve it and
    \\ pass --config). Nothing is probed, ever: an
    \\ unconfigured endpoint is a loud error, never a
    \\ silent remote.
    \\
    \\ extra_body backend-specific request keys, merged verbatim into
    \\ the request body. kabli knows no vendor dialect, so
    \\ anything server-specific goes here:
    \\ extra_body = { chat_template_kwargs
    \\ = { enable_thinking = false } }
    \\ Merged last (an entry can override temperature or
    \\ max_tokens). Omit to send nothing extra.
);

pub const HELP_EXEC =
    \\One-shot non-interactive task (approvals auto-deny; use --yolo to allow; the file tools read_file, write_file, apply_patch, grep and read_skill need matching [[policy.tool_rules]] or --yolo --allow-unmatched — reading is gated as much as writing). The task is the PROMPT argument, or --prompt-file (`-` reads stdin). Exit status: 0 the model finished; 1 the run failed, or the config file could not be loaded; 2 a --tool, --skill, --mcp, --tools, --instructions or --prompt-file name or file is invalid, or the first request cannot fit the context window; 3 the reply was cut by the output limit; 4 stopped by a budget (steps, repeated calls, no progress) before finishing, even if a report was delivered after the stop; 5 ended without a valid report (only with --report-schema); 6 a check (contract or gate) was broken when the run ended; 7 the same answer kept repeating, 8 the work needs more context than the window holds; 9 stopped at the time limit (max_run_seconds), not timeout(1)'s 124 — the session end row and the report still exist; 130 interrupted, 143 interrupted by SIGTERM
    \\
    \\Usage: exec [OPTIONS] [PROMPT]
    \\
    \\Arguments:
    \\ [PROMPT]
    \\ the task
    \\
    \\Options:
    \\ --checks-out <CHECKS_OUT>
    \\ write every check's final result, its output tail and the contracts' baselines (JSON) to this file. Needs checks
    \\
    \\ --report-out <REPORT_OUT>
    \\ write the validated report (JSON, one line) to this file. Needs --report-schema. Written for a budget stop too, when the model still delivered one
    \\
    \\ --prompt-file <PROMPT_FILE>
    \\ read the task from a file; `-` is stdin. Exclusive with PROMPT. The estimate of the first request (bytes/4) is checked against --context-window: over it, the run refuses to start; a prompt above the compaction threshold only warns, because the opening messages are never summarized
    \\
    \\ --yolo
    \\ run without approval prompts; rule-less commands are still denied unless --allow-unmatched is also given
    \\
    \\ --allow-unmatched
    \\ with --yolo: also run commands that match no policy rule
    \\
    \\ --shell-open
    \\ shell gate mode `open`: lift unmatched commands, redirect-to-file and $() (explicit deny rules, the key check, file tools and MCP stay gated); config key `shell`, startup only
    \\
    \\ --shell-gated
    \\ shell gate mode `gated` (the default): every shell command must match a policy rule
    \\
    \\ --cwd <CWD>
    \\ [default:.]
    \\
    \\ -h, --help
    \\ Print help
;

pub const HELP_REPL =
    \\Interactive REPL
    \\
    \\Usage: repl [OPTIONS]
    \\
    \\Options:
    \\ --yolo
    \\          
    \\
    \\ --cwd <CWD>
    \\ [default:.]
    \\
    \\ --resume <RESUME>
    \\ resume session id (see `kabli sessions`)
    \\
    \\ -h, --help
    \\ Print help
;

pub const HELP_SESSIONS =
    \\List past sessions
    \\
    \\Usage: sessions
    \\
    \\Options:
    \\ -h, --help
    \\ Print help
;

pub const HELP_ACP =
    \\Serve the Agent Client Protocol (ACP v1) over stdin/stdout, e.g. for Zed: {"agent_servers": {"kabli": {"command": "kabli", "args": ["acp"]}}}. Policy is repl-class: shell asks via the editor's permission UI (--yolo auto-allows), file tools gate by the repl triad (matched rules decide; unmatched ask unless --yolo), stdout is protocol-only. A client may narrow the mode but not raise it past the startup default: enabling yolo at runtime needs --acp-allow-escalation, and a raise is logged
    \\
    \\Usage: acp [OPTIONS]
    \\
    \\Options:
    \\ --yolo
    \\          
    \\
    \\ --cwd <CWD>
    \\ [default:.]
    \\
    \\ -h, --help
    \\ Print help
;

pub const XHELP_EXEC =
    \\One-shot non-interactive task (approvals auto-deny; use --yolo to allow; the file tools read_file, write_file, apply_patch, grep and read_skill need matching [[policy.tool_rules]] or --yolo --allow-unmatched — reading is gated as much as writing). The task is the PROMPT argument, or --prompt-file (`-` reads stdin). Exit status: 0 the model finished; 1 the run failed, or the config file could not be loaded; 2 a --tool, --skill, --mcp, --tools, --instructions or --prompt-file name or file is invalid, or the first request cannot fit the context window; 3 the reply was cut by the output limit; 4 stopped by a budget (steps, repeated calls, no progress) before finishing, even if a report was delivered after the stop; 5 ended without a valid report (only with --report-schema); 6 a check (contract or gate) was broken when the run ended; 7 the same answer kept repeating, 8 the work needs more context than the window holds; 9 stopped at the time limit (max_run_seconds), not timeout(1)'s 124 — the session end row and the report still exist; 130 interrupted, 143 interrupted by SIGTERM
    \\
    \\Usage: kabli exec [OPTIONS] [PROMPT]
    \\
    \\Arguments:
    \\ [PROMPT] the task
    \\
    \\Options:
    \\ --checks-out <CHECKS_OUT>
    \\ write every check's final result, its output tail and the contracts' baselines (JSON) to this file. Needs checks
    \\ --config <CONFIG>
    \\ path to config.toml (default ~/.kabli/config.toml)
    \\ --report-out <REPORT_OUT>
    \\ write the validated report (JSON, one line) to this file. Needs --report-schema. Written for a budget stop too, when the model still delivered one
    \\ --tools <TOOLS>
    \\ comma-separated tool allowlist (default: every tool). Unknown names fail at startup; the set is frozen per session and can only remove capabilities, never add
    \\ --prompt-file <PROMPT_FILE>
    \\ read the task from a file; `-` is stdin. Exclusive with PROMPT. The estimate of the first request (bytes/4) is checked against --context-window: over it, the run refuses to start; a prompt above the compaction threshold only warns, because the opening messages are never summarized
    \\ --tool <TOOL>
    \\ text-defined tool file (`+++` TOML frontmatter + shell body), repeatable. Loaded before `--tools` validation; missing files, bad names, and builtin collisions fail at startup. full format: `kabli help tool`
    \\ --skill <SKILL>
    \\ skill file (`---` frontmatter + markdown body) or a directory containing `SKILL.md`, repeatable. No directory scanning — a skill the operator did not name can never load. full format: `kabli help skill`
    \\ --yolo
    \\ run without approval prompts; rule-less commands are still denied unless --allow-unmatched is also given
    \\ --allow-unmatched
    \\ with --yolo: also run commands that match no policy rule
    \\ --shell-open
    \\ shell gate mode `open`: lift unmatched commands, redirect-to-file and $() (explicit deny rules, the key check, file tools and MCP stay gated); config key `shell`, startup only
    \\ --shell-gated
    \\ shell gate mode `gated` (the default): every shell command must match a policy rule
    \\ --mcp <MCP>
    \\ enable a server ALREADY declared under `[mcp.<name>]` in the config, repeatable. This flag only switches one on; it never defines a server. Nothing is enabled without naming it here: no autodiscovery, and a project-local `.mcp.json` is never read. Omit and not one of that server's tools is in the registry; with it, every tool it advertises is, by its own name and schema
    \\ --cwd <CWD>
    \\ [default:.]
    \\ --print-config
    \\ print the fully-resolved config (file + KABLI_TUNE_* env + defaults) as TOML and exit. use it to see every accepted [tuning] key with its real value, or to check what env overrides actually did. secrets are never printed — only the NAME of the env var that holds one. a `# network:` line names the one host kabli dials (the model endpoint); MCP servers are local children and their egress is their own
    \\ --how-to <PROBE>
    \\ answer one question about this config's policy, offline, and exit: what a command, a file tool or a text-tool call would be DECIDED as, and the exact rule to write to change it. The verdict comes from the same gate a run uses, so it cannot disagree with one. Examples: --how-to 'wc -l f' | 'read_file src/main.rs' | 'web_fetch {"url":"https://example.com"}' | no_progress_warn_steps
    \\ --stacktrace
    \\ print a full stack trace on a panic or a failed run (env KABLI_STACKTRACE=1). the shipped binary is stripped, so frames show addresses only; build with -Dstrip=false or -Doptimize=Debug for source lines. the default is a terse one-line thread-N-panic message
    \\ --dump-wire
    \\ the only record of what was actually sent and what the model actually thought: each model request and its streamed reply go to <session-dir>/wire-<id>-<n>.json, one file per request (env KABLI_DUMP_WIRE=1): the exact request body (so a server-specific key in extra_body can be checked) plus the reply text and reasoning (empty reasoning = the model was not thinking). the active api key is redacted. off by default; a side channel that never changes the run
    \\ --instructions <INSTRUCTIONS>
    \\ file whose text is appended to the system message: the standing instructions for this run. Config key `instructions`; flag and file only (no env route). A missing, unreadable or empty file is a startup error (exit 2). A resumed session keeps the system message from its log and warns when these instructions differ from it
    \\ --report-schema <REPORT_SCHEMA>
    \\ JSON Schema file for the result: the run gets a `report` tool whose parameters are this schema, validates every call inside the run, and ends on a valid one. Supported keywords: type, properties, required, enum, items, additionalProperties, description; anything else is a startup error (exit 2). Config key `report_schema`; flag and file only. WITHOUT a schema a budget stop (exit 4) produces no report and no final text: the extra request after a stop needs the report tool to exist
    \\ --check-file <CHECK_FILE>
    \\ a file of [[check]] tables (name, kind = contract | gate | flag, command, timeout_s), repeatable; joined with the config file's [[check]] tables. exec only. A contract: the command's output must stay what it was at the start. A gate: must exit 0 before a result is accepted. A flag: run at the end and recorded, never blocks. Checks run in a fresh process from the starting directory with a cleared environment, never in the agent's shell. A check that calls a project script trusts that script: guard it with a contract of its own
    \\ --session-dir <SESSION_DIR>
    \\ directory for session logs (default ~/.kabli/sessions); config key session_dir, env KABLI_SESSION_DIR. Moves only the logs: KABLI_HOME also moves the config file. File tools can never write into it, but the persistent shell runs as the same user and can: for a log the agent cannot alter, put the directory where the agent's processes cannot write
    \\ --model <MODEL>
    \\ model id (overrides the config file and KABLI_MODEL)
    \\ --base-url <BASE_URL>
    \\ OpenAI-compatible base URL (overrides the config file and KABLI_BASE_URL). There is no default: an unconfigured endpoint is a loud startup error, never a silent probe
    \\ --api-key-env <API_KEY_ENV>
    \\ name of the env var holding the API key. NEVER the key itself
    \\ --api-key-file <API_KEY_FILE>
    \\ path to a file holding the API key, read once at startup (KABLI_API_KEY_FILE). filesystem permissions are the operator's job; kabli warns only if the file is world-readable. setting this AND the api_key_env variable is a startup error that names both
    \\ --temperature <TEMPERATURE>
    \\ sampling temperature
    \\ --context-window <CONTEXT_WINDOW>
    \\ tokens assumed for compaction math (a TRIGGER, not a recall claim)
    \\ --max-tokens <MAX_TOKENS>
    \\ output budget per request
    \\ --max-continuations <MAX_CONTINUATIONS>
    \\ auto-continuations allowed per turn when a reply hits the output limit
    \\ --max-steps <MAX_STEPS>
    \\ tool-calling steps allowed per turn
    \\ --max-run-seconds <MAX_RUN_SECONDS>
    \\ total time limit for the run's model work, seconds; 0 = off (default). Active time, not wall-clock (host sleep is not counted); startup and --resume replay are not counted. The last part of the limit is reserved for the final report. Stop = timeout, exit 9
    \\ -h, --help
    \\ Print help
;

pub const XHELP_REPL =
    \\Interactive REPL
    \\
    \\Usage: kabli repl [OPTIONS]
    \\
    \\Options:
    \\ --config <CONFIG>
    \\ path to config.toml (default ~/.kabli/config.toml)
    \\ --yolo
    \\ auto-allow shell prompts (editor still sees them)
    \\ --shell-open
    \\ shell gate mode `open` (startup only; no ACP method can raise it): lift unmatched commands, redirect-to-file and $(); explicit deny rules, the key check, file tools and MCP stay gated; an ask rule still asks through the editor's permission UI
    \\ --shell-gated
    \\ shell gate mode `gated` (the default): every shell command must match a policy rule
    \\ --cwd <CWD>
    \\ [default:.]
    \\ --tools <TOOLS>
    \\ comma-separated tool allowlist (default: every tool). Unknown names fail at startup; the set is frozen per session and can only remove capabilities, never add
    \\ --resume <RESUME>
    \\ resume session id (see `kabli sessions`)
    \\ --tool <TOOL>
    \\ text-defined tool file (`+++` TOML frontmatter + shell body), repeatable. Loaded before `--tools` validation; missing files, bad names, and builtin collisions fail at startup. full format: `kabli help tool`
    \\ --skill <SKILL>
    \\ skill file (`---` frontmatter + markdown body) or a directory containing `SKILL.md`, repeatable. No directory scanning — a skill the operator did not name can never load. full format: `kabli help skill`
    \\ --mcp <MCP>
    \\ enable a server ALREADY declared under `[mcp.<name>]` in the config, repeatable. This flag only switches one on; it never defines a server. Nothing is enabled without naming it here: no autodiscovery, and a project-local `.mcp.json` is never read. Omit and not one of that server's tools is in the registry; with it, every tool it advertises is, by its own name and schema
    \\ --print-config
    \\ print the fully-resolved config (file + KABLI_TUNE_* env + defaults) as TOML and exit. use it to see every accepted [tuning] key with its real value, or to check what env overrides actually did. secrets are never printed — only the NAME of the env var that holds one. a `# network:` line names the one host kabli dials (the model endpoint); MCP servers are local children and their egress is their own
    \\ --how-to <PROBE>
    \\ answer one question about this config's policy, offline, and exit: what a command, a file tool or a text-tool call would be DECIDED as, and the exact rule to write to change it. The verdict comes from the same gate a run uses, so it cannot disagree with one. Examples: --how-to 'wc -l f' | 'read_file src/main.rs' | 'web_fetch {"url":"https://example.com"}' | no_progress_warn_steps
    \\ --stacktrace
    \\ print a full stack trace on a panic or a failed run (env KABLI_STACKTRACE=1). the shipped binary is stripped, so frames show addresses only; build with -Dstrip=false or -Doptimize=Debug for source lines. the default is a terse one-line thread-N-panic message
    \\ --dump-wire
    \\ the only record of what was actually sent and what the model actually thought: each model request and its streamed reply go to <session-dir>/wire-<id>-<n>.json, one file per request (env KABLI_DUMP_WIRE=1): the exact request body (so a server-specific key in extra_body can be checked) plus the reply text and reasoning (empty reasoning = the model was not thinking). the active api key is redacted. off by default; a side channel that never changes the run
    \\ --instructions <INSTRUCTIONS>
    \\ file whose text is appended to the system message: the standing instructions for this run. Config key `instructions`; flag and file only (no env route). A missing, unreadable or empty file is a startup error (exit 2). A resumed session keeps the system message from its log and warns when these instructions differ from it
    \\ --report-schema <REPORT_SCHEMA>
    \\ JSON Schema file for the result: the run gets a `report` tool whose parameters are this schema, validates every call inside the run, and ends on a valid one. Supported keywords: type, properties, required, enum, items, additionalProperties, description; anything else is a startup error (exit 2). Config key `report_schema`; flag and file only. WITHOUT a schema a budget stop (exit 4) produces no report and no final text: the extra request after a stop needs the report tool to exist
    \\ --check-file <CHECK_FILE>
    \\ a file of [[check]] tables (name, kind = contract | gate | flag, command, timeout_s), repeatable; joined with the config file's [[check]] tables. exec only. A contract: the command's output must stay what it was at the start. A gate: must exit 0 before a result is accepted. A flag: run at the end and recorded, never blocks. Checks run in a fresh process from the starting directory with a cleared environment, never in the agent's shell. A check that calls a project script trusts that script: guard it with a contract of its own
    \\ --session-dir <SESSION_DIR>
    \\ directory for session logs (default ~/.kabli/sessions); config key session_dir, env KABLI_SESSION_DIR. Moves only the logs: KABLI_HOME also moves the config file. File tools can never write into it, but the persistent shell runs as the same user and can: for a log the agent cannot alter, put the directory where the agent's processes cannot write
    \\ --model <MODEL>
    \\ model id (overrides the config file and KABLI_MODEL)
    \\ --base-url <BASE_URL>
    \\ OpenAI-compatible base URL (overrides the config file and KABLI_BASE_URL). There is no default: an unconfigured endpoint is a loud startup error, never a silent probe
    \\ --api-key-env <API_KEY_ENV>
    \\ name of the env var holding the API key. NEVER the key itself
    \\ --api-key-file <API_KEY_FILE>
    \\ path to a file holding the API key, read once at startup (KABLI_API_KEY_FILE). filesystem permissions are the operator's job; kabli warns only if the file is world-readable. setting this AND the api_key_env variable is a startup error that names both
    \\ --temperature <TEMPERATURE>
    \\ sampling temperature
    \\ --context-window <CONTEXT_WINDOW>
    \\ tokens assumed for compaction math (a TRIGGER, not a recall claim)
    \\ --max-tokens <MAX_TOKENS>
    \\ output budget per request
    \\ --max-continuations <MAX_CONTINUATIONS>
    \\ auto-continuations allowed per turn when a reply hits the output limit
    \\ --max-steps <MAX_STEPS>
    \\ tool-calling steps allowed per turn
    \\ --max-run-seconds <MAX_RUN_SECONDS>
    \\ total time limit for the run's model work, seconds; 0 = off (default). Active time, not wall-clock (host sleep is not counted); startup and --resume replay are not counted. The last part of the limit is reserved for the final report. Stop = timeout, exit 9
    \\ -h, --help
    \\ Print help
;

pub const XHELP_SESSIONS =
    \\List past sessions
    \\
    \\Usage: kabli sessions [OPTIONS]
    \\
    \\Options:
    \\ --config <CONFIG>
    \\ path to config.toml (default ~/.kabli/config.toml)
    \\ --tools <TOOLS>
    \\ comma-separated tool allowlist (default: every tool). Unknown names fail at startup; the set is frozen per session and can only remove capabilities, never add
    \\ --tool <TOOL>
    \\ text-defined tool file (`+++` TOML frontmatter + shell body), repeatable. Loaded before `--tools` validation; missing files, bad names, and builtin collisions fail at startup. full format: `kabli help tool`
    \\ --skill <SKILL>
    \\ skill file (`---` frontmatter + markdown body) or a directory containing `SKILL.md`, repeatable. No directory scanning — a skill the operator did not name can never load. full format: `kabli help skill`
    \\ --mcp <MCP>
    \\ enable a server ALREADY declared under `[mcp.<name>]` in the config, repeatable. This flag only switches one on; it never defines a server. Nothing is enabled without naming it here: no autodiscovery, and a project-local `.mcp.json` is never read. Omit and not one of that server's tools is in the registry; with it, every tool it advertises is, by its own name and schema
    \\ --print-config
    \\ print the fully-resolved config (file + KABLI_TUNE_* env + defaults) as TOML and exit. use it to see every accepted [tuning] key with its real value, or to check what env overrides actually did. secrets are never printed — only the NAME of the env var that holds one. a `# network:` line names the one host kabli dials (the model endpoint); MCP servers are local children and their egress is their own
    \\ --how-to <PROBE>
    \\ answer one question about this config's policy, offline, and exit: what a command, a file tool or a text-tool call would be DECIDED as, and the exact rule to write to change it. The verdict comes from the same gate a run uses, so it cannot disagree with one. Examples: --how-to 'wc -l f' | 'read_file src/main.rs' | 'web_fetch {"url":"https://example.com"}' | no_progress_warn_steps
    \\ --stacktrace
    \\ print a full stack trace on a panic or a failed run (env KABLI_STACKTRACE=1). the shipped binary is stripped, so frames show addresses only; build with -Dstrip=false or -Doptimize=Debug for source lines. the default is a terse one-line thread-N-panic message
    \\ --dump-wire
    \\ the only record of what was actually sent and what the model actually thought: each model request and its streamed reply go to <session-dir>/wire-<id>-<n>.json, one file per request (env KABLI_DUMP_WIRE=1): the exact request body (so a server-specific key in extra_body can be checked) plus the reply text and reasoning (empty reasoning = the model was not thinking). the active api key is redacted. off by default; a side channel that never changes the run
    \\ --instructions <INSTRUCTIONS>
    \\ file whose text is appended to the system message: the standing instructions for this run. Config key `instructions`; flag and file only (no env route). A missing, unreadable or empty file is a startup error (exit 2). A resumed session keeps the system message from its log and warns when these instructions differ from it
    \\ --report-schema <REPORT_SCHEMA>
    \\ JSON Schema file for the result: the run gets a `report` tool whose parameters are this schema, validates every call inside the run, and ends on a valid one. Supported keywords: type, properties, required, enum, items, additionalProperties, description; anything else is a startup error (exit 2). Config key `report_schema`; flag and file only. WITHOUT a schema a budget stop (exit 4) produces no report and no final text: the extra request after a stop needs the report tool to exist
    \\ --check-file <CHECK_FILE>
    \\ a file of [[check]] tables (name, kind = contract | gate | flag, command, timeout_s), repeatable; joined with the config file's [[check]] tables. exec only. A contract: the command's output must stay what it was at the start. A gate: must exit 0 before a result is accepted. A flag: run at the end and recorded, never blocks. Checks run in a fresh process from the starting directory with a cleared environment, never in the agent's shell. A check that calls a project script trusts that script: guard it with a contract of its own
    \\ --session-dir <SESSION_DIR>
    \\ directory for session logs (default ~/.kabli/sessions); config key session_dir, env KABLI_SESSION_DIR. Moves only the logs: KABLI_HOME also moves the config file. File tools can never write into it, but the persistent shell runs as the same user and can: for a log the agent cannot alter, put the directory where the agent's processes cannot write
    \\ --model <MODEL>
    \\ model id (overrides the config file and KABLI_MODEL)
    \\ --base-url <BASE_URL>
    \\ OpenAI-compatible base URL (overrides the config file and KABLI_BASE_URL). There is no default: an unconfigured endpoint is a loud startup error, never a silent probe
    \\ --api-key-env <API_KEY_ENV>
    \\ name of the env var holding the API key. NEVER the key itself
    \\ --api-key-file <API_KEY_FILE>
    \\ path to a file holding the API key, read once at startup (KABLI_API_KEY_FILE). filesystem permissions are the operator's job; kabli warns only if the file is world-readable. setting this AND the api_key_env variable is a startup error that names both
    \\ --temperature <TEMPERATURE>
    \\ sampling temperature
    \\ --context-window <CONTEXT_WINDOW>
    \\ tokens assumed for compaction math (a TRIGGER, not a recall claim)
    \\ --max-tokens <MAX_TOKENS>
    \\ output budget per request
    \\ --max-continuations <MAX_CONTINUATIONS>
    \\ auto-continuations allowed per turn when a reply hits the output limit
    \\ --max-steps <MAX_STEPS>
    \\ tool-calling steps allowed per turn
    \\ --max-run-seconds <MAX_RUN_SECONDS>
    \\ total time limit for the run's model work, seconds; 0 = off (default). Active time, not wall-clock (host sleep is not counted); startup and --resume replay are not counted. The last part of the limit is reserved for the final report. Stop = timeout, exit 9
    \\ -h, --help
    \\ Print help
;

pub const XHELP_ACP =
    \\Serve the Agent Client Protocol (ACP v1) over stdin/stdout, e.g. for Zed: {"agent_servers": {"kabli": {"command": "kabli", "args": ["acp"]}}}. Policy is repl-class: shell asks via the editor's permission UI (--yolo auto-allows), file tools gate by the repl triad (matched rules decide; unmatched ask unless --yolo), stdout is protocol-only. A client may narrow the mode but not raise it past the startup default: enabling yolo at runtime needs --acp-allow-escalation, and a raise is logged
    \\
    \\Usage: kabli acp [OPTIONS]
    \\
    \\Options:
    \\ --config <CONFIG>
    \\ path to config.toml (default ~/.kabli/config.toml)
    \\ --yolo
    \\ auto-allow shell prompts (editor still sees them)
    \\ --shell-open
    \\ shell gate mode `open` (startup only; no ACP method can raise it): lift unmatched commands, redirect-to-file and $(); explicit deny rules, the key check, file tools and MCP stay gated; an ask rule still asks through the editor's permission UI
    \\ --shell-gated
    \\ shell gate mode `gated` (the default): every shell command must match a policy rule
    \\ --cwd <CWD>
    \\ [default:.]
    \\ --tools <TOOLS>
    \\ comma-separated tool allowlist (default: every tool). Unknown names fail at startup; the set is frozen per session and can only remove capabilities, never add
    \\ --tool <TOOL>
    \\ text-defined tool file (`+++` TOML frontmatter + shell body), repeatable. Loaded before `--tools` validation; missing files, bad names, and builtin collisions fail at startup. full format: `kabli help tool`
    \\ --skill <SKILL>
    \\ skill file (`---` frontmatter + markdown body) or a directory containing `SKILL.md`, repeatable. No directory scanning — a skill the operator did not name can never load. full format: `kabli help skill`
    \\ --mcp <MCP>
    \\ enable a server ALREADY declared under `[mcp.<name>]` in the config, repeatable. This flag only switches one on; it never defines a server. Nothing is enabled without naming it here: no autodiscovery, and a project-local `.mcp.json` is never read. Omit and not one of that server's tools is in the registry; with it, every tool it advertises is, by its own name and schema
    \\ --print-config
    \\ print the fully-resolved config (file + KABLI_TUNE_* env + defaults) as TOML and exit. use it to see every accepted [tuning] key with its real value, or to check what env overrides actually did. secrets are never printed — only the NAME of the env var that holds one. a `# network:` line names the one host kabli dials (the model endpoint); MCP servers are local children and their egress is their own
    \\ --how-to <PROBE>
    \\ answer one question about this config's policy, offline, and exit: what a command, a file tool or a text-tool call would be DECIDED as, and the exact rule to write to change it. The verdict comes from the same gate a run uses, so it cannot disagree with one. Examples: --how-to 'wc -l f' | 'read_file src/main.rs' | 'web_fetch {"url":"https://example.com"}' | no_progress_warn_steps
    \\ --stacktrace
    \\ print a full stack trace on a panic or a failed run (env KABLI_STACKTRACE=1). the shipped binary is stripped, so frames show addresses only; build with -Dstrip=false or -Doptimize=Debug for source lines. the default is a terse one-line thread-N-panic message
    \\ --dump-wire
    \\ the only record of what was actually sent and what the model actually thought: each model request and its streamed reply go to <session-dir>/wire-<id>-<n>.json, one file per request (env KABLI_DUMP_WIRE=1): the exact request body (so a server-specific key in extra_body can be checked) plus the reply text and reasoning (empty reasoning = the model was not thinking). the active api key is redacted. off by default; a side channel that never changes the run
    \\ --instructions <INSTRUCTIONS>
    \\ file whose text is appended to the system message: the standing instructions for this run. Config key `instructions`; flag and file only (no env route). A missing, unreadable or empty file is a startup error (exit 2). A resumed session keeps the system message from its log and warns when these instructions differ from it
    \\ --report-schema <REPORT_SCHEMA>
    \\ JSON Schema file for the result: the run gets a `report` tool whose parameters are this schema, validates every call inside the run, and ends on a valid one. Supported keywords: type, properties, required, enum, items, additionalProperties, description; anything else is a startup error (exit 2). Config key `report_schema`; flag and file only. WITHOUT a schema a budget stop (exit 4) produces no report and no final text: the extra request after a stop needs the report tool to exist
    \\ --check-file <CHECK_FILE>
    \\ a file of [[check]] tables (name, kind = contract | gate | flag, command, timeout_s), repeatable; joined with the config file's [[check]] tables. exec only. A contract: the command's output must stay what it was at the start. A gate: must exit 0 before a result is accepted. A flag: run at the end and recorded, never blocks. Checks run in a fresh process from the starting directory with a cleared environment, never in the agent's shell. A check that calls a project script trusts that script: guard it with a contract of its own
    \\ --session-dir <SESSION_DIR>
    \\ directory for session logs (default ~/.kabli/sessions); config key session_dir, env KABLI_SESSION_DIR. Moves only the logs: KABLI_HOME also moves the config file. File tools can never write into it, but the persistent shell runs as the same user and can: for a log the agent cannot alter, put the directory where the agent's processes cannot write
    \\ --model <MODEL>
    \\ model id (overrides the config file and KABLI_MODEL)
    \\ --base-url <BASE_URL>
    \\ OpenAI-compatible base URL (overrides the config file and KABLI_BASE_URL). There is no default: an unconfigured endpoint is a loud startup error, never a silent probe
    \\ --api-key-env <API_KEY_ENV>
    \\ name of the env var holding the API key. NEVER the key itself
    \\ --api-key-file <API_KEY_FILE>
    \\ path to a file holding the API key, read once at startup (KABLI_API_KEY_FILE). filesystem permissions are the operator's job; kabli warns only if the file is world-readable. setting this AND the api_key_env variable is a startup error that names both
    \\ --temperature <TEMPERATURE>
    \\ sampling temperature
    \\ --context-window <CONTEXT_WINDOW>
    \\ tokens assumed for compaction math (a TRIGGER, not a recall claim)
    \\ --max-tokens <MAX_TOKENS>
    \\ output budget per request
    \\ --max-continuations <MAX_CONTINUATIONS>
    \\ auto-continuations allowed per turn when a reply hits the output limit
    \\ --max-steps <MAX_STEPS>
    \\ tool-calling steps allowed per turn
    \\ --max-run-seconds <MAX_RUN_SECONDS>
    \\ total time limit for the run's model work, seconds; 0 = off (default). Active time, not wall-clock (host sleep is not counted); startup and --resume replay are not counted. The last part of the limit is reserved for the final report. Stop = timeout, exit 9
    \\ -h, --help
    \\ Print help
;

pub const HELP_TOOL =
    \\text tool file — `+++` TOML frontmatter, then a raw shell body.
    \\one tool per file; register with `--tool <path>` (repeatable). no scanning:
    \\a tool you did not name can never load.
    \\
    \\layout:
    \\
    \\+++
    \\name = "otx_domain_dns" # [a-z0-9_]+, unique, not a builtin
    \\description = "Passive DNS for a domain."
    \\timeout_secs = 30 # optional; clamped like the shell tool
    \\
    \\[params.domain]
    \\type = "string" # string | integer | number | boolean
    \\description = "Domain to look up" # shown to the model
    \\required = true
    \\pattern = "^[A-Za-z0-9.-]+$" # optional; DEFAULT_PATTERN if absent
    \\
    \\[params.limit]
    \\type = "integer"
    \\description = "Max records"
    \\default = "100" # optional; must pass its type and pattern
    \\+++
    \\curl -s "https://x/{domain}?limit={limit}" -H "K: {env.OTX_API_KEY}"
    \\
    \\placeholders — rendering is a SINGLE pass; a value containing braces is
    \\never re-substituted:
    \\
    \\ {param} a declared param. integer/number/boolean render as JSON
    \\ literals (no quotes). an undeclared `{name}` fails at startup.
    \\ {env.NAME} taken from kabli's own environment (the child shell runs
    \\ with env_clear); unset fails the call naming the variable.
    \\ never put a key in this file — name the variable here.
    \\ anything else in braces ({"a":1}, {x y}) passes through verbatim.
    \\
    \\ a single word in braces is always read as a placeholder, also inside
    \\ shell or awk text: write awk '{ print }' (with spaces) and $HOME, not
    \\ awk '{print}' and ${HOME} — those fail at startup as undeclared.
    \\
    \\the default pattern, used when a param omits one:
    \\
    \\ ^[A-Za-z0-9_.:+,/@=%-]+$
    \\
    \\shell-metachar-free and URL-safe — this is the injection boundary: raw
    \\substitution is only sound because every rendered value matches either its
    \\declared pattern or this default. free text needs an explicit loose pattern
    \\AND the author's own quoting in the template (e.g. '{q}' + ^[^']+$).
    \\
    \\validated loudly at startup (kabli exits 2, never mid-turn):
    \\
    \\ missing file | bad TOML | bad or empty name | empty description |
    \\ unknown type | invalid pattern regex | undeclared placeholder |
    \\ default failing its type or its own pattern | duplicate --tool name |
    \\ name colliding with a builtin
    \\
    \\runtime:
    \\
    \\ wrong, unknown, or missing arguments return an error to the model; the
    \\ shell never runs. an omitted optional param with no default renders as an
    \\ empty string. execution is gated exactly like a shell command ([[policy.rules]],
    \\ --yolo, approvals) — but the approval prompt shows PARAMS ONLY: the
    \\ rendered command can carry injected secrets and must never reach the UI,
    \\ the transcript, or a model-facing denial. output uses the shared shell
    \\ rendering (tail-trimmed, `[exit N]`): put a summary line LAST.
    \\
    \\policy on the rendered body (what exec decides on):
    \\
    \\ the body is split like a shell line, at; && || | and newlines, and in
    \\ exec EVERY segment must match a [[policy.rules]] pattern. patterns are
    \\ matched against the raw command tokens, so there is no tool-name prefix:
    \\ a body running `wc -l f` matches ["wc"], never ["shell", "wc"]. a segment
    \\ with $() or backticks never matches. an {env.NAME} value is part of the
    \\ rendered text, so the pattern needs `*` at that word. a segment that DOES
    \\ match but writes a file through the shell (>, >>, &> FILE) is denied in exec
    \\ whatever the rules say: write the file with write_file or apply_patch, or
    \\ give the program an output flag of its own (e.g. `-o FILE`). a tool that
    \\ needs a pipeline or $(): put the body in a script and allow that one
    \\ command, e.g. body sh /tools/x.sh '{domain}' with
    \\ pattern = ["sh", "/tools/x.sh"].
;

pub const HELP_SKILL =
    \\skill file — `---` frontmatter, then a markdown playbook body.
    \\register with `--skill <path>` (repeatable): a file, or a directory holding
    \\`SKILL.md`. no scanning, ever: a skill you did not name can never load.
    \\
    \\layout:
    \\
    \\---
    \\name: phishing-investigation
    \\description: Research a suspicious URL.
    \\---
    \\1. fetch headers first, before touching the browser...
    \\(the markdown body is the procedure the model loads on demand)
    \\
    \\frontmatter is parsed by hand — exactly two flat keys, no YAML:
    \\
    \\ name: required; [A-Za-z0-9_-]+, unique across --skill files;
    \\ bare or quoted ("x" and 'x' strip to x)
    \\ description: required, non-empty; this is what list_skills shows
    \\ other keys ignored, not loud (license:... passes through)
    \\ comments none: everything after the colon is the value, so a trailing
    \\ `#...` on the name line becomes part of the name and fails
    \\ a repeated key keeps the LAST value
    \\ CRLF endings parse fine; a BOM does not (loud: bad frontmatter opener)
    \\ the body must hold at least one non-empty line — otherwise there is
    \\ nothing for read_skill to load, and that fails at startup
    \\
    \\how skills are served:
    \\
    \\ list_skills shows `name — description` for the session's set; it reads
    \\ no files and is not policy-gated.
    \\ read_skill gates on the skill's file path, then loads the body with the
    \\ frontmatter stripped, capped at [tuning] skill_max_chars with an
    \\ explicit `... [skill truncated]` marker at the cut — read_skill is the
    \\ one tool that caps itself, so its result is never middle-spliced and
    \\ what the model sees is whole, or honestly short.
    \\ skill NAMES ride the first user message; bodies never do — they enter
    \\ the conversation only when the model asks.
;

/// The one place the product version is written. `--version`, the repl
/// banner and the ACP `agentInfo.version` all read it; the release workflow
/// names assets from the git tag, so the tag and this string move together.
pub const version = "0.1.3";

pub const VERSION = "kabli " ++ version;

pub const USAGE_BASIC = "Usage: kabli [OPTIONS] [COMMAND]";

pub const Flag = struct { name: []const u8, usage: []const u8, meta: []const u8 };
pub const FLAGS = [_]Flag{
    .{ .name = "config", .usage = "--config <CONFIG>", .meta = "CONFIG" },
    .{ .name = "tools", .usage = "--tools <TOOLS>", .meta = "TOOLS" },
    .{ .name = "tool", .usage = "--tool <TOOL>", .meta = "TOOL" },
    .{ .name = "skill", .usage = "--skill <SKILL>", .meta = "SKILL" },
    .{ .name = "mcp", .usage = "--mcp <MCP>", .meta = "MCP" },
    .{ .name = "print-config", .usage = "--print-config", .meta = "NONE" },
    .{ .name = "how-to", .usage = "--how-to <PROBE>", .meta = "PROBE" },
    .{ .name = "stacktrace", .usage = "--stacktrace", .meta = "NONE" },
    .{ .name = "dump-wire", .usage = "--dump-wire", .meta = "NONE" },
    .{ .name = "instructions", .usage = "--instructions <INSTRUCTIONS>", .meta = "INSTRUCTIONS" },
    .{ .name = "report-schema", .usage = "--report-schema <REPORT_SCHEMA>", .meta = "REPORT_SCHEMA" },
    .{ .name = "check-file", .usage = "--check-file <CHECK_FILE>", .meta = "CHECK_FILE" },
    .{ .name = "session-dir", .usage = "--session-dir <SESSION_DIR>", .meta = "SESSION_DIR" },
    .{ .name = "model", .usage = "--model <MODEL>", .meta = "MODEL" },
    .{ .name = "base-url", .usage = "--base-url <BASE_URL>", .meta = "BASE_URL" },
    .{ .name = "api-key-env", .usage = "--api-key-env <API_KEY_ENV>", .meta = "API_KEY_ENV" },
    .{ .name = "api-key-file", .usage = "--api-key-file <API_KEY_FILE>", .meta = "API_KEY_FILE" },
    .{ .name = "temperature", .usage = "--temperature <TEMPERATURE>", .meta = "TEMPERATURE" },
    .{ .name = "context-window", .usage = "--context-window <CONTEXT_WINDOW>", .meta = "CONTEXT_WINDOW" },
    .{ .name = "max-tokens", .usage = "--max-tokens <MAX_TOKENS>", .meta = "MAX_TOKENS" },
    .{ .name = "max-continuations", .usage = "--max-continuations <MAX_CONTINUATIONS>", .meta = "MAX_CONTINUATIONS" },
    .{ .name = "max-steps", .usage = "--max-steps <MAX_STEPS>", .meta = "MAX_STEPS" },
    .{ .name = "max-run-seconds", .usage = "--max-run-seconds <MAX_RUN_SECONDS>", .meta = "MAX_RUN_SECONDS" },
    .{ .name = "shell-bin", .usage = "--shell-bin <SHELL_BIN>", .meta = "SHELL_BIN" },
    .{ .name = "shell-default-timeout-s", .usage = "--shell-default-timeout-s <SHELL_DEFAULT_TIMEOUT_S>", .meta = "SHELL_DEFAULT_TIMEOUT_S" },
    .{ .name = "shell-max-timeout-s", .usage = "--shell-max-timeout-s <SHELL_MAX_TIMEOUT_S>", .meta = "SHELL_MAX_TIMEOUT_S" },
    .{ .name = "shell-env-passthrough", .usage = "--shell-env-passthrough <SHELL_ENV_PASSTHROUGH>", .meta = "SHELL_ENV_PASSTHROUGH" },
    .{ .name = "read-max-lines", .usage = "--read-max-lines <READ_MAX_LINES>", .meta = "READ_MAX_LINES" },
    .{ .name = "grep-max-matches", .usage = "--grep-max-matches <GREP_MAX_MATCHES>", .meta = "GREP_MAX_MATCHES" },
    .{ .name = "grep-max-line-chars", .usage = "--grep-max-line-chars <GREP_MAX_LINE_CHARS>", .meta = "GREP_MAX_LINE_CHARS" },
    .{ .name = "grep-max-dirs", .usage = "--grep-max-dirs <GREP_MAX_DIRS>", .meta = "GREP_MAX_DIRS" },
    .{ .name = "grep-max-files", .usage = "--grep-max-files <GREP_MAX_FILES>", .meta = "GREP_MAX_FILES" },
    .{ .name = "grep-skip-dir", .usage = "--grep-skip-dir <GREP_SKIP_DIRS>", .meta = "GREP_SKIP_DIRS" },
    .{ .name = "skill-max-chars", .usage = "--skill-max-chars <SKILL_MAX_CHARS>", .meta = "SKILL_MAX_CHARS" },
    .{ .name = "result-max-chars", .usage = "--result-max-chars <RESULT_MAX_CHARS>", .meta = "RESULT_MAX_CHARS" },
    .{ .name = "read-max-bytes", .usage = "--read-max-bytes <READ_MAX_BYTES>", .meta = "READ_MAX_BYTES" },
    .{ .name = "read-max-file-bytes", .usage = "--read-max-file-bytes <READ_MAX_FILE_BYTES>", .meta = "READ_MAX_FILE_BYTES" },
    .{ .name = "shell-inflight-chars", .usage = "--shell-inflight-chars <SHELL_INFLIGHT_CHARS>", .meta = "SHELL_INFLIGHT_CHARS" },
    .{ .name = "shell-inflight-keep", .usage = "--shell-inflight-keep <SHELL_INFLIGHT_KEEP>", .meta = "SHELL_INFLIGHT_KEEP" },
    .{ .name = "acp-max-frame-bytes", .usage = "--acp-max-frame-bytes <ACP_MAX_FRAME_BYTES>", .meta = "ACP_MAX_FRAME_BYTES" },
    .{ .name = "acp-replay-max-chars", .usage = "--acp-replay-max-chars <ACP_REPLAY_MAX_CHARS>", .meta = "ACP_REPLAY_MAX_CHARS" },
    .{ .name = "post-timeout-s", .usage = "--post-timeout-s <POST_TIMEOUT_S>", .meta = "POST_TIMEOUT_S" },
    .{ .name = "stall-timeout-s", .usage = "--stall-timeout-s <STALL_TIMEOUT_S>", .meta = "STALL_TIMEOUT_S" },
    .{ .name = "post-json-timeout-s", .usage = "--post-json-timeout-s <POST_JSON_TIMEOUT_S>", .meta = "POST_JSON_TIMEOUT_S" },
    .{ .name = "chat-retries", .usage = "--chat-retries <CHAT_RETRIES>", .meta = "CHAT_RETRIES" },
    .{ .name = "retry-backoff-s", .usage = "--retry-backoff-s <RETRY_BACKOFF_S>", .meta = "RETRY_BACKOFF_S" },
    .{ .name = "retry-max-wait-s", .usage = "--retry-max-wait-s <RETRY_MAX_WAIT_S>", .meta = "RETRY_MAX_WAIT_S" },
    .{ .name = "chat-retry-budget-s", .usage = "--chat-retry-budget-s <CHAT_RETRY_BUDGET_S>", .meta = "CHAT_RETRY_BUDGET_S" },
    .{ .name = "text-repeat-limit", .usage = "--text-repeat-limit <TEXT_REPEAT_LIMIT>", .meta = "TEXT_REPEAT_LIMIT" },
    .{ .name = "stream-words-n", .usage = "--stream-words-n <STREAM_WORDS_N>", .meta = "STREAM_WORDS_N" },
    .{ .name = "stream-span-a", .usage = "--stream-span-a <STREAM_SPAN_A>", .meta = "STREAM_SPAN_A" },
    .{ .name = "stream-span-b", .usage = "--stream-span-b <STREAM_SPAN_B>", .meta = "STREAM_SPAN_B" },
    .{ .name = "stream-capacity", .usage = "--stream-capacity <STREAM_CAPACITY>", .meta = "STREAM_CAPACITY" },
    .{ .name = "stream-sep-run", .usage = "--stream-sep-run <STREAM_SEP_RUN>", .meta = "STREAM_SEP_RUN" },
    .{ .name = "stream-reply-strictness-pct", .usage = "--stream-reply-strictness-pct <STREAM_REPLY_STRICTNESS_PCT>", .meta = "STREAM_REPLY_STRICTNESS_PCT" },
    .{ .name = "compact-pct", .usage = "--compact-pct <COMPACT_PCT>", .meta = "COMPACT_PCT" },
    .{ .name = "compact-headroom", .usage = "--compact-headroom <COMPACT_HEADROOM>", .meta = "COMPACT_HEADROOM" },
    .{ .name = "compact-floor", .usage = "--compact-floor <COMPACT_FLOOR>", .meta = "COMPACT_FLOOR" },
    .{ .name = "compact-keep-pct", .usage = "--compact-keep-pct <COMPACT_KEEP_PCT>", .meta = "COMPACT_KEEP_PCT" },
    .{ .name = "compact-replay-max-bytes", .usage = "--compact-replay-max-bytes <COMPACT_REPLAY_MAX_BYTES>", .meta = "COMPACT_REPLAY_MAX_BYTES" },
    .{ .name = "compact-soft-pct", .usage = "--compact-soft-pct <COMPACT_SOFT_PCT>", .meta = "COMPACT_SOFT_PCT" },
    .{ .name = "compact-min-fold-pct", .usage = "--compact-min-fold-pct <COMPACT_MIN_FOLD_PCT>", .meta = "COMPACT_MIN_FOLD_PCT" },
    .{ .name = "compact-summary-budget-pct", .usage = "--compact-summary-budget-pct <COMPACT_SUMMARY_BUDGET_PCT>", .meta = "COMPACT_SUMMARY_BUDGET_PCT" },
    .{ .name = "prompt-budget-bytes", .usage = "--prompt-budget-bytes <PROMPT_BUDGET_BYTES>", .meta = "PROMPT_BUDGET_BYTES" },
    .{ .name = "verify-exempt", .usage = "--verify-exempt <VERIFY_EXEMPT>", .meta = "VERIFY_EXEMPT" },
    .{ .name = "step-repeat-limit", .usage = "--step-repeat-limit <STEP_REPEAT_LIMIT>", .meta = "STEP_REPEAT_LIMIT" },
    .{ .name = "step-repeat-jaccard-pct", .usage = "--step-repeat-jaccard-pct <STEP_REPEAT_JACCARD_PCT>", .meta = "STEP_REPEAT_JACCARD_PCT" },
    .{ .name = "step-repeat-cycle-len", .usage = "--step-repeat-cycle-len <STEP_REPEAT_CYCLE_LEN>", .meta = "STEP_REPEAT_CYCLE_LEN" },
    .{ .name = "step-repeat-cycles", .usage = "--step-repeat-cycles <STEP_REPEAT_CYCLES>", .meta = "STEP_REPEAT_CYCLES" },
    .{ .name = "step-repeat-error-steps", .usage = "--step-repeat-error-steps <STEP_REPEAT_ERROR_STEPS>", .meta = "STEP_REPEAT_ERROR_STEPS" },
    .{ .name = "spill-max-bytes", .usage = "--spill-max-bytes <SPILL_MAX_BYTES>", .meta = "SPILL_MAX_BYTES" },
    .{ .name = "repeat-call-limit", .usage = "--repeat-call-limit <REPEAT_CALL_LIMIT>", .meta = "REPEAT_CALL_LIMIT" },
    .{ .name = "repeat-stop-after", .usage = "--repeat-stop-after <REPEAT_STOP_AFTER>", .meta = "REPEAT_STOP_AFTER" },
    .{ .name = "no-progress-warn-steps", .usage = "--no-progress-warn-steps <NO_PROGRESS_WARN_STEPS>", .meta = "NO_PROGRESS_WARN_STEPS" },
    .{ .name = "shell-repeat-limit", .usage = "--shell-repeat-limit <SHELL_REPEAT_LIMIT>", .meta = "SHELL_REPEAT_LIMIT" },
    .{ .name = "repeat-exec-limit", .usage = "--repeat-exec-limit <REPEAT_EXEC_LIMIT>", .meta = "REPEAT_EXEC_LIMIT" },
    .{ .name = "verify-fail-warn", .usage = "--verify-fail-warn <VERIFY_FAIL_WARN>", .meta = "VERIFY_FAIL_WARN" },
    .{ .name = "verify-fail-stop", .usage = "--verify-fail-stop <VERIFY_FAIL_STOP>", .meta = "VERIFY_FAIL_STOP" },
    .{ .name = "repeat-run-limit", .usage = "--repeat-run-limit <REPEAT_RUN_LIMIT>", .meta = "REPEAT_RUN_LIMIT" },
    .{ .name = "repeat-error-stop", .usage = "--repeat-error-stop <REPEAT_ERROR_STOP>", .meta = "REPEAT_ERROR_STOP" },
    .{ .name = "stream-loop-run-strikes", .usage = "--stream-loop-run-strikes <STREAM_LOOP_RUN_STRIKES>", .meta = "STREAM_LOOP_RUN_STRIKES" },
    .{ .name = "repetition-penalty-milli", .usage = "--repetition-penalty-milli <REPETITION_PENALTY_MILLI>", .meta = "REPETITION_PENALTY_MILLI" },
    .{ .name = "frequency-penalty-milli", .usage = "--frequency-penalty-milli <FREQUENCY_PENALTY_MILLI>", .meta = "FREQUENCY_PENALTY_MILLI" },
    .{ .name = "presence-penalty-milli", .usage = "--presence-penalty-milli <PRESENCE_PENALTY_MILLI>", .meta = "PRESENCE_PENALTY_MILLI" },
    .{ .name = "session-header", .usage = "--session-header", .meta = "NONE" },
    .{ .name = "no-session-header", .usage = "--no-session-header", .meta = "NONE" },
    .{ .name = "session-header-name", .usage = "--session-header-name <SESSION_HEADER_NAME>", .meta = "SESSION_HEADER_NAME" },
    .{ .name = "await-reply-s", .usage = "--await-reply-s <AWAIT_REPLY_S>", .meta = "AWAIT_REPLY_S" },
    .{ .name = "parallel-max", .usage = "--parallel-max <PARALLEL_MAX>", .meta = "PARALLEL_MAX" },
    .{ .name = "parallel-jooksupoiss-max", .usage = "--parallel-jooksupoiss-max <PARALLEL_JOOKSUPOISS_MAX>", .meta = "PARALLEL_JOOKSUPOISS_MAX" },
    .{ .name = "help", .usage = "--help", .meta = "NONE" },
    .{ .name = "version", .usage = "--version", .meta = "NONE" },
};
pub const HELP_HELP: []const u8 =
    \\Print format docs (`tool`, `skill`) or a subcommand's help; with no topic, the general help
    \\
    \\Usage: help [TOPIC]
    \\
    \\Arguments:
    \\ [TOPIC]
    \\ tool | skill | exec | repl | sessions | acp
    \\
    \\Options:
    \\ -h, --help
    \\ Print help
;

/// Suggestion similarity: jaro_winkler, threshold 0.7, first-best in
/// definition order on ties.
pub fn jaroWinkler(a: []const u8, b: []const u8) f64 {
    const j = jaro(a, b);
    if (j > 0.7) {
        // bounded prefix bonus (jaro_winkler uses 0.1 scale, max 4)
        var p: usize = 0;
        while (p < @min(@min(a.len, b.len), 4) and a[p] == b[p]) : (p += 1) {}
        return j + 0.1 * @as(f64, @floatFromInt(p)) * (1.0 - j);
    }
    return j;
}

fn jaro(a: []const u8, b: []const u8) f64 {
    if (a.len == 0 and b.len == 0) return 1.0;
    if (a.len == 0 or b.len == 0) return 0.0;
    const l: usize = @max(a.len, b.len) / 2;
    const match_window = if (l > 0) l - 1 else 0;
    var flags_a: [64]bool = std.mem.zeroes([64]bool);
    var flags_b: [64]bool = std.mem.zeroes([64]bool);
    if (a.len > 64 or b.len > 64) {
        // flag-shape only differs for absurd input; fall back to exactness
        if (std.mem.eql(u8, a, b)) return 1.0;
    }
    const an = @min(a.len, 64);
    const bn = @min(b.len, 64);
    var matches: usize = 0;
    for (a[0..an], 0..) |ca, i| {
        const lo = if (i > match_window) i - match_window else 0;
        const hi = @min(i + match_window + 1, bn);
        var k = lo;
        while (k < hi) : (k += 1) {
            if (!flags_b[k] and b[k] == ca) {
                flags_a[i] = true;
                flags_b[k] = true;
                matches += 1;
                break;
            }
        }
    }
    if (matches == 0) return 0.0;
    var transpositions: usize = 0;
    {
        var i: usize = 0;
        var j2: usize = 0;
        while (i < an) : (i += 1) {
            if (!flags_a[i]) continue;
            while (j2 < bn) : (j2 += 1) {
                if (flags_b[j2]) {
                    if (a[i] != b[j2]) transpositions += 1;
                    j2 += 1;
                    break;
                }
            }
        }
    }
    const m: f64 = @floatFromInt(matches);
    const t: f64 = @floatFromInt(transpositions / 2);
    const al: f64 = @floatFromInt(an);
    const bl: f64 = @floatFromInt(bn);
    return (m / al + m / bl + (m - t) / m) / 3.0;
}

const Best = struct { f: Flag, s: f64 };

pub fn findSimilarFlag(input: []const u8) ?Flag {
    if (input.len < 3) return null;
    var best: ?Best = null;
    for (FLAGS) |f| {
        const score = jaroWinkler(input[2..], f.name);
        if (score > 0.7) {
            if (best == null or score > best.?.s) best = .{ .f = f, .s = score };
        }
    }
    return if (best) |b| b.f else null;
}

/// Which sub-only flags are legal under a subcommand (declaration placement).
pub fn subFlagOk(sub: []const u8, name: []const u8) bool {
    if (std.mem.eql(u8, name, "yolo")) return !std.mem.eql(u8, sub, "sessions");
    if (std.mem.eql(u8, name, "shell-open") or std.mem.eql(u8, name, "shell-gated")) return !std.mem.eql(u8, sub, "sessions") and !std.mem.eql(u8, sub, "help");
    if (std.mem.eql(u8, name, "cwd")) return !std.mem.eql(u8, sub, "sessions") and !std.mem.eql(u8, sub, "help");
    if (std.mem.eql(u8, name, "allow-unmatched")) return std.mem.eql(u8, sub, "exec");
    if (std.mem.eql(u8, name, "prompt-file") or std.mem.eql(u8, name, "report-out") or std.mem.eql(u8, name, "checks-out")) return std.mem.eql(u8, sub, "exec");
    if (std.mem.eql(u8, name, "resume")) return std.mem.eql(u8, sub, "repl");
    if (std.mem.eql(u8, name, "acp-allow-escalation")) return std.mem.eql(u8, sub, "acp");
    return false;
}

/// whether a flag consumes a value (bool flags don't; everything else does)
pub fn flagTakesValue(name: []const u8) bool {
    const BOOLS = [_][]const u8{ "print-config", "stacktrace", "dump-wire", "yolo", "shell-open", "shell-gated", "no-session-header", "session-header", "allow-unmatched", "acp-allow-escalation", "version", "help", "h" };
    for (BOOLS) |b| if (std.mem.eql(u8, b, name)) return false;
    return true;
}

/// the <META> spelling for a flag name (missingValue renders it)
pub fn metaOf(a: std.mem.Allocator, name: []const u8) ![]const u8 {
    for (FLAGS) |f| {
        if (std.mem.eql(u8, f.name, name)) {
            return if (std.mem.eql(u8, f.meta, "NONE"))
                a.dupe(u8, name)
            else
                a.dupe(u8, f.meta);
        }
    }
    var out = try a.alloc(u8, name.len);
    for (name, 0..) |c, i| out[i] = if (c == '-') '_' else std.ascii.toUpper(c);
    return out;
}

/// usage fragment for a flag ("--model <MODEL>", "--yolo")
pub fn fragment(a: std.mem.Allocator, name: []const u8) ![]const u8 {
    for (FLAGS) |f| {
        if (std.mem.eql(u8, f.name, name)) {
            return if (std.mem.eql(u8, f.meta, "NONE"))
                try a.print("--{s}", .{name})
            else
                try a.print("--{s} <{s}>", .{ name, f.meta });
        }
    }
    const meta: ?[]const u8 = if (std.mem.eql(u8, name, "yolo") or std.mem.eql(u8, name, "shell-open") or std.mem.eql(u8, name, "shell-gated") or std.mem.eql(u8, name, "allow-unmatched") or std.mem.eql(u8, name, "acp-allow-escalation"))
        "NONE"
    else if (std.mem.eql(u8, name, "cwd"))
        "CWD"
    else if (std.mem.eql(u8, name, "resume"))
        "RESUME"
    else if (std.mem.eql(u8, name, "prompt-file"))
        "PROMPT_FILE"
    else if (std.mem.eql(u8, name, "report-out"))
        "REPORT_OUT"
    else if (std.mem.eql(u8, name, "checks-out"))
        "CHECKS_OUT"
    else
        null;
    if (meta) |m| {
        return if (std.mem.eql(u8, m, "NONE"))
            try a.print("--{s}", .{name})
        else
            try a.print("--{s} <{s}>", .{ name, m });
    }
    return try a.print("--{s} <{s}>", .{ name, name });
}

/// suggestion pool: global FLAGS + the sub-only names legal in `sub`
pub fn findSimilarInContext(a: std.mem.Allocator, tok: []const u8, sub: ?[]const u8) ?[]const u8 {
    _ = a;
    if (tok.len < 3 or !std.mem.startsWith(u8, tok, "--")) return null;
    const nm = tok[2..];
    var best_name: ?[]const u8 = null;
    var best_score: f64 = 0.7;
    // observed behavior: inside a subcommand the
    // only matches the 21 documented globals; tuning names become eligible
    // candidates only at the top level
    const GLOBALS = [_][]const u8{ "config", "tools", "tool", "skill", "mcp", "print-config", "how-to", "stacktrace", "dump-wire", "instructions", "report-schema", "check-file", "session-dir", "model", "base-url", "api-key-env", "api-key-file", "temperature", "context-window", "max-tokens", "max-continuations", "max-steps" };
    for (FLAGS) |f| {
        if (std.mem.eql(u8, f.name, "version")) continue;
        if (sub != null) {
            var is_global = false;
            for (GLOBALS) |g| is_global = is_global or std.mem.eql(u8, g, f.name);
            if (!is_global) continue;
        }
        const score = jaroWinkler(nm, f.name);
        if (score > best_score) {
            best_score = score;
            best_name = f.name;
        }
    }
    if (sub) |sb| {
        for ([_][]const u8{ "yolo", "shell-open", "shell-gated", "cwd", "allow-unmatched", "prompt-file", "report-out", "checks-out", "resume", "acp-allow-escalation" }) |extra| {
            if (!subFlagOk(sb, extra)) continue;
            const score = jaroWinkler(nm, extra);
            if (score > best_score) {
                best_score = score;
                best_name = extra;
            }
        }
    }
    return best_name;
}

/// full context-aware unexpected-arg render (sub==null → top level)
pub fn unexpectedIn(a: std.mem.Allocator, tok: []const u8, sub: ?[]const u8, seen_frags: []const []const u8) ![]const u8 {
    const tip_flag = findSimilarInContext(a, tok, sub);
    var usage: []const u8 = undefined;
    if (tip_flag) |tf| {
        usage = if (sub) |sb|
            try a.print("Usage: kabli {s} {s}{s}", .{ sb, try fragment(a, tf), if (std.mem.eql(u8, sb, "exec")) " [PROMPT]" else "" })
        else
            try a.print("Usage: kabli {s}", .{try fragment(a, tf)});
    } else if (sub) |sb| {
        if (seen_frags.len > 0) {
            var parts: std.ArrayList(u8) = .empty;
            try parts.appendSlice(a, "Usage: kabli ");
            try parts.appendSlice(a, sb);
            for (seen_frags) |f| {
                try parts.appendSlice(a, " ");
                try parts.appendSlice(a, f);
            }
            if (std.mem.eql(u8, sb, "exec")) try parts.appendSlice(a, " [PROMPT]");
            usage = parts.items;
        } else {
            usage = try a.print("Usage: kabli {s} [OPTIONS]{s}", .{ sb, if (std.mem.eql(u8, sb, "exec")) " [PROMPT]" else "" });
        }
    } else usage = USAGE_BASIC;

    const tip: []const u8 = if (tip_flag) |tf|
        try a.print("\n\n tip: a similar argument exists: '--{s}'", .{tf})
    else if (sub != null and std.mem.eql(u8, sub.?, "exec"))
        try a.print("\n\n tip: to pass '{s}' as a value, use '-- {s}'", .{ tok, tok })
    else
        "";
    return a.print(
        "error: unexpected argument '{s}' found{s}\n\n{s}\n\nFor more information, try '--help'.\n",
        .{ tok, tip, usage },
    );
}

/// "required arguments were not provided": the missing list (2-space
/// lines), then `Usage: kabli exec` + required-flag chain (--yolo first when
/// allow_unmatched triggered it) + seen sub flags + <PROMPT>.
pub fn requiredArgs(a: std.mem.Allocator, sub: []const u8, missing: []const []const u8, seen: []const []const u8, prompt_satisfied: bool) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "error: the following required arguments were not provided:\n");
    for (missing) |m| try buf.print(a, " {s}\n", .{m});
    try buf.appendSlice(a, "\nUsage: kabli ");
    try buf.appendSlice(a, sub);
    for (seen) |f| {
        try buf.append(a, ' ');
        try buf.appendSlice(a, f);
    }
    // prompt_file satisfies the positional: usage shows [PROMPT] optional
    try buf.appendSlice(a, if (prompt_satisfied) " [PROMPT]" else " <PROMPT>");
    try buf.appendSlice(a, "\n\nFor more information, try '--help'.\n");
    return buf.items;
}

/// conflict: "the argument 'X' cannot be used with '[PROMPT]'"; usage
/// = required chain + seen flags + [PROMPT] (satisfied by prompt_file).
pub fn conflictArg(a: std.mem.Allocator, sub: []const u8, arg_desc: []const u8, seen: []const []const u8) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.print(a, "error: the argument '{s}' cannot be used with '[PROMPT]'\n\nUsage: kabli {s}", .{ arg_desc, sub });
    for (seen) |f| {
        try buf.append(a, ' ');
        try buf.appendSlice(a, f);
    }
    try buf.appendSlice(a, " [PROMPT]\n\nFor more information, try '--help'.\n");
    return buf.items;
}

/// basic usage per context (no seen-flag fragments): used by
/// duplicate-argument errors and positional-overflow errors.
pub fn basicUsageIn(a: std.mem.Allocator, sub: ?[]const u8) ![]const u8 {
    if (sub) |sb| {
        const sfx: []const u8 = if (std.mem.eql(u8, sb, "exec")) " [PROMPT]" else if (std.mem.eql(u8, sb, "help")) " [TOPIC]" else "";
        return a.print("Usage: kabli {s} [OPTIONS]{s}", .{ sb, sfx });
    }
    return "Usage: kabli [OPTIONS] [COMMAND]";
}

/// The args the multiple-occurrences validator rejects (every flag minus
/// the repeatable tool/skill/mcp/check-file and the short-circuiting
/// version/--help). Bool arms carry no <META>.
pub const DUP_TRACKED = [_][]const u8{
    "config",               "tools",                       "how-to",
    "instructions",         "report-schema",               "session-dir",
    "model",                "base-url",                    "api-key-env",
    "api-key-file",         "temperature",                 "context-window",
    "max-continuations",    "max-steps",                   "print-config",
    "yolo",                 "shell-open",                  "shell-gated",
    "no-session-header",    "session-header",              "allow-unmatched",
    "prompt-file",          "report-out",                  "checks-out",
    "resume",               "cwd",                         "acp-allow-escalation",
    "compact-pct",          "compact-headroom",            "compact-floor",
    "compact-keep-pct",     "compact-replay-max-bytes",    "compact-soft-pct",
    "compact-min-fold-pct", "compact-summary-budget-pct",  "retry-max-wait-s",
    "chat-retry-budget-s",  "text-repeat-limit",           "stream-words-n",
    "stream-span-a",        "stream-span-b",               "stream-capacity",
    "stream-sep-run",       "stream-reply-strictness-pct",
};

pub fn dupTracked(name: []const u8) bool {
    for (DUP_TRACKED) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

fn upperName(a: std.mem.Allocator, name: []const u8) ![]const u8 {
    const out = try a.alloc(u8, name.len);
    for (name, 0..) |c, i| out[i] = if (c == '-') '_' else std.ascii.toUpper(c);
    return out;
}

/// "error: the argument '--model <MODEL>' cannot be used multiple times"
pub fn dupArgError(a: std.mem.Allocator, name: []const u8, sub: ?[]const u8) ![]const u8 {
    const desc = if (std.mem.eql(u8, name, "print-config") or std.mem.eql(u8, name, "yolo") or
        std.mem.eql(u8, name, "shell-open") or std.mem.eql(u8, name, "shell-gated") or
        std.mem.eql(u8, name, "no-session-header") or std.mem.eql(u8, name, "session-header") or
        std.mem.eql(u8, name, "allow-unmatched"))
        try a.print("--{s}", .{name})
    else
        try a.print("--{s} <{s}>", .{ name, try upperName(a, name) });
    const usage = try basicUsageIn(a, sub);
    return a.print(
        "error: the argument '{s}' cannot be used multiple times\n\n{s}\n\nFor more information, try '--help'.\n",
        .{ desc, usage },
    );
}

pub fn unexpectedArg(a: std.mem.Allocator, tok: []const u8, prefix_usage: []const u8) ![]const u8 {
    if (std.mem.startsWith(u8, tok, "--")) {
        if (findSimilarFlag(tok)) |f| {
            return a.print(
                "error: unexpected argument '{s}' found\n\n tip: a similar argument exists: '--{s}'\n\nUsage: kabli {s}\n\nFor more information, try '--help'.\n",
                .{ tok, f.name, f.usage },
            );
        }
    }
    return a.print(
        "error: unexpected argument '{s}' found\n\n{s}\n\nFor more information, try '--help'.\n",
        .{ tok, prefix_usage },
    );
}

pub fn missingValue(a: std.mem.Allocator, flag: Flag) ![]const u8 {
    return a.print(
        "error: a value is required for '--{s} <{s}>' but none was supplied\n\nFor more information, try '--help'.\n",
        .{ flag.name, flag.meta },
    );
}

pub fn unrecognizedSub(a: std.mem.Allocator, tok: []const u8) ![]const u8 {
    const subs = [_][]const u8{ "exec", "repl", "sessions", "acp", "help" };
    for (subs) |s| {
        if (jaroWinkler(tok, s) > 0.7) {
            return a.print(
                "error: unrecognized subcommand '{s}'\n\n tip: a similar subcommand exists: '{s}'\n\nUsage: kabli [OPTIONS] [COMMAND]\n\nFor more information, try '--help'.\n",
                .{ tok, s },
            );
        }
    }
    return a.print(
        "error: unrecognized subcommand '{s}'\n\nUsage: kabli [OPTIONS] [COMMAND]\n\nFor more information, try '--help'.\n",
        .{tok},
    );
}
