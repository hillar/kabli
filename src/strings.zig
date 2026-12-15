//! Shared, default-interpolating operator-facing text.
//!
//! The disease this module treats: the same help paragraph was hand-copied
//! into HELP_LONG, HELP_BARE and the after-help ENV_HELP, with the default
//! numbers re-typed each time. Bumping a default in config.zig then left the
//! prose saying the old number. Every shared paragraph lives here once, built
//! from config.defaults via comptimePrint, and the copies splice it in.

const std = @import("std");
const config = @import("config.zig");

/// "Common knobs": context_window / max_tokens / max_steps defaults.
pub const KNOBS = std.fmt.comptimePrint(
    \\Common knobs worth knowing before your first run:
    \\ context_window tokens assumed for compaction math (default {d},
    \\ which is generous — set it to the real limit of your
    \\ model). This is a TRIGGER for compaction, NOT a claim
    \\ about what the model recalls.
    \\ max_tokens output budget (default {d}). Reasoning models emit
    \\ part of the completion as thinking; too small a
    \\ budget returns HTTP 200 with empty content, which
    \\ reads as a broken endpoint rather than a config
    \\ problem. Try 16384+ behind a reasoning relay.
    \\ max_steps tool-calling steps allowed per turn (default {d}).
    \\ Settable three ways like every other top-level scalar
    \\ (--max-steps, max_steps, KABLI_MAX_STEPS) — see the
    \\ Everywhere block above. A step is one model
    \\ round-trip, not one tool call: an assistant message
    \\ that calls five tools costs one step. When it trips you
    \\ get [stopped after N tool steps without finishing], so
    \\ the workflow is incomplete, not wrong. a
    \\ bound is a cost ceiling, not a diagnosis, so raise it
    \\ for a workflow that legitimately needs more; raise
    \\ repeat_call_limit first, which stops the loop itself
    \\ rather than tolerating more of it.
,
    .{ config.default_context_window, config.default_max_tokens, config.default_max_steps },
);

/// "Slow or distant backend": timeout / retry knob defaults.
pub const TIMEOUTS = std.fmt.comptimePrint(
    \\When a turn dies on a slow or distant backend, these are the seven that matter:
    \\ --stall-timeout-s max GAP between stream chunks (default {d}). This is
    \\ not the total runtime — a model that thinks for longer
    \\ than this without emitting a token trips it. Retried
    \\ chat_retries times before it is fatal.
    \\ --post-timeout-s whole-request ceiling (default {d}).
    \\ --post-json-timeout-s non-streaming calls: compaction summaries ({d}).
    \\ --chat-retries attempts per request (default {d}).
    \\ --retry-backoff-s the wait between attempts when the server says
    \\ nothing (default {d}, linear: 2s, 4s,...).
    \\ --retry-max-wait-s ceiling on a wait taken from a server's Retry-After
    \\ on a 429/5xx (default {d}): the declared window is
    \\ slept as stated — never under 5s — and this is where
    \\ a long one stops. Rate limits the server states
    \\ honestly are waited out, not burned through.
    \\ --chat-retry-budget-s seconds one call may spend waiting out declared
    \\ windows (default {d} = no budget, pure attempt cap).
    \\ With {d} attempts and a provider that declares {d}s
    \\ every time, a cold-start call aborts after two
    \\ honored windows — honest, and still dead. This
    \\ decouples the stop from the count: waiting remains
    \\ honored until the budget is spent, then the call
    \\ surfaces its last error.
,
    .{
        config.defaults.stall_timeout_s,
        config.defaults.post_timeout_s,
        config.defaults.post_json_timeout_s,
        config.defaults.chat_retries,
        config.defaults.retry_backoff_s,
        config.defaults.retry_max_wait_s,
        config.defaults.chat_retry_budget_s,
        config.defaults.chat_retries,
        config.defaults.retry_max_wait_s,
    },
);

test "shared blocks interpolate the live defaults" {
    try std.testing.expect(std.mem.indexOf(u8, KNOBS, std.fmt.comptimePrint("{d}", .{config.default_context_window})) != null);
    try std.testing.expect(std.mem.indexOf(u8, TIMEOUTS, std.fmt.comptimePrint("{d}", .{config.defaults.stall_timeout_s})) != null);
    try std.testing.expect(std.mem.indexOf(u8, TIMEOUTS, std.fmt.comptimePrint("{d}", .{config.defaults.post_timeout_s})) != null);
}
