//! blurb: The model-API client: request body, stream, retry.
//! client.zig — model-API client. src/: Client init,
//! request send, SSE streaming read loop (line-draining delegated to
//! wire.zig), error mapping (connect/timeout/rate-limit), retries, and the
//! non-streaming byte path (chatPlain).
//! Shape notes: the HTTP layer is std.http.Client (blocking).
//! The transport is a StreamPost vtable struct.
//! Fallible ops → error unions + message buffer.
//! The body is a hand-built std.json.Value.

const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("wire.zig");
const guard = @import("guard.zig");
const config = @import("config.zig");
const engine = @import("engine.zig");
const wire_dump = @import("wire_dump.zig");
const Io = std.Io;

pub const AssistantAcc = wire.AssistantAcc;
pub const ChatMessage = wire.ChatMessage;
pub const Usage = wire.Usage;

/// HttpError: non-2xx status with a body head. Payload
/// lives in a heap string owned by the caller's arena (errors E3: error
/// unions carry no payload, so the message travels beside the error).
/// `retry_after` is the declared window of a 429/5xx answer, parsed at the
/// HTTP boundary while the response headers are still in hand (the status
/// rides beside the error; read it back via retryAfter).
/// the most of a non-2xx response body that is kept for the operator. A
/// strict chat-template host can answer a bad request with a very large
/// validation dump (one per offending message), so the capture is generous:
/// the whole body up to this cap, then a marker. The cap is size, never
/// time — the drain loops keep their deadline checks, so a drip server
/// still aborts.
pub const error_body_cap: usize = 1 << 20;

pub const HttpError = struct {
    status: u16,
    /// body of the response, arena-owned, up to `error_body_cap` bytes
    body: []const u8 = "",
    retry_after: ?u64 = null,

    pub fn message(self: HttpError, a: Allocator) Allocator.Error![]const u8 {
        return a.print("HTTP {d}: {s}", .{ self.status, self.body });
    }
};

/// parse_retry_after: the header of a rate-limited answer as
/// whole seconds. A fixed window is a fact from the server; anything the
/// server does not state as a number (an HTTP-date, junk, a negative) is no
/// fact at all: the caller falls back to the backoff schedule.
pub fn parseRetryAfter(h: ?[]const u8) ?u64 {
    const s = std.mem.trim(u8, h orelse return null, " \t");
    if (s.len == 0) return null;
    for (s) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(u64, s, 10) catch null;
}

/// retry_wait_s: a declared window is slept as stated between
/// the 5 s floor and `retry_max_wait_s` (a floor below a real window would
/// re-enter a still-cooling window; the cap is the operator's ceiling). No
/// declaration: the linear schedule, same floor and cap.
pub fn retryWaitS(declared: ?u64, schedule_s: u64, cap_s: u64) u64 {
    const cap = @max(cap_s, 5);
    return if (declared) |d|
        @min(@max(d, 5), cap)
    else
        @min(@max(schedule_s, 5), cap);
}

/// wait_text: the reason a retry waited, as the notice says it.
pub fn waitText(declared: ?u64) []const u8 {
    return if (declared != null) "server said" else "backoff";
}

/// is_retryable: 5xx/408/429 and transport failures are
/// transient; other 4xx are the same answer every time.
pub fn isRetryable(e: ClientError, http_status: ?u16) bool {
    if (e == error.HttpError) {
        const s = http_status orelse return true;
        return s >= 500 or s == 408 or s == 429;
    }
    return true; // transport failure, stall, cut stream: all transient
}

/// Monotone counter mixed into each id so per-call outputs stay distinct.
var session_id_seq: std.atomic.Value(u64) = .init(0);

/// new_session_id: UUID-v4-shaped routing key. Entropy
/// from std.crypto random (OS-seeded), not cryptographic-grade needs.
pub fn newSessionId(a: Allocator) Allocator.Error![]u8 {
    var bytes: [16]u8 = undefined;
    // OS-seeded-enough entropy without needing an Io handle here: pid, the
    // spawning thread, a golden-ratio counter (per-call distinctness the
    // uniqueness test requires), and a frame-address sprinkle.
    const bump = session_id_seq.fetchAdd(0x9e3779b97f4a7c15, .monotonic);
    // getCurrentId's return width differs per target (usize on darwin, a
    // 32-bit id on linux): intCast adapts, bitCast does not.
    const seed: u64 = bump ^
        (@as(u64, @intCast(std.Thread.getCurrentId())) << 32) ^
        @as(u64, @intCast(std.c.getpid())) ^
        @as(u64, @truncate(@intFromPtr(&bytes)));
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    return a.print("{x}-{x}-{x}-{x}-{x}", .{
        bytes[0..4],
        bytes[4..6],
        bytes[6..8],
        bytes[8..10],
        bytes[10..16],
    });
}

/// session_header: fail-safe omission — an empty id must
/// never go on the wire.
pub fn sessionHeader(
    tuning: *const config.Tuning,
    session_id: ?[]const u8,
) ?struct { name: []const u8, value: []const u8 } {
    if (!tuning.session_header) return null;
    const id = session_id orelse return null;
    if (id.len == 0) return null;
    return .{ .name = tuning.session_header_name, .value = id };
}

/// Error set for the client surface. Transport failures, stalls and cut
/// streams are all `Transport` (retryable); non-2xx is `HttpError` with
/// the status carried beside it; `Cancelled` mirrors bail!("cancelled").
pub const StreamPostError = ClientError;

pub const ClientError = error{
    Transport,
    HttpError,
    Cancelled,
    BadShape,
    OutOfMemory,
    WriteFailed,
};

/// dyn StreamPost → vtable struct (R6).
pub const StreamPost = struct {
    ptr: *anyopaque,
    streamPostFn: *const fn (ptr: *anyopaque, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError!ChunkStream,
    postJsonFn: *const fn (ptr: *anyopaque, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError![]const u8,
    /// HTTP status of the most recent failure (0 on success/unknown) so the
    /// retry decision can consult it.
    lastStatusFn: *const fn (ptr: *anyopaque) u16 = noStatus,
    /// The declared Retry-After window of a 429/5xx answer (0 = none); the
    /// retry loop sleeps it instead of the backoff schedule.
    lastRetryAfterFn: *const fn (ptr: *anyopaque) u64 = noRetry,
    /// Arm the transport's mid-stream cancel flag for this request (the SSE
    /// reader's stall-slice polls consult it; the sync port polls the socket).
    setCancelFn: *const fn (ptr: *anyopaque, cancel: ?*std.atomic.Value(bool)) void = noSetCancel,
    /// Arm the transport's hard exchange deadline (`.awake` monotonic ns;
    /// null = none). The next send clamps its whole-exchange timeout to the
    /// time left, so a silent connect or write cannot overrun it.
    setDeadlineFn: *const fn (ptr: *anyopaque, deadline_ns: ?u64) void = noSetDeadline,
    /// Head of the most recent non-2xx answer's body ("" when none). The
    /// turn reads it to tell a context-length 400 from any other failure and
    /// to print the server's own words; the status alone cannot.
    lastErrorBodyFn: *const fn (ptr: *anyopaque) []const u8 = noBody,
    /// Record the request body and the wire-bridge count just before a send,
    /// so a mid-run failure can be replayed and the run can report the
    /// stored/wire split. A no-op transport ignores it.
    noteRequestFn: *const fn (ptr: *anyopaque, body: []const u8, bridge_count: usize) void = noNoteRequest,
    /// Bridge turns the most recent request carried (0 when none / unknown).
    lastBridgeCountFn: *const fn (ptr: *anyopaque) usize = noBridge,
    /// The JSON body of the most recent request ("" when none). Read by the
    /// wire dumper to write the exact request next to the reply.
    lastRequestBodyFn: *const fn (ptr: *anyopaque) []const u8 = noRequestBody,

    pub fn streamPost(self: StreamPost, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError!ChunkStream {
        return self.streamPostFn(self.ptr, a, url, body, arena);
    }

    pub fn setCancel(self: StreamPost, cancel: ?*std.atomic.Value(bool)) void {
        self.setCancelFn(self.ptr, cancel);
    }

    pub fn setDeadline(self: StreamPost, deadline_ns: ?u64) void {
        self.setDeadlineFn(self.ptr, deadline_ns);
    }

    pub fn postJson(self: StreamPost, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError![]const u8 {
        return self.postJsonFn(self.ptr, a, url, body, arena);
    }

    pub fn lastStatus(self: StreamPost) ?u16 {
        const st = self.lastStatusFn(self.ptr);
        return if (st == 0) null else st;
    }

    pub fn lastRetryAfter(self: StreamPost) ?u64 {
        const s = self.lastRetryAfterFn(self.ptr);
        return if (s == 0) null else s;
    }

    pub fn lastErrorBody(self: StreamPost) []const u8 {
        return self.lastErrorBodyFn(self.ptr);
    }

    pub fn noteRequest(self: StreamPost, body: []const u8, bridge_count: usize) void {
        self.noteRequestFn(self.ptr, body, bridge_count);
    }

    pub fn lastBridgeCount(self: StreamPost) usize {
        return self.lastBridgeCountFn(self.ptr);
    }

    pub fn lastRequestBody(self: StreamPost) []const u8 {
        return self.lastRequestBodyFn(self.ptr);
    }

    fn noStatus(_: *anyopaque) u16 {
        return 0;
    }

    fn noSetCancel(_: *anyopaque, _: ?*std.atomic.Value(bool)) void {}

    fn noSetDeadline(_: *anyopaque, _: ?u64) void {}

    fn noNoteRequest(_: *anyopaque, _: []const u8, _: usize) void {}

    fn noBridge(_: *anyopaque) usize {
        return 0;
    }

    fn noRequestBody(_: *anyopaque) []const u8 {
        return "";
    }

    fn noRetry(_: *anyopaque) u64 {
        return 0;
    }

    fn noBody(_: *anyopaque) []const u8 {
        return "";
    }
};

/// ChunkStream: a blocking byte source. `next` returns
/// false at clean EOF; `error.Transport` on read failure.
pub const ChunkStream = struct {
    ptr: *anyopaque,
    nextFn: *const fn (ptr: *anyopaque, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool,
    /// the caller's teardown hook. next's own exits release the
    /// request; this is the single destroy, run once when the loop is
    /// done with the stream ([DONE], fuse cut, cancel, or error — every
    /// exit path). Null on fakes that own nothing.
    closeFn: ?*const fn (ptr: *anyopaque) void = null,

    /// Read one chunk into `buf` (appended). Returns false at EOF.
    pub fn next(self: ChunkStream, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool {
        return self.nextFn(self.ptr, buf, a);
    }

    pub fn close(self: ChunkStream) void {
        if (self.closeFn) |f| f(self.ptr);
    }
};

/// SseStream (`bytes_stream`): the ChunkStream the
/// production transport hands back after sendBody+end+wait. ptr/fn vtable
/// like ChunkStream, backed by the http request reader: `next` reads into
/// the caller's buffer via the reader, false at clean EOF (then the ctx
/// frees itself), Transport on a mid-stream read failure (/// stream read mapping).
pub const SseStream = struct {
    ptr: *anyopaque,
    nextFn: *const fn (ptr: *anyopaque, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool,

    /// One incremental read: raw SSE bytes appended to `buf`.
    pub fn next(self: SseStream, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool {
        return self.nextFn(self.ptr, buf, a);
    }
};

/// Heap context behind a streaming SseStream (R6): owns the request
/// and its response reader plus the arena they borrow from, so the vtable
/// can pull SSE bytes incrementally after `send` has returned.
const SseCtx = struct {
    req: std.http.Client.Request,
    resp: std.http.Client.Response,
    tbuf: [32 * 1024]u8 = undefined, // transfer buffer for the chunked body reader
    /// The response body reader, created ONCE. `resp.reader` asserts it is
    // called a single time per response (std/http.zig bodyReader's
    // `assert(reader.state ==.received_head)`) — the per-next call this
    // used to make panicked the moment a body needed a SECOND read
    // (multi-segment SSE: a large request history arrives in pieces).
    rd: ?*std.Io.Reader = null,
    arena: Allocator,
    io: std.Io,
    /// transport bounds (/563): per-read stall window and the
    /// total-exchange deadline, both seconds; 0 disables a bound
    stall_ms: i32 = 0,
    total_s: u64 = 0,
    start: ?Io.Clock.Timestamp = null,
    /// the process cancel flag, checked inside the stall-slice polls so a
    /// SIGINT mid-stall aborts the read (drops the read
    /// future at the await point; the sync port polls instead)
    cancel: ?*std.atomic.Value(bool) = null,
    /// Time of the last SSE *payload* progress (a `data:` line), not the
    /// last byte. A server that keeps the socket warm with `: comment`
    /// keep-alives (or framing whitespace) makes raw reads look live while
    /// the answer never advances; this clock is what the stall window now
    /// measures, so a keep-alive drip cannot outlive stall_ms.
    last_progress_ns: i96 = 0,
    /// the request was released by a next exit; the caller's close
    /// then skips the release and runs only the destroy. One request
    /// release and one destroy, whichever side runs first.
    released: bool = false,

    fn bodyReader(self: *SseCtx) *std.Io.Reader {
        if (self.rd) |r| return r;
        const r = self.resp.reader(&self.tbuf);
        self.rd = r;
        return r;
    }

    fn overDeadline(self: *SseCtx) bool {
        if (self.total_s == 0) return false;
        const start = self.start orelse return false;
        const now = Io.Clock.Timestamp.now(self.io, .awake);
        const d = start.durationTo(now).raw;
        return d.nanoseconds > @as(i96, @intCast(self.total_s)) * std.time.ns_per_s;
    }

    /// True when no real `data:` payload has advanced this stream within
    /// the stall window (a keep-alive/whitespace drip keeps the socket
    /// readable but makes no progress).
    fn progressStalled(self: *SseCtx) bool {
        const now: i96 = Io.Clock.Timestamp.now(self.io, .awake).raw.nanoseconds;
        return now - self.last_progress_ns > @as(i96, self.stall_ms) * std.time.ns_per_ms;
    }

    /// A read made real progress if its bytes contain the start of an SSE
    /// `data:` field on a fresh line — the same prefix `wire.feedLine`
    /// keys on. Comments (`:`) and framing whitespace are not progress.
    fn noteProgress(self: *SseCtx, chunk: []const u8) void {
        if (!hasDataLine(chunk)) return;
        self.last_progress_ns = Io.Clock.Timestamp.now(self.io, .awake).raw.nanoseconds;
    }

    fn next(ptr: *anyopaque, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool {
        const self: *SseCtx = @ptrCast(@alignCast(ptr));
        const rd = self.bodyReader();
        // bounds before the blocking read: the deadline between chunks,
        // the stall window around each one (nothing buffered anywhere in
        // the chain means the socket must answer within the stall)
        if (self.overDeadline()) {
            self.releaseReq();
            return error.Transport;
        }
        // Progress-based stall: the byte-level poll below only sees "the
        // socket answered"; a keep-alive comment answers without advancing
        // the answer. If nothing is buffered and the last real `data:`
        // payload was longer ago than the stall window, this stream is
        // stalled no matter how warm the socket is — cut it as Transport so
        // the retry/budget path owns the outcome instead of running to the
        // total-exchange deadline. Gated on an empty buffer: buffered data
        // must always be consumed first (it may hold the advance).
        if (self.stall_ms > 0 and rd.buffered().len == 0 and self.progressStalled()) {
            self.releaseReq();
            return error.Transport;
        }
        if (rd.buffered().len == 0) {
            if (self.stall_ms > 0) {
                if (socketFdOf(&self.req)) |fd| {
                    // round-7: the residue probe reads the PROTOCOL-aware
                    // reader — on TLS the HTTP reader is the TLS client's
                    // reader [std: http/Client.zig]; the raw
                    // stream_reader only shows undecrypted ciphertext, so
                    // a complete record parked in the TLS layer read as
                    // "no residue" and the silence probe killed a live
                    // HTTPS stream as Transport.
                    const conn_pending = if (self.req.connection) |cn| cn.reader().buffered().len else 0;
                    // Poll in slices so a stalled stream answers a cancel
                    // within the slice instead of after the whole stall
                    // window (bounds each stream read with a
                    // timeout that the select! drops at once; the sync port
                    // polls the fd instead). Chunked framing residue in the
                    // connection reader does NOT mean the next fill is
                    // non-blocking: after a payload the decoder still needs
                    // the NEXT chunk header from the socket, so the poll
                    // runs regardless of conn_pending. On stall exhaustion
                    // the socket is probed once more: silent + no buffered
                    // residue is the stall death; buffered residue proceeds
                    // (the fill consumes it without the socket).
                    var left: i32 = self.stall_ms;
                    const slice: i32 = 250;
                    while (left > 0) {
                        if (cancelledFlag(self.cancel)) {
                            self.releaseReq();
                            return error.Cancelled;
                        }
                        const n = pollSlice(fd, @min(left, slice));
                        if (n != 0) break; // data, error, or EOF: read it
                        left -= slice;
                        if (self.overDeadline()) {
                            self.releaseReq();
                            return error.Transport;
                        }
                    }
                    if (left <= 0) {
                        if (pollSlice(fd, 0) == 0 and conn_pending == 0) {
                            self.releaseReq();
                            return error.Transport;
                        }
                    }
                }
            }
        }
        rd.fill(1) catch |e| switch (e) {
            error.EndOfStream => {
                self.releaseReq();
                return false;
            },
            else => {
                self.releaseReq();
                return error.Transport;
            },
        };
        const avail = rd.buffered();
        if (avail.len == 0) {
            self.releaseReq();
            return false;
        }
        self.noteProgress(avail);
        try buf.appendSlice(a, avail);
        _ = rd.discard(.limited(avail.len)) catch {
            self.releaseReq();
            return error.Transport;
        };
        return true;
    }

    fn releaseReq(self: *SseCtx) void {
        if (self.released) return;
        self.released = true;
        self.req.deinit();
    }

    fn deinit(self: *SseCtx) void {
        self.releaseReq();
        const a = self.arena;
        a.destroy(self);
    }

    fn close(ptr: *anyopaque) void {
        const self: *SseCtx = @ptrCast(@alignCast(ptr));
        self.deinit();
    }
};

/// backoff: linear, saturating.
pub fn backoff(secs: u64, attempt: u64) u64 {
    return secs *| attempt;
}

fn cancelled(cancel: ?*const std.atomic.Value(bool)) bool {
    return cancel != null and cancel.?.load(.monotonic);
}

/// the bounded-wait core, factored for tests: poll `done` in 250ms
/// slices (cancel-responsive, the same shape as the SSE stall polls) and
/// cut at the window. Transport on the cut, Cancelled on the flag.
fn boundedWait(
    io: std.Io,
    done: *std.atomic.Value(bool),
    window_ns: u64,
    cancel: ?*const std.atomic.Value(bool),
) StreamPostError!void {
    const slice_ns: i128 = 250 * std.time.ns_per_ms;
    var left_ns: i128 = window_ns;
    while (!done.load(.acquire)) {
        if (cancelled(cancel)) return error.Cancelled;
        if (left_ns <= 0) return error.Transport;
        const wait_ns: u64 = @intCast(@min(left_ns, slice_ns));
        (Io.Clock.Duration{ .raw = .{ .nanoseconds = wait_ns }, .clock = .awake }).sleep(io) catch {};
        left_ns -= @intCast(wait_ns);
    }
}

/// HttpClientPost: the production
/// transport over std.http.Client (blocking, async A1).
pub const HttpClientPost = struct {
    client: std.http.Client,
    io: std.Io,
    api_key: []const u8,
    tuning: config.Tuning,
    session_id: ?[]const u8 = null,
    requests: std.atomic.Value(usize) = .init(0),
    /// HttpError payload for the most recent failure (errors E3: the error
    /// union cannot carry it, so it parks on the transport).
    last_http_error: ?HttpError = null,
    /// the JSON request body of the most recent POST (arena-owned by the
    /// caller's arena), kept so a failed request can be replayed from the
    /// mid-run dump. Empty until the first request.
    last_request_body: []const u8 = "",
    /// how many synthetic assistant turns the wire bridge inserted into the
    /// most recent request (see `messagesJson`). Read post-call so the run
    /// can record the divergence between the stored list and the wire.
    last_bridge_count: usize = 0,
    /// Multi-line error chain for connect/transport failures (main
    /// prints `Error: {chain}` verbatim on the run-failure path)
    last_transport_chain: ?[]const u8 = null,
    last_transport_chain_block: ?[]const u8 = null,
    /// the cancel flag of the turn IN FLIGHT: chatStream arms it before the
    /// stream and disarms after, so the SSE reader's stall-slice polls can
    /// honor a mid-stream SIGINT (drops the read future
    /// at the await point; the sync port polls the socket instead)
    active_cancel: ?*std.atomic.Value(bool) = null,
    /// The run's hard deadline (`.awake` monotonic ns) for the exchange in
    /// flight: chatStream arms it per attempt. The exchange timeout is
    /// clamped to the time left, so connect, write, head and body all stop
    /// at the deadline. null = no clamp (post_timeout_s alone).
    active_deadline_ns: ?u64 = null,

    /// Resolve an extra trust-root FILE from the environment: SSL_CERT_FILE
    /// wins, then CURL_CA_BUNDLE (the OpenSSL/curl convention). Trimmed; a
    /// blank value counts as unset. Written into `buf` so the length is
    /// bounded (an env var is not trusted to be sane). `get` is injectable so
    /// the rule is testable without setenv (gotchas #13).
    pub fn extraCaPathFromEnv(
        buf: []u8,
        get: *const fn (?*anyopaque, []const u8) ?[]const u8,
        ctx: ?*anyopaque,
    ) ?[]const u8 {
        const names = [_][]const u8{ "SSL_CERT_FILE", "CURL_CA_BUNDLE" };
        for (names) |n| {
            const raw = get(ctx, n) orelse continue;
            const t = std.mem.trim(u8, raw, " \t\r\n");
            if (t.len == 0) continue;
            if (t.len > buf.len) continue;
            @memcpy(buf[0..t.len], t);
            return buf[0..t.len];
        }
        return null;
    }

    /// Append one extra CA file onto an already-rescanned bundle. std's
    /// rescan reads no env var [src: crypto/Certificate/Bundle.zig], so a
    /// private/self-signed/Caddy endpoint has no override without this. The
    /// add is additive (system roots stay). A missing or unparseable file is
    /// a warning that leaves the bundle as it was — never a failed run.
    pub fn loadExtraCa(gpa: Allocator, io: std.Io, now: Io.Timestamp, bundle: *std.crypto.Certificate.Bundle, path: []const u8) void {
        if (path.len == 0) return;
        // addCertsFromFilePathAbsolute asserts an absolute path
        // [src: crypto/Certificate/Bundle.zig] and would panic on a
        // relative one from the env; skip it with a warning instead.
        if (!std.fs.path.isAbsolute(path)) {
            std.debug.print("warning: SSL_CERT_FILE/CURL_CA_BUNDLE '{s}' is not absolute; ignored\n", .{path});
            return;
        }
        bundle.addCertsFromFilePathAbsolute(gpa, io, now, path) catch |e| {
            std.debug.print("warning: SSL_CERT_FILE/CURL_CA_BUNDLE '{s}' not loaded: {s}\n", .{ path, @errorName(e) });
        };
    }

    /// The production resolution: read SSL_CERT_FILE / CURL_CA_BUNDLE from
    /// the real process env into `buf`, returning a trimmed absolute-candidate
    /// path or null.
    fn curlCaEnv(buf: []u8) ?[]const u8 {
        return extraCaPathFromEnv(buf, config.processEnv, null);
    }

    pub fn init(a: Allocator, io: std.Io, api_key: []const u8, tuning: config.Tuning) HttpClientPost {
        // TLS setup: Connection.Tls.create asserts client.now non-null
        // [src: http/Client.zig], but seeding.now alone SKIPS the lazy
        // bundle rescan (the `if (client.now != null) break:tls` branch)
        // and the handshake then verifies against an EMPTY bundle. Both
        // halves must be done here: seed the clock AND rescan the system
        // roots. (The dogfood mock was plain http; the live NVIDIA endpoint
        // is HTTPS and panicked/TlsInitializationFailed'd without this.)
        var c = std.http.Client{ .allocator = a, .io = io };
        const now = Io.Clock.real.now(io);
        // round-7: the rescan MUTATES the bundle in place
        // [std: Certificate/Bundle.zig], and the r7 audit flagged
        // the shared lock as a mismatch against std's exclusive rescan-
        // swap [std: http/Client.zig]. An exclusive lock here
        // was TRIED and SHIPPED in r7 — it WEDGED the first TLS call on
        // both darwin and linux: request's lockShared (std
        // http/Client.zig request) never acquires after this warmup's
        // exclusive lock+unlock (all io workers idle, main futex-waiting
        // forever — reproduced live, sample in the r8 notes). The shared
        // lock stays: the mutation hazard is real but bounded (one
        // warmup, pre-serve, single client per process — no concurrent
        // reader exists yet), and an exclusive hold on this RwLock under
        // the Threaded io deadlocked later shared acquisitions. If the
        // daemon ever grows concurrent warmups, the fix is a rescan into
        // a SCRATCH bundle + swap under the exclusive lock (std's own
        // shape), never in-place mutation.
        c.ca_bundle_lock.lockSharedUncancelable(io);
        defer c.ca_bundle_lock.unlockShared(io);
        // an unloadable bundle fails the handshake loudly on the first
        // HTTPS request (std's own null-now path returns
        // CertificateBundleLoadFailure the same way)
        c.ca_bundle.rescan(a, io, now) catch {};
        // an operator-named extra CA (SSL_CERT_FILE / CURL_CA_BUNDLE) rides
        // on top of the system roots, so a private/Caddy endpoint needs no
        // sudo keychain import. Same lock window as the rescan mutation.
        var ca_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (curlCaEnv(&ca_buf)) |extra| loadExtraCa(a, io, now, &c.ca_bundle, extra);
        c.now = now;
        return .{
            .client = c,
            .io = io,
            .api_key = api_key,
            .tuning = tuning,
        };
    }

    pub fn deinit(self: *HttpClientPost) void {
        self.client.deinit();
    }

    /// round-9 (r8 finding): the boundedConnect throwaway ran a full
    /// `ca_bundle.rescan` on EVERY TLS connect. The throwaway cannot
    /// share the main client's bundle — concurrent holders of one Bundle
    /// object is the r7 wedge class (std serializes one lock per client,
    /// nothing across clients [std: Certificate/Bundle.zig, /// http/Client.zig]) — so each connect keeps its OWN
    /// bundle, but the system roots are static within a process: the
    /// scan runs at most once per interval and later connects rebuild
    /// their bundle from the cached DER copy. Exclusively-owned bundles
    /// (F70-safe), bounded staleness. A failed scan or copy leaves the
    /// bundle empty — std's `catch {}` rescan posture: the handshake
    /// fails loudly on first use, exactly as an unloadable bundle does
    /// today.
    const RootCache = struct {
        const Name = struct { start: u32, end: u32 };
        const RefreshNs: u64 = std.time.ns_per_hour;

        var mu: Io.Mutex = .init;
        var der: []u8 = &.{};
        var starts: []u32 = &.{};
        var names: []Name = &.{};
        var scanned_ns: i128 = 0;

        fn install(gpa: Allocator, io: std.Io, now_ns: i128) void {
            var tmp: std.crypto.Certificate.Bundle = .empty;
            defer tmp.deinit(gpa);
            tmp.rescan(gpa, io, .{ .nanoseconds = @intCast(now_ns) }) catch return;
            // the throwaway path builds its own bundle from cached DER; the
            // operator's extra CA must ride here too or it trusts only on
            // the warmup path and not on bounded connects.
            var ca_buf: [std.fs.max_path_bytes]u8 = undefined;
            const now_ts: Io.Timestamp = .{ .nanoseconds = @intCast(now_ns) };
            if (HttpClientPost.curlCaEnv(&ca_buf)) |extra| HttpClientPost.loadExtraCa(gpa, io, now_ts, &tmp, extra);
            const n = tmp.map.count();
            const new_starts = gpa.alloc(u32, n) catch return;
            const new_names = gpa.alloc(Name, n) catch {
                gpa.free(new_starts);
                return;
            };
            const new_der = gpa.dupe(u8, tmp.bytes.items) catch {
                gpa.free(new_starts);
                gpa.free(new_names);
                return;
            };
            var i: usize = 0;
            var it = tmp.map.iterator();
            while (it.next()) |e| : (i += 1) {
                new_starts[i] = e.value_ptr.*;
                new_names[i] = .{ .start = e.key_ptr.start, .end = e.key_ptr.end };
            }
            gpa.free(der);
            gpa.free(starts);
            gpa.free(names);
            der = new_der;
            starts = new_starts;
            names = new_names;
            scanned_ns = now_ns;
        }

        fn fill(gpa: Allocator, bundle: *std.crypto.Certificate.Bundle) void {
            bundle.bytes.appendSlice(gpa, der) catch {
                bundle.* = .empty;
                return;
            };
            for (starts, names) |start, name| {
                bundle.map.putContext(gpa, .{ .start = name.start, .end = name.end }, start, .{ .cb = bundle }) catch {
                    bundle.deinit(gpa);
                    bundle.* = .empty;
                    return;
                };
            }
        }

        /// The throwaway's bundle: rebuild from the cache, rescanning
        /// only when the cache is empty or stale.
        fn bundleInto(gpa: Allocator, io: std.Io, bundle: *std.crypto.Certificate.Bundle, now_ns: i128) void {
            mu.lockUncancelable(io);
            if (der.len == 0 or @as(u64, @intCast(now_ns - @max(scanned_ns, 0))) > RefreshNs) {
                // system-root rotation within the interval is missed
                // (bounded staleness) — acceptable for a CLI
                install(gpa, io, now_ns);
            }
            fill(gpa, bundle);
            mu.unlock(io);
        }
    };

    /// bounded connect. std's connectTcpOptions declares a `.timeout`
    /// field but never reads it — host.connect is called with only `.mode`
    /// [src: http/Client.zig], and the Io implementation would @panic
    /// if a timeout were ever forwarded [src: Io/Threaded.zig] — so
    /// the bounded connect was silently dead and connects were unbounded
    /// blocking (a SYN blackhole parked the whole turn; the cancel flag
    /// could not interrupt it).
    ///
    /// The whole connect (pool lookup + DNS + TCP connect + TLS handshake)
    /// runs on an async task against a THROWAWAY client; this thread waits
    /// through boundedWait — 250ms slices, cancel-responsive — and cuts at
    /// the request window. On success the connection is re-parented into
    /// this client's pool. The throwaway is what makes a bailout safe:
    /// Future.cancel JOINS the task [src: Io/Threaded.zig], and
    /// the join would outlast the window it exists to enforce, so the
    /// bailout paths skip it — the worker then still finishes its connect
    /// eventually, and every write it makes lands in the leaked heap
    /// {future, task, throwaway}, never in the caller's frame or this
    /// client. GAP: those three objects leak per bailout (bounded by
    /// bailouts during the connect window; the async slot self-heals when
    /// the worker's connect returns [src: Io/Threaded.zig], so the
    /// inline-fallback path never accumulates), and the parked worker
    /// delays a SHORT-LIVED process's exit: the io teardown joins its
    /// workers, so exec/repl wait out the OS connect timeout (~75s on
    /// macOS for a SYN blackhole) after the error is already printed; the
    /// acp daemon's io never tears down, so nothing blocks there. The
    /// window covers the TLS handshake too (Tls.create runs inside the
    /// task) — stricter than std's dead knob, which never covered
    /// anything.
    fn boundedConnect(
        self: *HttpClientPost,
        arena: Allocator,
        url: []const u8,
        host_name: std.Io.net.HostName,
        port: u16,
        protocol: std.http.Client.Protocol,
        timeout_s: u64,
    ) StreamPostError!*std.http.Client.Connection {
        const Task = struct {
            gpa: Allocator,
            io: std.Io,
            host: std.Io.net.HostName,
            port: u16,
            protocol: std.http.Client.Protocol,
            done: std.atomic.Value(bool) = .init(false),
            throwaway: ?*std.http.Client = null,
            conn: ?*std.http.Client.Connection = null,
            err: ?anyerror = null,
            // heap-allocated: after a bailout the worker still writes into
            // it when its connect finally returns, so it must not live on
            // this (returned-from) stack frame
            fn run(task: *@This()) anyerror!void {
                errdefer task.done.store(true, .release);
                const c = task.gpa.create(std.http.Client) catch |e| {
                    task.err = e;
                    return e;
                };
                c.* = .{ .allocator = task.gpa, .io = task.io };
                task.throwaway = c;
                if (task.protocol == .tls) {
                    // the handshake asserts a seeded clock and verifies
                    // against the system roots; the roots are static
                    // within a process, so the scan is cached
                    // (RootCache) and this client rebuilds from the
                    // copy instead of walking /etc/ssl every connect
                    const now = Io.Clock.real.now(task.io);
                    c.now = now;
                    RootCache.bundleInto(task.gpa, task.io, &c.ca_bundle, now.nanoseconds);
                }
                if (c.connectTcpOptions(.{
                    .host = task.host,
                    .port = task.port,
                    .protocol = task.protocol,
                })) |conn| {
                    task.conn = conn;
                } else |e| task.err = e;
                task.done.store(true, .release);
                if (task.err) |e| return e;
            }
        };
        const gpa = self.client.allocator;
        const task = gpa.create(Task) catch return error.OutOfMemory;
        task.* = .{ .gpa = gpa, .io = self.io, .host = host_name, .port = port, .protocol = protocol };
        var fut = self.io.async(Task.run, .{task});
        boundedWait(self.io, &task.done, timeout_s * std.time.ns_per_s, self.active_cancel) catch |e| {
            // bailout: skip the join (it would outlast the window) and
            // leave {future, task, throwaway} to the worker — all heap,
            // all unread (the GAP above)
            if (e == error.Cancelled) return error.Cancelled;
            self.noteChain(arena, url, error.ConnectionTimedOut);
            return error.Transport;
        };
        // completed: cancel is an immediate no-op join that frees the future
        fut.cancel(self.io) catch {};
        const conn = task.conn orelse {
            self.noteChain(arena, url, task.err orelse error.Transport);
            if (task.throwaway) |c| {
                c.deinit();
                gpa.destroy(c);
            }
            gpa.destroy(task);
            return error.Transport;
        };
        // re-parent: std registered the connection with the throwaway's
        // pool; the request machinery must release it into THIS client's
        task.throwaway.?.connection_pool.used.remove(&conn.pool_node);
        conn.client = &self.client;
        self.client.connection_pool.addUsed(self.io, conn) catch {
            task.throwaway.?.connection_pool.release(conn, self.io);
            task.throwaway.?.deinit();
            gpa.destroy(task.throwaway.?);
            gpa.destroy(task);
            self.noteChain(arena, url, error.Transport);
            return error.Transport;
        };
        task.throwaway.?.deinit();
        gpa.destroy(task.throwaway.?);
        gpa.destroy(task);
        return conn;
    }

    /// requests_sent: every retry attempt plus the
    /// non-streaming compaction calls — the number a gateway bills.
    pub fn requestsSent(self: *const HttpClientPost) u64 {
        return self.requests.load(.monotonic);
    }

    pub fn withSessionId(self: *HttpClientPost, id: []const u8) *HttpClientPost {
        self.session_id = id;
        return self;
    }

    fn streamPostVt(ptr: *anyopaque, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError!ChunkStream {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return self.streamPost(a, url, body, arena);
    }

    fn postJsonVt(ptr: *anyopaque, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError![]const u8 {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return self.postJson(a, url, body, arena);
    }

    fn lastStatusVt(ptr: *anyopaque) u16 {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return if (self.last_http_error) |h| h.status else 0;
    }

    fn lastRetryAfterVt(ptr: *anyopaque) u64 {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return self.retryAfter() orelse 0;
    }

    fn lastErrorBodyVt(ptr: *anyopaque) []const u8 {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return if (self.last_http_error) |h| h.body else "";
    }

    fn noteRequestVt(ptr: *anyopaque, body: []const u8, bridge_count: usize) void {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        self.last_request_body = body;
        self.last_bridge_count = bridge_count;
    }

    fn lastBridgeCountVt(ptr: *anyopaque) usize {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return self.last_bridge_count;
    }

    fn lastRequestBodyVt(ptr: *anyopaque) []const u8 {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        return self.last_request_body;
    }

    pub fn streamPostIface(self: *HttpClientPost) StreamPost {
        return .{ .ptr = self, .streamPostFn = streamPostVt, .postJsonFn = postJsonVt, .lastStatusFn = lastStatusVt, .lastRetryAfterFn = lastRetryAfterVt, .setCancelFn = setCancelVt, .setDeadlineFn = setDeadlineVt, .lastErrorBodyFn = lastErrorBodyVt, .noteRequestFn = noteRequestVt, .lastBridgeCountFn = lastBridgeCountVt, .lastRequestBodyFn = lastRequestBodyVt };
    }

    fn setCancelVt(ptr: *anyopaque, cancel: ?*std.atomic.Value(bool)) void {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        self.active_cancel = cancel;
    }

    fn setDeadlineVt(ptr: *anyopaque, deadline_ns: ?u64) void {
        const self: *HttpClientPost = @ptrCast(@alignCast(ptr));
        self.active_deadline_ns = deadline_ns;
    }

    /// The exchange timeout for one send: post_timeout_s clamped to the time
    /// left before the armed run deadline (0 = expired: the caller fails at
    /// once instead of starting an exchange that cannot finish).
    fn clampedTimeout(self: *const HttpClientPost, base_s: u64) u64 {
        const dl = self.active_deadline_ns orelse return base_s;
        const now: i96 = Io.Clock.Timestamp.now(self.io, .awake).raw.nanoseconds;
        if (now >= @as(i96, @intCast(dl))) return 0;
        const left_ns: u64 = @intCast(@as(i96, @intCast(dl)) - now);
        const left_s: u64 = @max(1, @divTrunc(left_ns + std.time.ns_per_s - 1, std.time.ns_per_s));
        return @min(base_s, left_s);
    }

    /// stream_post. Empty key = loopback auto-detect: no
    /// Authorization header at all (some local servers reject junk auth).
    pub fn streamPost(self: *HttpClientPost, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError!ChunkStream {
        _ = self.requests.fetchAdd(1, .monotonic);
        // the run deadline (when armed) clamps the whole exchange; an
        // expired deadline fails before any connect
        if (self.active_deadline_ns != null) {
            const eff = self.clampedTimeout(self.tuning.post_timeout_s);
            if (eff == 0) return error.Cancelled;
            return self.send(a, url, body, arena, eff);
        }
        return self.send(a, url, body, arena, self.tuning.post_timeout_s);
    }

    /// post_json: non-streaming one-shot (compaction).
    pub fn postJson(self: *HttpClientPost, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError![]const u8 {
        _ = self.requests.fetchAdd(1, .monotonic);
        if (self.active_deadline_ns != null) {
            const eff = self.clampedTimeout(self.tuning.post_json_timeout_s);
            if (eff == 0) return error.Cancelled;
            return self.sendBytes(a, url, body, arena, eff);
        }
        return self.sendBytes(a, url, body, arena, self.tuning.post_json_timeout_s);
    }

    /// post_json body path: non-streaming one-shot; returns
    /// the full response body, arena-owned. A non-2xx becomes a typed
    /// HttpError with the body head and the declared window, exactly as the
    /// streaming path does — chatPlain's attempt loop reads it there.
    pub fn sendBytes(self: *HttpClientPost, a: Allocator, url: []const u8, body: []const u8, arena: Allocator, timeout_s: u64) StreamPostError![]const u8 {
        _ = a;
        const uri = std.Uri.parse(url) catch return error.Transport;
        const hdrs = self.buildHeaders(arena, body.len) catch return error.OutOfMemory;
        // bounded connect, same shape as the streaming path
        var req: std.http.Client.Request = conn_req: {
            if (timeout_s == 0) break :conn_req self.client.request(.POST, uri, .{
                .extra_headers = hdrs,
                .keep_alive = false,
                .redirect_behavior = .not_allowed,
            }) catch |e| {
                self.noteChain(arena, url, e);
                return error.Transport;
            };
            var host_name_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
            const host_name = std.Io.net.HostName.fromUri(uri, &host_name_buffer) catch {
                self.noteChain(arena, url, error.Transport);
                return error.Transport;
            };
            const protocol = std.http.Client.Protocol.fromUri(uri) orelse {
                self.noteChain(arena, url, error.Transport);
                return error.Transport;
            };
            const port: u16 = uri.port orelse switch (protocol) {
                .plain => 80,
                .tls => 443,
            };
            // the.timeout std never read is gone — the request
            // window bounds the connect through boundedConnect instead
            const conn = try self.boundedConnect(arena, url, host_name, port, protocol, timeout_s);
            break :conn_req self.client.request(.POST, uri, .{
                .extra_headers = hdrs,
                .keep_alive = false,
                .redirect_behavior = .not_allowed,
                .connection = conn,
            }) catch |e| {
                // round-9: boundedConnect already registered the
                // connection as used in THIS client's pool
                // (see the rescan ordering note), and request can still fail
                // before adopting it (scheme/host validation). std's
                // Client.deinit asserts used.first == null
                // [std: http/Client.zig] — the per-prompt client
                // teardown in the acp daemon would trip it, and in the
                // REPL the conn sits used until the process exits.
                // Release back to the pool (keep_alive = false: destroy
                // closes the socket).
                self.client.connection_pool.release(conn, self.io);
                self.noteChain(arena, url, e);
                return error.Transport;
            };
        };
        // round-7: the single release flag — the explicit success-path
        // deinit below sets it, and this errdefer (the only one) skips
        // the second entry. The old unconditional errdefer fired AFTER
        // the explicit deinit had already ended `r.* = undefined`
        // [std: http/Client.zig] and dereferenced the undefined
        // r.client (a 0xaa-pointer segfault in Debug — the round-7 test
        // reproduces it exactly).
        var released = false;
        errdefer if (!released) req.deinit();
        const body_mut = arena.dupe(u8, body) catch return error.OutOfMemory;
        req.transfer_encoding = .{ .content_length = body_mut.len };
        // the total-exchange deadline covers the whole exchange —
        // write, head, both body drains. Only the success drain checked it
        // before; the write and the head could block forever (a server
        // that accepts the POST and stops reading, or never answers).
        // round-7: the window is an ELAPSED comparison —.awake is
        // immune to the wall-clock jumps std documents for.real
        // [std: Io.zig]; a backward NTP step used to stretch a
        // stall deadline, a forward step cut a healthy stream.
        const start = Io.Clock.Timestamp.now(self.io, .awake);
        const deadline_ns: i96 = @intCast(timeout_s * std.time.ns_per_s);
        // the write side: a server that stops reading fills its TCP window
        // and the send blocks forever — SO_SNDTIMEO bounds every send to
        // the window (the same documented GAP as the head's RCVTIMEO: the
        // EAGAIN surfaces through the send error path in ReleaseSafe, std
        // panics on it in Debug)
        if (timeout_s > 0) {
            if (socketFdOf(&req)) |fd| {
                const tv = std.c.timeval{
                    .sec = @intCast(@min(timeout_s, @as(u64, std.math.maxInt(i32)))),
                    .usec = 0,
                };
                std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
            }
        }
        req.sendBodyComplete(body_mut) catch |e| {
            self.noteChain(arena, url, e);
            return error.Transport;
        };
        // the head bound, F19 shape for the plain path: the poll kills a
        // fully silent head where the platform's poll is honest (it can
        // pass spuriously on darwin loopback idle sockets — revents shows
        // POLLIN|POLLOUT with no data pending, verified by a raw probe).
        // The SO_RCVTIMEO backstop is the bound a poll cannot give: it
        // fires inside any recv that waits past the window with no new
        // bytes, covering a dribbling partial head that freezes. Honest
        // only in non-Debug (same GAP the streaming path documents: the
        // EAGAIN maps to Transport in ReleaseSafe, std panics on it in
        // Debug). Stays armed through the drains.
        if (timeout_s > 0) {
            const now = Io.Clock.Timestamp.now(self.io, .awake);
            const left_ms: i96 = @divTrunc(deadline_ns - @as(i96, @intCast(start.durationTo(now).raw.nanoseconds)), std.time.ns_per_ms);
            if (left_ms <= 0) return error.Transport;
            const poll_ms: i32 = @intCast(@min(left_ms, std.math.maxInt(i32)));
            if (socketFdOf(&req)) |fd| {
                if (!pollReadable(self.io, fd, poll_ms)) return error.Transport;
                const tv = std.c.timeval{
                    .sec = @divTrunc(poll_ms, 1000),
                    .usec = @rem(poll_ms, 1000) * 1000,
                };
                std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
            }
        }
        var resp = req.receiveHead(&.{}) catch |e| {
            self.noteChain(arena, url, e);
            return error.Transport;
        };
        resp.request = &req; // the local moves into no one — read now, in this scope
        if (resp.head.status.class() != .success) {
            const st: u16 = @backingInt(resp.head.status);
            var ra: ?u64 = null;
            if (st == 429 or st >= 500) {
                var it = resp.head.iterateHeaders();
                while (it.next()) |hdr| {
                    if (std.ascii.eqlIgnoreCase(hdr.name, "retry-after")) {
                        ra = parseRetryAfter(hdr.value);
                        break;
                    }
                }
            }
            // read the head like streamPost's error path: the message the
            // operator sees carries the body, not just the status
            var head_buf: std.ArrayList(u8) = .empty;
            var tbuf: [16 * 1024]u8 = undefined;
            const rdr = resp.reader(&tbuf);
            while (head_buf.items.len < error_body_cap) {
                // the error-body drain is inside the window too — the
                // byte cap bounds size, not time; a drip server holds
                // fill(1) forever between its bytes
                if (timeout_s > 0) {
                    const now = Io.Clock.Timestamp.now(self.io, .awake);
                    if (start.durationTo(now).raw.nanoseconds > deadline_ns) return error.Transport;
                }
                rdr.fill(1) catch break;
                const avail = rdr.buffered();
                if (avail.len == 0) break;
                const take = avail[0..@min(avail.len, 512)];
                head_buf.appendSlice(arena, take) catch return error.OutOfMemory;
                _ = rdr.discard(.limited(take.len)) catch break;
            }
            self.last_http_error = .{
                .status = st,
                .body = try head_buf.toOwnedSlice(arena),
                .retry_after = ra,
            };
            return error.HttpError;
        }
        // drain with an owned transfer buffer:
        var tbuf: [32 * 1024]u8 = undefined;
        const rdr = resp.reader(&tbuf);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(arena);
        while (true) {
            if (timeout_s > 0) {
                const now = Io.Clock.Timestamp.now(self.io, .awake);
                if (start.durationTo(now).raw.nanoseconds > deadline_ns) return error.Transport;
            }
            rdr.fill(1) catch |e| switch (e) {
                error.EndOfStream => break,
                else => return error.Transport,
            };
            const avail = rdr.buffered();
            const take = avail[0..@min(avail.len, 8192)];
            if (take.len == 0) break;
            out.appendSlice(arena, take) catch return error.OutOfMemory;
            _ = rdr.discard(.limited(take.len)) catch return error.Transport;
        }
        // the success path releases the connection too — keep_alive
        // is false, so req.deinit closes the socket and drops the pool
        // entry (the errdefer above only covered the error paths).
        // round-4 (q2-b4b): the explicit release must disarm the
        // errdefer — an OOM in the final toOwnedSlice used to run
        // req.deinit a SECOND time. round-7 (r7 q2): nulling
        // `connection` was NOT enough — std's deinit reads `r.client.io`
        // before the connection guard and ends `r.* = undefined`
        // [std: http/Client.zig], so the second entry
        // dereferenced an undefined pointer (UB in ReleaseSafe, a
        // 0xaa-pointer crash in Debug). The released flag is the same
        // single-release shape the streaming path uses (SseCtx.released):
        // one release, one destroy, whichever side runs first. The
        // conditional errdefer sits at:651 — this tail only flips the
        // flag and releases.
        released = true;
        req.deinit();
        req.connection = null;
        return try out.toOwnedSlice(arena);
    }

    /// the declared window of the most recent HttpError (chatPlain reads it
    /// between attempts; the lastStatus vtable stays for isRetryable)
    pub fn retryAfter(self: *const HttpClientPost) ?u64 {
        if (self.last_http_error) |h| {
            if (h.status == 429 or h.status >= 500) return h.retry_after;
        }
        return null;
    }

    fn buildHeaders(self: *HttpClientPost, arena: Allocator, body_len: usize) ![]const std.http.Header {
        _ = body_len;
        var hs: std.ArrayList(std.http.Header) = .empty;
        if (self.api_key.len > 0) {
            const auth = try arena.print("Bearer {s}", .{self.api_key});
            try hs.append(arena, .{ .name = "authorization", .value = auth });
        }
        try hs.append(arena, .{ .name = "content-type", .value = "application/json" });
        if (sessionHeader(&self.tuning, self.session_id)) |sh| {
            try hs.append(arena, .{ .name = sh.name, .value = sh.value });
        }
        return hs.items;
    }

    /// Streaming send (stream_post body path): POST with the
    /// body, map non-2xx to HttpError with the body head, then hand back a
    /// ChunkStream reading the response incrementally.
    fn send(self: *HttpClientPost, a: Allocator, url: []const u8, body: []const u8, arena: Allocator, timeout_s: u64) StreamPostError!ChunkStream {
        // round-9 (r9 finding #3): the exchange deadline starts BEFORE the
        // connect and the write — both are bounded (boundedConnect by its
        // window, the write by SO_SNDTIMEO) but they were outside the
        // total, so one attempt could consume ~2× the declared window
        // before the head/body clock even began (a slow connect plus a
        // stalled write plus a slow stream; ×3 retries ≈ tens of minutes
        // over the default 600 s). The plain path's start already
        // covered the whole exchange; the streaming path now matches it.
        const exch_start = Io.Clock.Timestamp.now(self.io, .awake);
        const uri = std.Uri.parse(url) catch return error.Transport;
        const hdrs = self.buildHeaders(arena, body.len) catch return error.OutOfMemory;
        // bounded connect (request timeout): the connection
        // is acquired with the declared window; the request borrows it
        var req: std.http.Client.Request = conn_req: {
            if (timeout_s == 0) break :conn_req self.client.request(.POST, uri, .{
                .extra_headers = hdrs,
                .keep_alive = false,
                .redirect_behavior = .not_allowed,
            }) catch |e| {
                self.noteChain(arena, url, e);
                return error.Transport;
            };
            var host_name_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
            const host_name = std.Io.net.HostName.fromUri(uri, &host_name_buffer) catch {
                self.noteChain(arena, url, error.Transport);
                return error.Transport;
            };
            const protocol = std.http.Client.Protocol.fromUri(uri) orelse {
                self.noteChain(arena, url, error.Transport);
                return error.Transport;
            };
            const port: u16 = uri.port orelse switch (protocol) {
                .plain => 80,
                .tls => 443,
            };
            // the.timeout std never read is gone — the request
            // window bounds the connect through boundedConnect instead
            const conn = try self.boundedConnect(arena, url, host_name, port, protocol, timeout_s);
            break :conn_req self.client.request(.POST, uri, .{
                .extra_headers = hdrs,
                .keep_alive = false,
                .redirect_behavior = .not_allowed,
                .connection = conn,
            }) catch |e| {
                // round-9: the streaming twin — see the release note in
                // sendBytes (the boundedConnect-used-pool leak class).
                self.client.connection_pool.release(conn, self.io);
                self.noteChain(arena, url, e);
                return error.Transport;
            };
        };
        // GAP: single ownership of the request across this function's error
        // paths. The naive shape armed `errdefer req.deinit` while ALSO
        // calling `ctx.deinit` on the non-2xx paths — and SseCtx.deinit
        // releases the same request again. One Request.deinit returns the
        // connection to the pool; a second release splices the same pool
        // node out of a list it is no longer on, and the next pool walk
        // dereferences undefined node memory (the 0xaaaa…aa+8 segfault).
        // The request therefore moves into the SseCtx exactly once
        // (`req_moved`), and every error path after the move relies on the
        // single `errdefer ctx.deinit`; paths before the move keep the
        // direct request errdefer.
        var req_moved = false;
        errdefer if (!req_moved) req.deinit();
        const body_mut = arena.dupe(u8, body) catch return error.OutOfMemory;
        req.transfer_encoding = .{ .content_length = body_mut.len };
        // round-5: mirror the plain path's write bound (the SNDTIMEO block
        // in sendBytes) — a server that accepts the POST and stops reading
        // fills its TCP window and blocked sendBodyComplete forever here;
        // the streaming path was the one transport write with no bound
        if (timeout_s > 0) {
            if (socketFdOf(&req)) |fd| {
                const tv = std.c.timeval{
                    .sec = @intCast(@min(timeout_s, @as(u64, std.math.maxInt(i32)))),
                    .usec = 0,
                };
                std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
            }
        }
        req.sendBodyComplete(body_mut) catch |e| {
            self.noteChain(arena, url, e);
            return error.Transport;
        };
        const ctx = a.create(SseCtx) catch return error.OutOfMemory;
        ctx.* = .{
            .req = req,
            .resp = undefined,
            .arena = arena,
            .io = self.io,
            .stall_ms = @intCast(@min(self.tuning.stall_timeout_s, std.math.maxInt(i32) / 1000) * 1000),
            .total_s = timeout_s,
            .start = exch_start,
            .cancel = self.active_cancel,
            .last_progress_ns = exch_start.raw.nanoseconds,
        };
        req_moved = true;
        errdefer ctx.deinit();
        // F19: the head exchange had no bound — the stall watchdog arms
        // only after the head arrives, so a server that accepts the POST
        // and then goes silent blocked receiveHead forever (live hit: a
        // mid-run freeze outlasted stall_timeout_s=120, no retry, no
        // error). Two bounds now cover the head:
        // 1. a poll on the connection socket for the stall window — a
        // fully silent head dies here in every build (pollReadable);
        // 2. SO_RCVTIMEO as the backstop for a server that dribbles a
        // partial head and then freezes [src: posix.zig, os/linux.zig, c.zig]. GAP: when it fires, the std
        // io wrapper turns the socket's EAGAIN into a loud
        // programmer-bug panic in Debug builds and into Transport in
        // the shipped ReleaseSafe — so this bound is honest only in
        // non-Debug. round-7: the F28 fix below deliberately KEEPS
        // the option armed through the body reads — the "disarmed
        // right after the head" sentence this comment used to carry
        // described the pre-F28 shape and contradicted the code on
        // the same socket option; a partial TLS record at the socket
        // rides the armed window like any other recv.
        if (socketFdOf(&ctx.req)) |fd| {
            // the head wait is sliced so the run deadline and the cancel
            // flag reach a silent head: bounded by min(stall, time left) and
            // polled in 250 ms steps (a 120 s stall_window alone would let a
            // 2 s run limit overrun by two minutes)
            var left_ms: i32 = ctx.stall_ms;
            if (ctx.total_s > 0) {
                const now = Io.Clock.Timestamp.now(self.io, .awake);
                const used_ns: i96 = @intCast(now.raw.nanoseconds - ctx.start.?.raw.nanoseconds);
                const total_ms: i64 = @intCast(ctx.total_s * std.time.ms_per_s);
                const used_ms: i64 = @intCast(@divTrunc(used_ns, std.time.ns_per_ms));
                const rem: i64 = total_ms - used_ms;
                if (rem <= 0) return error.Transport;
                left_ms = @min(left_ms, @as(i32, @intCast(@min(rem, std.math.maxInt(i32)))));
            }
            const slice: i32 = 250;
            while (left_ms > 0) {
                if (cancelled(ctx.cancel)) return error.Cancelled;
                if (pollReadable(self.io, fd, @min(left_ms, slice))) break;
                left_ms -= slice;
            }
            if (left_ms <= 0) {
                return error.Transport; // the errdefer owns ctx: never deinit twice (GAP at the req_moved comment)
            }
            // the per-recv backstop is clamped to the exchange timeout as
            // well: a body read that blocks needs no longer than the whole
            // exchange is allowed to take (post_timeout_s, already clamped
            // to the run deadline by streamPost)
            const rcv_ms: i32 = if (ctx.total_s > 0)
                @min(ctx.stall_ms, @as(i32, @intCast(@min(ctx.total_s * std.time.ms_per_s, std.math.maxInt(i32)))))
            else
                ctx.stall_ms;
            const tv = std.c.timeval{
                .sec = @divTrunc(rcv_ms, 1000),
                .usec = @rem(rcv_ms, 1000) * 1000,
            };
            std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
        }
        if (ctx.overDeadline()) {
            return error.Transport;
        }
        ctx.resp = ctx.req.receiveHead(&.{}) catch {
            return error.Transport;
        };
        // F28: the RCVTIMEO stays armed at stall_ms through the body
        // reads. Disarming it left every mid-stream recv unbounded
        // whenever the stall POLL was satisfied early by chunked framing
        // residue sitting in the kernel socket: pollSlice answers POLLIN
        // (bytes pending!), the silence probe never runs, and the fill
        // that pulls the NEXT chunk header blocks forever — the live q2
        // freeze, reproduced against the f28 mock. The per-recv window is
        // the bound a poll cannot give: it fires inside any recv that
        // waits past stall_timeout_s with no new bytes. EAGAIN maps to
        // Transport in ReleaseSafe; in Debug std turns the socket EAGAIN
        // into a programmer-bug panic (the same GAP the head bound
        // documents — this bound is honest only in non-Debug).
        ctx.resp.request = &ctx.req;
        if (ctx.resp.head.status.class() != .success) {
            const st: u16 = @backingInt(ctx.resp.head.status);
            // the declared window travels with the error (429/5xx only: a
            // stray header on any other status is noise)
            var ra: ?u64 = null;
            if (st == 429 or st >= 500) {
                var it = ctx.resp.head.iterateHeaders();
                while (it.next()) |hdr| {
                    if (std.ascii.eqlIgnoreCase(hdr.name, "retry-after")) {
                        ra = parseRetryAfter(hdr.value);
                        break;
                    }
                }
            }
            var head_buf: std.ArrayList(u8) = .empty;
            var tbuf: [16 * 1024]u8 = undefined;
            const rd = ctx.resp.reader(&tbuf);
            while (head_buf.items.len < error_body_cap) {
                // round-5: the streaming drain gets the same total-deadline
                // check gave the plain path (byte cap bounds size, not
                // time — a drip server held this loop ~500 × stall_window)
                if (ctx.overDeadline()) return error.Transport;
                rd.fill(1) catch break;
                const avail = rd.buffered();
                if (avail.len == 0) break;
                const take = avail[0..@min(avail.len, 512)];
                head_buf.appendSlice(arena, take) catch return error.OutOfMemory;
                _ = rd.discard(.limited(take.len)) catch break;
            }
            self.last_http_error = .{
                .status = st,
                .body = try head_buf.toOwnedSlice(arena),
                .retry_after = ra,
            };
            return error.HttpError;
        }
        return .{ .ptr = ctx, .nextFn = SseCtx.next, .closeFn = SseCtx.close };
    }

    pub fn lastHttpError(self: *const HttpClientPost) ?HttpError {
        return self.last_http_error;
    }

    fn noteChain(self: *HttpClientPost, a: Allocator, url: []const u8, e: anyerror) void {
        // the transport error chain, as the operator sees it through the
        // `{:#}` printer. Mapping what the code can distinguish; everything else
        // keeps the honest error name (documented drift, not silence).
        const cause: []const u8 = switch (e) {
            error.ConnectionRefused => "tcp connect error",
            error.NetworkUnreachable, error.NetworkFailure => "network unreachable",
            error.HostNotFound, error.UnknownName => "dns error: failed to lookup address information",
            error.Timeout, error.ConnectionTimedOut => "operation timed out",
            else => @errorName(e),
        };
        // repl prints the chain with `{e}` (flattened, ": "-joined); exec
        // prints `{e:#}` (the Caused-by block). Both come from the same chain.
        // The reference printed the OS's own errno (darwin 61, linux 111) —
        // the hardcoded number lied on the linux build, so the number is out.
        self.last_transport_chain = a.print(
            "POST {s}: error sending request for url ({s}): client error (Connect): {s}: {s}",
            .{ url, url, cause, if (e == error.ConnectionRefused) "Connection refused" else cause },
        ) catch null;
        self.last_transport_chain_block = a.print(
            "POST {s}\n\nCaused by:\n 0: error sending request for url ({s})\n 1: client error (Connect)\n 2: {s}\n 3: {s}",
            .{ url, url, cause, if (e == error.ConnectionRefused) "Connection refused" else cause },
        ) catch null;
    }
};

// Tests (, pure subset — no live server, no chat_stream). The scripted-transport retry tests ride chat_stream. ----

test "backoff saturates instead of overflowing" {
    try std.testing.expectEqual(@as(u64, 6), backoff(2, 3));
    try std.testing.expectEqual(std.math.maxInt(u64), backoff(std.math.maxInt(u64), 3));
}

test "cancelled honours the flag" {
    // no flag wired: never cancelled
    try std.testing.expect(!cancelled(null));
    var off = std.atomic.Value(bool).init(false);
    try std.testing.expect(!cancelled(&off));
    var on = std.atomic.Value(bool).init(true);
    try std.testing.expect(cancelled(&on));
}

test "session id is uuid shaped and unique" {
    const a = std.testing.allocator;
    const id1 = try newSessionId(a);
    defer a.free(id1);
    const id2 = try newSessionId(a);
    defer a.free(id2);
    try std.testing.expect(!std.mem.eql(u8, id1, id2));

    for ([_][]const u8{ id1, id2 }) |s| {
        try std.testing.expectEqual(@as(usize, 36), s.len);
        var it = std.mem.splitScalar(u8, s, '-');
        const lens = [_]usize{ 8, 4, 4, 4, 12 };
        for (lens) |l| {
            const p = it.next() orelse return error.TestUnexpectedResult;
            try std.testing.expectEqual(l, p.len);
            for (p) |c| try std.testing.expect(std.ascii.isHex(c));
        }
        try std.testing.expect(it.next() == null);
        // version nibble 4, variant nibble in 8/9/a/b
        try std.testing.expectEqual('4', s[14]);
        try std.testing.expect(std.mem.indexOfScalar(u8, "89ab", s[19]) != null);
    }
}

test "session header omitted when disabled or empty" {
    const t = config.Tuning{};
    const on = sessionHeader(&t, "abc");
    try std.testing.expect(on != null);
    try std.testing.expectEqualStrings("x-opencode-session", on.?.name);
    try std.testing.expectEqualStrings("abc", on.?.value);
    // no id set yet (e.g. a transport built before the id is known)
    try std.testing.expect(sessionHeader(&t, null) == null);
    try std.testing.expect(sessionHeader(&t, "") == null);
    const off = config.Tuning{ .session_header = false };
    try std.testing.expect(sessionHeader(&off, "abc") == null);
    const renamed = config.Tuning{ .session_header_name = "x-session-affinity" };
    const rn = sessionHeader(&renamed, "abc");
    try std.testing.expect(rn != null);
    try std.testing.expectEqualStrings("x-session-affinity", rn.?.name);
}

// Integration: a fake transport (StreamPost vtable over a stub ChunkStream)
// feeding three `data:` lines + [DONE], consumed streamPost-style — the same
// next/drainLines loop attempt_stream runs.
const FakeCtx = struct {
    chunks: []const []const u8,
    i: usize = 0,
    /// counts teardowns so a test can pin the stream's close
    closed: ?*usize = null,

    fn next(ptr: *anyopaque, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool {
        const self: *FakeCtx = @ptrCast(@alignCast(ptr));
        if (self.i >= self.chunks.len) return false;
        try buf.appendSlice(a, self.chunks[self.i]);
        self.i += 1;
        return true;
    }

    fn close(ptr: *anyopaque) void {
        const self: *FakeCtx = @ptrCast(@alignCast(ptr));
        if (self.closed) |c| c.* += 1;
    }
};

fn fakeStreamPostVt(ptr: *anyopaque, a: Allocator, url: []const u8, body: []const u8, arena: Allocator) StreamPostError!ChunkStream {
    _ = a;
    _ = url;
    _ = body;
    _ = arena;
    const ctx: *FakeCtx = @ptrCast(@alignCast(ptr));
    return .{ .ptr = ctx, .nextFn = FakeCtx.next, .closeFn = FakeCtx.close };
}

test "fake transport: three data lines + [DONE] consumed streamPost-style" {
    const a = std.testing.allocator;
    var ctx = FakeCtx{ .chunks = &.{
        "data: {\"choices\":[{\"delta\":{\"content\":\"He\"}}]}\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"llo\"}}]}\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n",
        "data: [DONE]\n",
    } };
    const post = StreamPost{ .ptr = &ctx, .streamPostFn = fakeStreamPostVt, .postJsonFn = undefined };
    var stream = try post.streamPost(a, "http://x/v1/chat/completions", "{}", a);
    var acc = wire.AssistantAcc{};
    defer acc.deinit(a);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    var done = false;
    while (!done) {
        if (!try stream.next(&buf, a)) break;
        done = try wire.drainLines(a, &buf, &acc);
    }
    try std.testing.expect(done);
    try std.testing.expectEqualStrings("Hello!", acc.content.items);
}

test "attemptStream closes the stream on the [DONE] exit" {
    // red state: attemptStream exited on [DONE] without ever tearing the
    // stream down — SseCtx's teardown ran only inside next on EOF, so a
    // [DONE]-terminated stream (the normal exit!) abandoned its request:
    // req.deinit never ran, the connection stayed on the pool's used list
    // [src: http/Client.zig], Client.deinit would have asserted
    // [src: http/Client.zig], and the acp daemon leaked a socket per
    // streamed turn. The fuse and mid-stream-cancel exits had the same
    // hole. The caller now owns the close through the ChunkStream vtable.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var closed: usize = 0;
    var ctx = FakeCtx{ .chunks = &.{
        "data: {\"choices\":[{\"delta\":{\"content\":\"He\"}}]}\n",
        "data: [DONE]\n",
    }, .closed = &closed };
    const post = StreamPost{ .ptr = &ctx, .streamPostFn = fakeStreamPostVt, .postJsonFn = undefined };
    var held: std.ArrayList(u8) = .empty;
    var aborted: ?wire.Usage = null;
    _ = try attemptStream(a, post, "http://x/v1", "{}", null, .{}, .{}, null, &held, &aborted);
    try std.testing.expectEqual(@as(usize, 1), closed);
}

test "attemptStream closes the stream when the fuse cuts it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var closed: usize = 0;
    var ctx = FakeCtx{ .chunks = &.{
        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"but but but but but but but but but but but but but but but but but but but but\"}}]}\n",
        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"but but but but but but but but but but but but but but but but but but but but\"}}]}\n",
        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"but but but but but but but but but but but but but but but but but but but but\"}}]}\n",
    }, .closed = &closed };
    const post = StreamPost{ .ptr = &ctx, .streamPostFn = fakeStreamPostVt, .postJsonFn = undefined };
    var held: std.ArrayList(u8) = .empty;
    var aborted: ?wire.Usage = null;
    // a degenerate loop that trips the thinking detector before [DONE]
    var reply_inst = guard.Instance.init(a, .{ .words_n = 5 }, .reply) catch unreachable;
    defer reply_inst.deinit();
    var think_inst = guard.Instance.init(a, .{ .words_n = 5 }, .thinking) catch unreachable;
    defer think_inst.deinit();
    var epoch_strikes: u8 = 0;
    var fuse = guard.Detectors{ .reply = &reply_inst, .thinking = &think_inst, .strikes = &epoch_strikes };
    _ = try attemptStream(a, post, "http://x/v1", "{}", null, .{}, .{}, &fuse, &held, &aborted);
    try std.testing.expectEqual(@as(usize, 1), closed);
}

test "a dead attempt's held bytes never prefix the fresh stream (r9 #1)" {
    // red state: a previous attempt exited OOM with held populated (the
    // drain had just handed it an unterminated tail); the retry — a fresh
    // POST that re-streams from the start — re-fed those stale bytes at
    // entry, so the new stream's first line merged with the dead attempt's
    // partial, failed to parse, counted as dropped, and the reply's first
    // delta vanished (only the misattributed "malformed SSE" note
    // survived). Every attempt re-streams: held must die at entry.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ctx = FakeCtx{ .chunks = &.{
        "data: {\"choices\":[{\"delta\":{\"content\":\"fresh\"}}]}\n",
        "data: [DONE]\n",
    }, .closed = null };
    const post = StreamPost{ .ptr = &ctx, .streamPostFn = fakeStreamPostVt, .postJsonFn = undefined };
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    // the dead attempt's residue: a cut `data:` line, no terminator
    try held.appendSlice(a, "data: {\"choices\":[{\"delta\":{\"content\":\"stale");
    var aborted: ?wire.Usage = null;
    const res = try attemptStream(a, post, "http://x/v1", "{}", null, .{}, .{}, null, &held, &aborted);
    defer if (res.msg.content) |c| a.free(c);
    try std.testing.expectEqualStrings("fresh", res.msg.content.?);
    try std.testing.expectEqual(@as(usize, 0), held.items.len);
}

/// call-balance wrapper: counts rawAlloc/rawFree pairs so a buffer whose
/// free is never called (an orphan) shows up as a live surplus. resize and
/// remap are net-zero (in-place) or fall back to alloc+free, which the
/// counting covers.
const BalanceAlloc = struct {
    child: Allocator,
    live: usize = 0,
    pub fn allocator(self: *BalanceAlloc) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *BalanceAlloc = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, alignment, ret_addr);
        if (p != null) self.live += 1;
        return p;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *BalanceAlloc = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *BalanceAlloc = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *BalanceAlloc = @ptrCast(@alignCast(ctx));
        self.live -= 1;
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "attemptStream frees the superseded held buffer on re-handoff" {
    // red state: chunk N's trailing partial is drained into `fresh` and
    // handed to `held` with `held.* = fresh` — the previous held buffer
    // (cleared, capacity retained) was dropped on the floor: its capacity
    // was never freed, so every mid-line chunk boundary grew the retained
    // set by one orphaned buffer for the life of the call.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var bal = BalanceAlloc{ .child = arena.allocator() };
    const a = bal.allocator();
    var ctx = FakeCtx{
        .chunks = &.{
            // line 1 whole; line 2 cut inside its JSON object
            "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\ndata: {\"choices\":[{\"delta\":{\"content\":\"b\"",
            // completes line 2 (the merge closes both braces); line 3 cut again
            "}}]}\ndata: {\"choices\":[{\"delta\":{\"content\":\"c\"",
            // completes line 3; [DONE]
            "}}]}\ndata: [DONE]\n",
        },
    };
    const post = StreamPost{ .ptr = &ctx, .streamPostFn = fakeStreamPostVt, .postJsonFn = undefined };
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    var aborted: ?wire.Usage = null;
    const res = try attemptStream(a, post, "http://x/v1", "{}", null, .{}, .{}, null, &held, &aborted);
    // the returned message's strings are arena-pattern (die with the run's
    // arena upstream), so free them now, before the balance check below —
    // the only allocation still live at that point must be the url
    if (res.msg.content) |c| a.free(c);
    if (res.msg.tool_calls) |tcs| {
        for (tcs) |tc| {
            a.free(tc.id);
            a.free(tc.kind);
            a.free(tc.function.name);
            a.free(tc.function.arguments);
        }
        a.free(tcs);
    }
    // held was fully drained by [DONE]; exactly one allocation stays live:
    // the attempt url (arena-pattern, freed by the run's arena upstream)
    try std.testing.expectEqual(@as(usize, 0), held.items.len);
    try std.testing.expectEqual(@as(usize, 1), bal.live);
}

test "boundedWait cuts at the window when the task never completes" {
    var tio = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer tio.deinit();
    const io = tio.io();
    var done = std.atomic.Value(bool).init(false);
    const t0 = Io.Clock.Timestamp.now(io, .awake);
    try std.testing.expectError(error.Transport, boundedWait(io, &done, 200 * std.time.ns_per_ms, null));
    const ns = t0.durationTo(Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    // the cut lands on the window, not at the 250ms slice granularity
    try std.testing.expect(ns >= 200 * std.time.ns_per_ms);
    try std.testing.expect(ns < 2 * std.time.ns_per_s);
}

test "boundedWait returns when the task completes within the window" {
    var tio = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer tio.deinit();
    const io = tio.io();
    var done = std.atomic.Value(bool).init(false);
    const Setter = struct {
        fn run(d: *std.atomic.Value(bool)) void {
            (std.Io.Clock.Duration{ .raw = .{ .nanoseconds = 100 * std.time.ns_per_ms }, .clock = .awake }).sleep(std.testing.io) catch {};
            d.store(true, .release);
        }
    };
    const th = try std.Thread.spawn(.{}, Setter.run, .{&done});
    defer th.detach();
    const t0 = Io.Clock.Timestamp.now(io, .awake);
    try boundedWait(io, &done, 5 * std.time.ns_per_s, null);
    const ns = t0.durationTo(Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    try std.testing.expect(ns >= 100 * std.time.ns_per_ms);
}

test "boundedWait honors the cancel flag between slices" {
    var tio = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer tio.deinit();
    const io = tio.io();
    var done = std.atomic.Value(bool).init(false);
    var cancel = std.atomic.Value(bool).init(true);
    try std.testing.expectError(error.Cancelled, boundedWait(io, &done, 5 * std.time.ns_per_s, &cancel));
}

test "boundedConnect returns a pooled connection within the window" {
    // red state: boundedConnect did not exist — the code passed.timeout to
    // connectTcpOptions, which std never reads [src: http/Client.zig,
    // Io/Threaded.zig], and the Io impl would @panic if one were
    // forwarded, so the bounded connect was dead and connects were
    // unbounded blocking.
    var tio = std.Io.Threaded.init(std.testing.allocator, .{});
    defer tio.deinit();
    const io = tio.io();
    // local listener with a port retry: connect succeeds deterministically
    var server: ?std.Io.net.Server = null;
    var port: u16 = 0;
    var p: u16 = 19060;
    while (server == null and p < 19160) : (p += 1) {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", p);
        server = addr.listen(io, .{}) catch continue;
        port = p;
    }
    var s = server orelse return error.TestUnexpectedResult;
    defer s.deinit(io);
    var http = HttpClientPost.init(std.testing.allocator, io, "", .{});
    defer http.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1", .{port});
    const uri = try std.Uri.parse(url);
    var hbuf: [std.Io.net.HostName.max_len]u8 = undefined;
    const host_name = try std.Io.net.HostName.fromUri(uri, &hbuf);
    const conn = try http.boundedConnect(arena.allocator(), url, host_name, port, .plain, 5);
    // the connection sits on the pool's used list; release it so the
    // Client.deinit assert (used == null) holds and the leak check passes
    http.client.connection_pool.release(conn, io);
}

test "SseCtx teardown is one request release and one destroy" {
    // red state: next's self-teardown destroyed the ctx while the
    // caller still held the stream pointer, and a later close would have
    // touched freed memory (or double-released the request — the same
    // pool-splice shape the req_moved GAP documents). The split makes
    // next's exits release only the request; the caller's close is the
    // single destroy, and a second release is a no-op.
    const a = std.testing.allocator;
    var hc = std.http.Client{ .allocator = a, .io = std.testing.io };
    const ctx = try a.create(SseCtx);
    ctx.* = .{
        .req = undefined,
        .resp = undefined,
        .arena = a,
        .io = std.testing.io,
    };
    ctx.req.client = &hc;
    ctx.req.connection = null;
    // the next-exit shape: release without destroy — the pointer the
    // caller holds stays valid
    ctx.releaseReq();
    try std.testing.expect(ctx.released);
    // the close shape: the guarded request release is a no-op now, and
    // the destroy is the single one (the leak check fails on any double)
    ctx.deinit();
}

// chat orchestration: request_body, attempt_stream, chat_stream (retry loop), chat_plain. The streaming parser itself is wire.feedLine/drainLines; this is the byte plumbing around it. ----

/// Token/think streaming callbacks (callback fn ptr + ctx).
pub const Sink = struct {
    ptr: ?*const anyopaque = null,
    f: *const fn (?*const anyopaque, []const u8) void = noop,

    fn noop(_: ?*const anyopaque, _: []const u8) void {}
    pub fn emit(self: Sink, s: []const u8) void {
        if (s.len > 0) self.f(self.ptr, s);
    }
};

/// StreamPost + the status of the most recent failure (the vtable exposes
/// it so isRetryable can consult it).
pub const StreamStatus = ?u16;

/// Provider repetition penalties. Milli-units: 1100 = 1.1, 300 =
/// 0.3. All-zero (`.off`) emits nothing, so the default request body keeps
/// its historical byte shape — the endpoint's prefix cache keys on it.
/// `repetition_penalty` is the generic OpenAI-compatible key;
/// `frequency_penalty`/`presence_penalty` are the Chat-Completions pair
/// (kabli only speaks Chat Completions — the declared shape).
pub const Penalties = struct {
    repetition_milli: u64 = 0,
    frequency_milli: u64 = 0,
    presence_milli: u64 = 0,

    pub const off: Penalties = .{};
};

/// request_body — the DEFAULT config must produce the exact
/// historical shape (key order included): the endpoint's prefix cache keys
/// on it, and extra_body merges LAST so an operator key can override anything.
pub fn requestBody(
    a: Allocator,
    cfg: *const config.Config,
    model: []const u8,
    msgs: []const wire.ChatMessage,
    tools_json: ?std.json.Value,
    max_tokens: u64,
    pen: Penalties,
    bridge_count: ?*usize,
) (Allocator.Error || std.json.Stringify.Error)![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
    const w = &aw.writer;
    var s = std.json.Stringify{ .writer = w };
    try s.beginObject();
    try s.objectField("model");
    try s.write(model);
    try s.objectField("messages");
    var mbridges: usize = 0;
    try writeMessagesArray(a, &s, msgs, &mbridges);
    if (bridge_count) |bc| bc.* = mbridges;
    try s.objectField("stream");
    try s.write(true);
    try s.objectField("temperature");
    try s.write(cfg.temperatureOrDefault());
    try s.objectField("max_tokens");
    try s.write(max_tokens);
    try s.objectField("stream_options");
    try s.beginObject();
    try s.objectField("include_usage");
    try s.write(true);
    try s.endObject();
    if (tools_json) |tj| {
        const non_empty = if (tj == .array) tj.array.items.len > 0 else false;
        if (non_empty) {
            try s.objectField("tools");
            try s.write(tj);
            try s.objectField("tool_choice");
            try s.write("auto");
        }
    }
    // the penalties ride between the fixed keys and extra_body, so an
    // operator key still overrides anything (each guarded: off emits
    // nothing and the default shape is untouched)
    if (pen.repetition_milli != 0) {
        try s.objectField("repetition_penalty");
        try s.write(@as(f64, @floatFromInt(pen.repetition_milli)) / 1000.0);
    }
    if (pen.frequency_milli != 0) {
        try s.objectField("frequency_penalty");
        try s.write(@as(f64, @floatFromInt(pen.frequency_milli)) / 1000.0);
    }
    if (pen.presence_milli != 0) {
        try s.objectField("presence_penalty");
        try s.write(@as(f64, @floatFromInt(pen.presence_milli)) / 1000.0);
    }
    if (cfg.extra_body) |eb| {
        if (eb == .object) {
            var it = eb.object.iterator();
            while (it.next()) |kv| {
                try s.objectField(kv.key_ptr.*);
                try s.write(kv.value_ptr.*);
            }
        }
    }
    try s.endObject();
    try w.flush();
    return aw.written();
}

fn cancelledFlag(c: ?*std.atomic.Value(bool)) bool {
    if (c) |f| return f.load(.monotonic);
    return false;
}

fn feedLast(a: Allocator, rest: []const u8, acc: *wire.AssistantAcc) Allocator.Error!void {
    var it = std.mem.splitScalar(u8, rest, '\n');
    while (it.next()) |l| _ = try wire.feedLine(a, l, acc);
}

pub const StreamResult = struct {
    msg: wire.ChatMessage,
    usage: ?wire.Usage,
    /// mid-stream repetition guard: the report for the stream the guard
    /// stopped pulling (null when the stream ended honestly). Local to the
    /// reply — the turn loop reads it, the session ledger never sees it.
    fused: ?guard.Detectors.Report = null,
};

/// The usage estimate for a stream that died before the server's usage
/// trailer: the transcript estimator's ratio (bytes/4) over what was sent
/// and what arrived. The envelope's JSON overhead folds into the ratio.
fn estUsage(body_len: usize, content_len: usize, reasoning_len: usize) wire.Usage {
    return .{
        .prompt_tokens = body_len / 4,
        .completion_tokens = (content_len + reasoning_len) / 4,
        .estimated = true,
    };
}

/// attempt_stream — one full streaming attempt. The connect
/// wait and the between-chunk cancel polls run inline (no async runtime:
/// HttpClientPost carries the socket timeouts post_timeout_s /
/// stall_timeout_s at the transport level.
/// poll on the socket before each blocking read bounds the stall
/// (bounds each stream read with a timeout [src: ];
/// the sync port polls the fd instead — a silent endpoint returns no fd
/// events within the stall window and dies there, a dribbling one is bound
/// by the total deadline checked between chunks). `posix.poll` [src: posix.zig] with POLL.IN [src: posix.zig, os/linux.zig].
fn pollReadable(io: std.Io, fd: std.posix.fd_t, timeout_ms: i32) bool {
    _ = io;
    if (fd < 0) return true; // no fd: no bound available, do not block
    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    const n = std.posix.poll(&fds, timeout_ms) catch return true; // poll broken: fall back to blocking read
    return n > 0;
}

/// One raw poll (no EINTR retry: std.posix.poll restarts transparently and
/// would hide the cancel window from the caller).
fn pollSlice(fd: std.posix.fd_t, timeout_ms: i32) usize {
    if (fd < 0) return 1;
    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    const rc = std.c.poll(&fds, fds.len, timeout_ms);
    if (rc <= 0) return 0; // 0 = timeout, <0 = error/panic-shielded: read anyway
    return @intCast(rc);
}

fn socketFdOf(req: *std.http.Client.Request) ?std.posix.fd_t {
    const conn = req.connection orelse return null;
    return conn.stream_reader.stream.socket.handle;
}

/// True when `chunk` contains a `data:` field — a line whose leading
/// whitespace is nothing and whose first non-space run is `data:`. Covers
/// both a line start at the front and a line brand new after a `\n`.
/// A `: comment` or framing whitespace never matches.
fn hasDataLine(chunk: []const u8) bool {
    var i: usize = 0;
    while (i < chunk.len) {
        // skip spaces/tabs; a leading `:` (comment) skips to next newline
        var j = i;
        while (j < chunk.len and (chunk[j] == ' ' or chunk[j] == '\t')) j += 1;
        if (j < chunk.len and std.mem.startsWith(u8, chunk[j..], "data:")) return true;
        while (i < chunk.len and chunk[i] != '\n') i += 1;
        i += 1; // past the newline
    }
    return false;
}
pub fn attemptStream(
    a: Allocator,
    post: StreamPost,
    base_url: []const u8,
    body: []const u8,
    cancel: ?*std.atomic.Value(bool),
    sink: Sink,
    think: Sink,
    fuse: ?*guard.Detectors,
    held: *std.ArrayList(u8),
    aborted: ?*?wire.Usage,
) (Allocator.Error || ClientError)!StreamResult {
    const trimmed = std.mem.trimEnd(u8, base_url, "/");
    const url = try a.print("{s}/chat/completions", .{trimmed});
    post.setCancel(cancel);
    var stream = try post.streamPost(a, url, body, a);
    // every exit from this fn owns the stream teardown — [DONE],
    // fuse cut, cancel, error, and the natural-EOF path (whose next
    // exit only released the request; close is the single destroy)
    defer stream.close();
    defer post.setCancel(null);

    var acc = wire.AssistantAcc{};
    defer acc.deinit(a);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    // round-9: every attempt is a fresh POST that re-streams from the
    // start, so bytes held by a DEAD attempt are foreign prefix to the
    // live one — re-feeding them merged a stale partial into the new
    // stream's first line (unparseable, dropped, first delta lost). The
    // stale state only survives an OOM error exit (a Transport cut
    // clears held before the erroring read). Drop it at entry; the
    // per-chunk re-injection below owns the only sound re-feed (same
    // stream).
    held.clearRetainingCapacity();
    var printed: usize = 0;
    var printed_r: usize = 0;
    var reply_fed: usize = 0;
    var think_fed: usize = 0;
    var done = false;
    var fused: ?guard.Detectors.Report = null;

    while (!done and fused == null) {
        if (cancelledFlag(cancel)) {
            // the request was sent and bytes may have arrived: the abort
            // still leaves a marked estimate
            if (aborted) |p| p.* = estUsage(body.len, acc.content.items.len, acc.reasoning.items.len);
            return error.Cancelled;
        }
        // the held partial from the PREVIOUS chunk belongs at the head of
        // this one: `drainLinesFused` clears `buf` into `held` whenever a
        // line is still unterminated, and a long tool-call line (a 30 KB
        // arguments string) spans many 16 KB reads. Re-injecting here —
        // not just at attempt entry — is what keeps the line whole.
        if (held.items.len > 0) {
            try buf.insertSlice(a, 0, held.items);
            held.clearRetainingCapacity();
        }
        const more = stream.next(&buf, a) catch |e| {
            if (aborted) |p| p.* = estUsage(body.len, acc.content.items.len, acc.reasoning.items.len);
            return e;
        };
        if (!more) break;
        if (fuse) |fd| {
            var fresh: std.ArrayList(u8) = .empty;
            defer fresh.deinit(a);
            done = try wire.drainLinesFused(a, &buf, &acc, &fresh);
            if (fresh.items.len > 0) {
                // held across the retry attempts. The superseded buffer
                // dies here: assigning over it without
                // deinit orphaned its retained capacity on every chunk
                // boundary where a fresh hold replaced a previous one.
                held.deinit(a);
                held.* = fresh;
                fresh = .empty;
            }
            // a stream whose tool calls are already declared is working,
            // not restating: no probe, no cut
            var tool_known = false;
            for (acc.calls.items) |c| {
                if (c.id.len > 0 or c.name.len > 0) tool_known = true;
            }
            if (!tool_known) {
                // each domain's instance is fed only the NEW bytes of its
                // own text: the instances carry their own partial state
                //, so chunking cannot change a detection
                if (acc.reasoning.items.len > think_fed) {
                    if (try fd.feed(.thinking, acc.reasoning.items[think_fed..])) |hit| {
                        fused = hit;
                        think_fed = acc.reasoning.items.len;
                        break;
                    }
                    think_fed = acc.reasoning.items.len;
                }
                if (acc.content.items.len > reply_fed) {
                    if (try fd.feed(.reply, acc.content.items[reply_fed..])) |hit| {
                        // the detector's verdict: stop pulling this
                        // degenerate generation (the same seam the cancel
                        // polls live in)
                        fused = hit;
                        reply_fed = acc.content.items.len;
                        break;
                    }
                    reply_fed = acc.content.items.len;
                }
            } else {
                reply_fed = acc.content.items.len;
                think_fed = acc.reasoning.items.len;
            }
        } else {
            done = try wire.drainLines(a, &buf, &acc);
        }
        if (acc.content.items.len > printed) {
            sink.emit(acc.content.items[printed..]);
            printed = acc.content.items.len;
        }
        if (acc.reasoning.items.len > printed_r) {
            think.emit(acc.reasoning.items[printed_r..]);
            printed_r = acc.reasoning.items.len;
        }
    }
    if (fused != null) {
        // the fuse drops the tail: it is the runaway's own output, not news,
        // and must not feed a false truncated-by-upstream after the loop
        buf.clearRetainingCapacity();
        held.clearRetainingCapacity();
    }
    if (!done and fused == null) {
        // clean close without [DONE]: a complete message from a server that
        // omits the trailer — only leftover unparsed bytes mean the stream
        // died mid-generation, which reads as a length cut (agent continues).
        const rest = std.mem.trim(u8, buf.items, " \t\r\n");
        if (rest.len > 0) {
            try feedLast(a, rest, &acc);
            acc.truncated = true;
        }
    }
    if (printed < acc.content.items.len) sink.emit(acc.content.items[printed..]);
    if (printed_r < acc.reasoning.items.len) think.emit(acc.reasoning.items[printed_r..]);
    if (acc.dropped > 0) {
        std.debug.print("note: {d} malformed SSE line(s) dropped this turn\n", .{acc.dropped});
    }
    const usage = acc.usage orelse (if (fused != null) estUsage(body.len, acc.content.items.len, acc.reasoning.items.len) else null);
    const msg = try acc.finish(a);
    return .{ .msg = msg, .usage = usage, .fused = fused };
}

/// chat_stream — retries around one attempt. The retry notice
/// goes through `think`, never the answer stream (ACP shows the answer).
/// budgetAllows: another attempt is worth making only while the
/// call's budget of honest waiting has room for the wait the next attempt
/// would entail. A budget of 0 — the default — never stops anything:
/// attempts pace purely on `chat_retries`, exactly as before this knob. The
/// budget is spent only by declared windows (the schedule floors to 5 s
/// regardless); a server that declares nothing still dies on the schedule.
fn budgetAllows(budget_s: u64, waited_s: u64, next_s: u64) bool {
    return budget_s == 0 or waited_s + next_s <= budget_s;
}

fn nullSink() Sink {
    return .{};
}

/// Injectable time for the retry loops' backoff waits. Production call
/// sites pass `null`, which keeps the real cancellable sleep on the run's
/// `io` (the 50 ms poll so SIGINT/stop still lands during a long rate
/// limit). Tests pass a recorder: the backoff window is then consumed
/// virtually, so the suite sleeps no real seconds and can assert the exact
/// declared duration instead of measuring a wall clock, whose tolerance
/// made these tests flaky on loaded CI runners (the sleep timer and the
/// `.awake` clock are different clock sources and drift apart there).
pub const Sleeper = struct {
    ctx: ?*anyopaque = null,
    sleepFn: *const fn (ctx: ?*anyopaque, ns: u64) void,
    pub fn sleep(self: Sleeper, ns: u64) void {
        self.sleepFn(self.ctx, ns);
    }
};

/// A `Sleeper` that returns at once — for tests that exercise retry
/// *control flow* and assert nothing about the wait itself.
fn noSleepFn(_: ?*anyopaque, _: u64) void {}
const no_sleep = Sleeper{ .sleepFn = &noSleepFn };

/// Test-only recorder: sums every window the retry loop asked to sleep and
/// counts the requests, so a test can assert virtual elapsed time exactly.
const TestClock = struct {
    total_ns: u64 = 0,
    sleeps: usize = 0,
    fn sleepFn(ctx: ?*anyopaque, ns: u64) void {
        const self: *TestClock = @ptrCast(@alignCast(ctx.?));
        self.total_ns += ns;
        self.sleeps += 1;
    }
    fn sleeper(self: *TestClock) Sleeper {
        return .{ .ctx = self, .sleepFn = &TestClock.sleepFn };
    }
    fn total_ms(self: *const TestClock) u64 {
        return self.total_ns / std.time.ns_per_ms;
    }
};

pub fn chatStream(
    a: Allocator,
    io: std.Io,
    cfg: *const config.Config,
    post: StreamPost,
    model: []const u8,
    base_url: []const u8,
    msgs: []const wire.ChatMessage,
    tools_json: ?std.json.Value,
    max_tokens: u64,
    cancel: ?*std.atomic.Value(bool),
    sink: Sink,
    think: Sink,
    note: Sink,
    fuse: ?*guard.Detectors,
    held: *std.ArrayList(u8),
    aborted: ?*?wire.Usage,
    pen: Penalties,
    sleeper: ?Sleeper,
    deadline_ns: ?u64,
) (Allocator.Error || ClientError)!StreamResult {
    var bridge_count: usize = 0;
    const body = try requestBody(a, cfg, model, msgs, tools_json, max_tokens, pen, &bridge_count);
    post.noteRequest(body, bridge_count);
    // an in-flight record BEFORE the stream: a turn killed mid-request (the
    // watchdog SIGKILL, a crash) leaves proof of exactly what was sent, which
    // a post-return flush never could. No-op unless --dump-wire is on.
    wire_dump.inflight(io, base_url, body);
    var last_err: ?ClientError = null;
    var declared: ?u64 = null;
    var waited_s: u64 = 0;
    var attempt: u64 = 0;
    // the run deadline, when armed by the caller: every attempt's exchange
    // timeout is clamped to the time left, and no retry starts past it
    post.setDeadline(deadline_ns);
    defer post.setDeadline(null);
    while (attempt < cfg.tuning.chat_retries) : (attempt += 1) {
        if (cancelledFlag(cancel)) return error.Cancelled;
        if (deadline_ns) |dl| {
            const now: i96 = Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
            if (now >= @as(i96, @intCast(dl))) {
                return last_err orelse error.Transport;
            }
        }
        if (attempt > 0) {
            const secs = retryWaitS(
                declared,
                backoff(cfg.tuning.retry_backoff_s, attempt),
                cfg.tuning.retry_max_wait_s,
            );
            // the budget stops the call before the notice: a
            // wait that never happens must not be announced as slept; the
            // surfaced HttpError carries the last declared window anyway
            if (!budgetAllows(cfg.tuning.chat_retry_budget_s, waited_s, secs)) break;
            // a retry wait that would cross the run deadline is not taken
            if (deadline_ns) |dl| {
                const now: i96 = Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
                const left_ns: i96 = @as(i96, @intCast(dl)) - now;
                if (left_ns <= @as(i96, @intCast(secs * std.time.ns_per_s))) break;
            }
            // A pure transport failure with no declared window is a stall
            // or a cut stream (no progress), not a server-declared cooldown:
            // name it so an operator watching an unattended run sees why it
            // is waiting, not just "backoff".
            const reason = if (declared != null)
                waitText(declared)
            else if (last_err) |le|
                (if (le == error.Transport) "stall (no progress)" else "backoff")
            else
                "backoff";
            // The retry/stall notice is operator status, like "compacting…".
            // It must never enter the ANSWER stream (stdout is the model's
            // reply; acp's stdout is the JSON-RPC protocol), so it rides the
            // ONE operator note sink (a dim line on stderr). Without it, an
            // unattended exec on a no-reasoning model showed nothing while it
            // sat in a stall/backoff — a silent multi-minute wait
            // indistinguishable from a hang. It is not sent to `think`: with
            // --dump-wire the think sink also forwards to the display, which
            // printed the note twice; the wire dump records the failure via
            // its own status/error record instead.
            const notice = try a.print(
                "\n[retry {d} after {s}: waiting {d}s]\n",
                .{ attempt, reason, secs },
            );
            note.emit(notice);
            // the declared window stays cancellable: poll every 50 ms, so a
            // turn parked in a 105 s rate limit still ends promptly when the
            // editor says stop (the select-around-sleep shape)
            sleepWindow(sleeper, io, secs * std.time.ns_per_s, cancel);
            if (cancelledFlag(cancel)) return error.Cancelled;
            if (declared != null) waited_s +|= secs;
        }
        if (attemptStream(a, post, base_url, body, cancel, sink, think, fuse, held, aborted)) |res| {
            return res;
        } else |e| {
            last_err = e;
            const retryable = switch (e) {
                error.Cancelled => false,
                error.HttpError => blk: {
                    if (post.lastStatus()) |st| {
                        // the declared window rides the next 429/5xx wait;
                        // other 4xx are the same answer every time (the
                        // isRetryable doctrine, client.zig:isRetryable) —
                        // retrying them burned the ladder on a permanent
                        // 400 "maximum context length" (F25, live via the
                        // audit mitm) and surfaced an opaque HttpError
                        declared = if (st == 429 or st >= 500) post.lastRetryAfter() else null;
                        break :blk (st >= 500 or st == 408 or st == 429);
                    }
                    declared = null;
                    break :blk true; // status lost: treat like transport
                },
                else => blk: {
                    declared = null;
                    break :blk true; // transport failure, stall, cut stream
                },
            };
            if (cancelledFlag(cancel) or !retryable) break;
        }
    }
    return last_err orelse error.Transport;
}

fn sleepCancellable(io: std.Io, ns: u64, cancel: ?*std.atomic.Value(bool)) void {
    const step: u64 = 50 * std.time.ns_per_ms;
    var left = ns;
    while (left > 0) {
        if (cancelledFlag(cancel)) return;
        const slice = @min(left, step);
        (std.Io.Clock.Duration{ .raw = .{ .nanoseconds = @intCast(slice) }, .clock = .awake }).sleep(io) catch {};
        left -= slice;
    }
}

/// The retry loop's ONE wait site: an injected `Sleeper` (tests) consumes
/// the window virtually; `null` (production) sleeps for real, still in
/// cancellable 50 ms slices.
fn sleepWindow(sleeper: ?Sleeper, io: std.Io, ns: u64, cancel: ?*std.atomic.Value(bool)) void {
    if (sleeper) |s| return s.sleep(ns);
    sleepCancellable(io, ns, cancel);
}

/// chat_plain — the non-streaming one-shot (compaction
/// summaries). The same attempt loop as a streaming turn — a rate limit is
/// transient here too, and one 429 used to end the fold silently. Returns
/// the first choice's assistant message.
pub fn chatPlain(
    a: Allocator,
    io: std.Io,
    cfg: *const config.Config,
    post: StreamPost,
    model: []const u8,
    base_url: []const u8,
    msgs: []const wire.ChatMessage,
    cancel: ?*std.atomic.Value(bool),
    sleeper: ?Sleeper,
) (Allocator.Error || ClientError)!wire.ChatMessage {
    const body = try a.print(
        \\{{"model":"{s}","messages":{s},"stream":false,"temperature":{d},"max_tokens":{d}}}
    , .{ model, try messagesJson(a, msgs), cfg.temperatureOrDefault(), cfg.maxTokensOrDefault() });
    const trimmed = std.mem.trimEnd(u8, base_url, "/");
    const url = try a.print("{s}/chat/completions", .{trimmed});
    var last_err: ?ClientError = null;
    var declared: ?u64 = null;
    var waited_s: u64 = 0;
    var attempt: u64 = 0;
    plain: while (attempt < cfg.tuning.chat_retries) : (attempt += 1) {
        // round-9 (r9 #12): the plain path's retry wait used to be
        // sleepCancellable(..., null) — a compaction backoff (up to
        // retry_max_wait_s, capped at an hour) was uninterruptible by
        // SIGINT, while the streaming path had already made the same
        // wait cancellable.
        if (cancelledFlag(cancel)) return error.Cancelled;
        if (attempt > 0) {
            const secs = retryWaitS(
                declared,
                backoff(cfg.tuning.retry_backoff_s, attempt),
                cfg.tuning.retry_max_wait_s,
            );
            if (!budgetAllows(cfg.tuning.chat_retry_budget_s, waited_s, secs)) break :plain;
            sleepWindow(sleeper, io, secs * std.time.ns_per_s, cancel);
            if (cancelledFlag(cancel)) return error.Cancelled;
            if (declared != null) waited_s +|= secs;
        }
        const resp = post.postJson(a, url, body, a) catch |e| {
            last_err = e;
            switch (e) {
                error.HttpError => {
                    if (post.lastStatus()) |st| {
                        declared = if (st == 429 or st >= 500) post.lastRetryAfter() else null;
                        // other 4xx: the same answer every time
                        if (!isRetryable(e, st)) break :plain;
                    } else {
                        declared = null;
                    }
                },
                else => declared = null,
            }
            continue :plain;
        };
        const parsed = std.json.parseFromSlice(std.json.Value, a, resp, .{}) catch return error.BadShape;
        defer parsed.deinit();
        const choices = switch (parsed.value) {
            .object => |o| o.get("choices") orelse return error.BadShape,
            else => return error.BadShape,
        };
        if (choices != .array or choices.array.items.len == 0) return error.BadShape;
        const first = choices.array.items[0];
        if (first != .object) return error.BadShape;
        const m = first.object.get("message") orelse return error.BadShape;
        return wire.ChatMessage.fromJson(a, m) catch error.BadShape;
    }
    return last_err orelse error.Transport;
}

// GAP: the wire carries one turn the stored session does not. Normally kabli
// sends exactly what it stores. Here it does not: when a `user` message lands
// directly after a `tool` result, a synthetic `assistant` turn is spliced in
// on the wire only. WHAT: `writeMessagesArray` emits that bridge before such a
// `user`; the stored `sess.messages` and the rollout keep the canonical list.
// WHY: some OpenAI-compatible hosts reject `user`-after-`tool` outright — the
// SGLang chat-completions validator (a DeepSeek-V4-template server) 400s the
// whole request because its message model validates a `user` message against a
// role enum that omits `user`. kabli injects mid-run user notes (continue,
// no-progress, report reminders) right after tool results, so the shape is
// common, not rare. Bridging with a short assistant turn is what the mature
// agents do (pi, opencode) and is harmless to every host, so it is
// unconditional — no flag, no host table. The divergence is recorded: the run
// logs a `wire_bridge` event and prints a verbose note, so a reader of the log
// learns the wire had extra turns. The failed request is also dumped beside the
// session (`wire-fail-*.json`) when a 4xx/5xx stops the run.
const user_bridge = "Processed the tool results.";

fn needsUserBridge(msgs: []const wire.ChatMessage, i: usize) bool {
    if (i == 0) return false;
    if (!std.mem.eql(u8, msgs[i].role, "user")) return false;
    return std.mem.eql(u8, msgs[i - 1].role, "tool");
}

/// write the messages array, inserting the bridge where needed; reports how
/// many bridge turns were added so the caller can record the wire/stored split.
/// Content is sanitized to valid UTF-8 first: a non-UTF-8 `[]u8` would make
/// `std.json.Stringify` emit it as an integer array (see wire.sanitizeUtf8).
fn writeMessagesArray(a: Allocator, s: *std.json.Stringify, msgs: []const wire.ChatMessage, bridges_out: *usize) (Allocator.Error || std.json.Stringify.Error)!void {
    try s.beginArray();
    bridges_out.* = 0;
    for (msgs, 0..) |m, i| {
        if (needsUserBridge(msgs, i)) {
            const bridge = wire.ChatMessage{ .role = "assistant", .content = user_bridge };
            try s.write(&bridge);
            bridges_out.* += 1;
        }
        if (m.content) |c| {
            const clean = try wire.sanitizeUtf8(a, c);
            var mc = m;
            mc.content = clean;
            try s.write(&mc);
        } else {
            try s.write(&m);
        }
    }
    try s.endArray();
}

fn messagesJson(a: Allocator, msgs: []const wire.ChatMessage) (Allocator.Error || std.json.Stringify.Error)![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    var aw: std.Io.Writer.Allocating = .fromArrayList(a, &buf);
    var s = std.json.Stringify{ .writer = &aw.writer };
    var bridges: usize = 0;
    try writeMessagesArray(a, &s, msgs, &bridges);
    try aw.writer.flush();
    return aw.written();
}

test "invalid utf8 content ships as a json string, never an integer array" {
    // red state: std.json.Stringify wrote a non-UTF-8 []u8 as [1,2,...]; a
    // strict server (NVIDIA) rejected the whole request. Content is sanitized
    // to valid UTF-8 first, so it stays a JSON string with U+FFFD in place of
    // the bad bytes.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bad = "ok\xff\xfebad"; // two invalid bytes
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user(bad)};
    const json = try messagesJson(a, &msgs);
    // must be a string value, not an array of numbers
    try std.testing.expect(std.mem.indexOf(u8, json, "\"content\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"content\":[") == null);
    // re-parses as valid JSON with a string content
    const parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
    const c = parsed.value.array.items[0].object.get("content").?.string;
    try std.testing.expect(std.unicode.utf8ValidateSlice(c));
    try std.testing.expect(std.mem.indexOf(u8, c, "ok") != null and std.mem.indexOf(u8, c, "bad") != null);
}

test "sanitizeUtf8 leaves valid strings untouched and replaces bad bytes" {
    const a = std.testing.allocator;
    const good = "plain ascii";
    try std.testing.expect((try wire.sanitizeUtf8(a, good)).ptr == good.ptr);
    const bad = [_]u8{ 'a', 0xff, 'b' };
    const out = try wire.sanitizeUtf8(a, &bad);
    defer a.free(out);
    try std.testing.expect(std.unicode.utf8ValidateSlice(out));
    try std.testing.expect(std.mem.indexOf(u8, out, "\u{FFFD}") != null);
}

test "messagesJson bridges a user message that lands right after a tool result" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const msgs = [_]wire.ChatMessage{
        wire.ChatMessage.user("go"),
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c1", "out"),
        wire.ChatMessage.user("keep going"),
    };
    const json = try messagesJson(a, &msgs);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"Processed the tool results.\"") != null);
    // the bridge must sit between the tool result and the user message
    const t = std.mem.indexOf(u8, json, "\"tool\"").?;
    const b = std.mem.indexOf(u8, json, "\"Processed the tool results.\"").?;
    const u = std.mem.lastIndexOf(u8, json, "\"user\"").?;
    try std.testing.expect(t < b and b < u);
}

test "messagesJson inserts exactly one bridge across consecutive tool results" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const msgs = [_]wire.ChatMessage{
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c1", "a"),
        wire.ChatMessage.toolResult("c2", "b"),
        wire.ChatMessage.user("continue"),
    };
    const json = try messagesJson(a, &msgs);
    var count: usize = 0;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, json, pos, "Processed the tool results.")) |j| {
        count += 1;
        pos = j + 1;
    }
    try std.testing.expectEqual(@as(usize, 1), count);
}

test "messagesJson leaves transcripts without a tool-before-user order unchanged" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // no tool->user adjacency: user, assistant, user, tool (nothing after)
    const msgs = [_]wire.ChatMessage{
        wire.ChatMessage.system("sys"),
        wire.ChatMessage.user("first"),
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c1", "out"),
    };
    const json = try messagesJson(a, &msgs);
    try std.testing.expect(std.mem.indexOf(u8, json, "Processed the tool results.") == null);
}

// chat orchestration tests ----

const FakeChunk = struct {
    data: []const u8,
    given: bool = false,
    fn nextFn(ptr: *anyopaque, buf: *std.ArrayList(u8), a: Allocator) (Allocator.Error || ClientError)!bool {
        const self: *FakeChunk = @ptrCast(@alignCast(ptr));
        if (self.given) return false;
        self.given = true;
        try buf.appendSlice(a, self.data);
        return true;
    }
};

const FakePost = struct {
    body: []const u8,
    calls: usize = 0,
    fail_first: usize = 0,
    fn streamPostFn(ptr: *anyopaque, _a: Allocator, _: []const u8, _: []const u8, arena: Allocator) StreamPostError!ChunkStream {
        const self: *FakePost = @ptrCast(@alignCast(ptr));
        if (self.calls < self.fail_first) {
            self.calls += 1;
            return error.Transport;
        }
        self.calls += 1;
        const fc = try arena.create(FakeChunk);
        fc.* = .{ .data = self.body };
        _ = _a;
        return .{ .ptr = fc, .nextFn = FakeChunk.nextFn };
    }
    fn postJsonFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, _: Allocator) StreamPostError![]const u8 {
        _ = ptr;
        return "{}";
    }
    fn iface(self: *FakePost) StreamPost {
        return .{ .ptr = self, .streamPostFn = streamPostFn, .postJsonFn = postJsonFn };
    }
};

test "HttpClientPost.init seeds the clock and loads the system roots" {
    // Connection.Tls.create asserts client.now non-null
    // [src: http/Client.zig], but seeding.now alone SKIPS std's lazy
    // bundle rescan (the `if (client.now != null) break:tls` branch), so
    // the first HTTPS handshake verifies against an EMPTY bundle — the
    // live endpoint panicked, then failed TlsInitializationFailed. init
    // must do both halves; the system-root count is environment-backed
    // (macOS host 169 certs, linux scaffold image 237 [ran]).
    const a = std.testing.allocator;
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var hp = HttpClientPost.init(a, io, "k", config.Tuning{});
    defer hp.deinit();
    try std.testing.expect(hp.client.now != null);
    try std.testing.expect(hp.client.ca_bundle.bytes.items.len > 0);
}

test "loadExtraCa appends one cert and leaves the bundle unchanged on a bad path" {
    // SSL_CERT_FILE / CURL_CA_BUNDLE add a root ON TOP of the system bundle
    // (std's rescan reads no env var [src: crypto/Certificate/Bundle.zig],
    // so a private/Caddy CA needs no sudo keychain import). The extra file is
    // additive: system roots stay, one cert appends, a bad path is a loud
    // warning that leaves the bundle as it was (never a failed run).
    const a = std.testing.allocator;
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    const now = Io.Clock.real.now(io);

    var b: std.crypto.Certificate.Bundle = .empty;
    defer b.deinit(a);
    b.rescan(a, io, now) catch {};
    const before = b.map.count();

    // a real PEM fixture (one self-signed CA) adds exactly one entry.
    // addCertsFromFilePathAbsolute needs an absolute path; the test CWD is
    // the build root (gotchas #4), so resolve the fixture there.
    const abs_fixture = try std.Io.Dir.cwd().realPathFileAlloc(io, "fixtures/test-extra-ca.pem", a);
    defer a.free(abs_fixture);
    HttpClientPost.loadExtraCa(a, io, now, &b, abs_fixture);
    try std.testing.expectEqual(before + 1, b.map.count());

    // a missing absolute file warns and leaves the count untouched
    const abs_missing = try std.Io.Dir.cwd().realPathFileAlloc(io, ".", a);
    defer a.free(abs_missing);
    const miss = try std.fs.path.join(a, &.{ abs_missing, "definitely-not-here.pem" });
    defer a.free(miss);
    HttpClientPost.loadExtraCa(a, io, now, &b, miss);
    try std.testing.expectEqual(before + 1, b.map.count());

    // a relative path is refused (would panic in openFileAbsolute); no change
    HttpClientPost.loadExtraCa(a, io, now, &b, "fixtures/relative.pem");
    try std.testing.expectEqual(before + 1, b.map.count());

    // empty path is a no-op
    HttpClientPost.loadExtraCa(a, io, now, &b, "");
    try std.testing.expectEqual(before + 1, b.map.count());
}

test "extraCaPathFromEnv prefers SSL_CERT_FILE then CURL_CA_BUNDLE, trims, rejects empty" {
    // Pure resolution over a fake env map (no setenv — gotchas #13).
    const env = struct {
        fn get(_: ?*anyopaque, k: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, k, "SSL_CERT_FILE")) return "  /a/ca.pem \n";
            if (std.mem.eql(u8, k, "CURL_CA_BUNDLE")) return "/b/ca.pem";
            return null;
        }
    }.get;
    var buf: [512]u8 = undefined;
    const p = HttpClientPost.extraCaPathFromEnv(&buf, env, null).?;
    try std.testing.expectEqualStrings("/a/ca.pem", p); // trimmed, SSL_CERT_FILE wins

    const only_curl = struct {
        fn get(_: ?*anyopaque, k: []const u8) ?[]const u8 {
            return if (std.mem.eql(u8, k, "CURL_CA_BUNDLE")) "/b/ca.pem" else null;
        }
    }.get;
    try std.testing.expectEqualStrings("/b/ca.pem", HttpClientPost.extraCaPathFromEnv(&buf, only_curl, null).?);

    const empty = struct {
        fn get(_: ?*anyopaque, k: []const u8) ?[]const u8 {
            return if (std.mem.eql(u8, k, "SSL_CERT_FILE")) "   " else null;
        }
    }.get;
    try std.testing.expect(HttpClientPost.extraCaPathFromEnv(&buf, empty, null) == null); // blank = unset
}

test "the bridged wire has no user message directly after a tool result" {
    // the property a strict host checks, asserted on the serialized output:
    // walk the produced array and confirm no role user follows a role tool.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = config.Config{};
    const msgs = [_]wire.ChatMessage{
        wire.ChatMessage.system("s"),
        wire.ChatMessage.user("go"),
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c1", "a"),
        wire.ChatMessage.toolResult("c2", "b"),
        wire.ChatMessage.user("note one"), // bridged
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c3", "c"),
        wire.ChatMessage.user("note two"), // bridged
        wire.ChatMessage.assistant("done", null),
    };
    var bc: usize = 0;
    const body = try requestBody(a, &cfg, "m", &msgs, null, 8192, .off, &bc);
    try std.testing.expectEqual(@as(usize, 2), bc);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, body, .{});
    const arr = parsed.value.object.get("messages").?.array;
    var i: usize = 1;
    while (i < arr.items.len) : (i += 1) {
        const cur = arr.items[i].object.get("role").?.string;
        const prev = arr.items[i - 1].object.get("role").?.string;
        try std.testing.expect(!(std.mem.eql(u8, cur, "user") and std.mem.eql(u8, prev, "tool")));
    }
}

test "request_body reports the bridge count and inserts the bridge" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = config.Config{};
    const msgs = [_]wire.ChatMessage{
        wire.ChatMessage.user("go"),
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c1", "out"),
        wire.ChatMessage.user("keep going"),
        wire.ChatMessage.assistant(null, null),
        wire.ChatMessage.toolResult("c2", "out2"),
        wire.ChatMessage.toolResult("c3", "out3"),
        wire.ChatMessage.user("again"),
    };
    var bc: usize = 0;
    const body = try requestBody(a, &cfg, "m", &msgs, null, 8192, .off, &bc);
    try std.testing.expectEqual(@as(usize, 2), bc);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"Processed the tool results.\"") != null);
    // without the out-param the count is simply not reported
    _ = try requestBody(a, &cfg, "m", &msgs, null, 8192, .off, null);
}

test "request_body default shape: stream, include_usage, no tools key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = config.Config{};
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("go")};
    const body = try requestBody(a, &cfg, "m", &msgs, null, 8192, .off, null);
    try std.testing.expectEqualStrings(
        \\{"model":"m","messages":[{"role":"user","content":"go"}],"stream":true,"temperature":0,"max_tokens":8192,"stream_options":{"include_usage":true}}
    , body);
}

test "request_body: empty tools array omits tools and tool_choice; non-empty adds both" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = config.Config{};
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("go")};
    const empty = try std.json.parseFromSlice(std.json.Value, a, "[]", .{});
    const body0 = try requestBody(a, &cfg, "m", &msgs, empty.value, 8192, .off, null);
    try std.testing.expect(std.mem.indexOf(u8, body0, "\"tools\"") == null);
    const one = try std.json.parseFromSlice(std.json.Value, a, "[{\"type\":\"function\"}]", .{});
    const body1 = try requestBody(a, &cfg, "m", &msgs, one.value, 8192, .off, null);
    try std.testing.expect(std.mem.indexOf(u8, body1, "\"tools\":[{\"type\":\"function\"}]") != null);
    try std.testing.expect(std.mem.indexOf(u8, body1, "\"tool_choice\":\"auto\"") != null);
}

test "request_body: extra_body merges last, keys verbatim" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    cfg.extra_body = (try std.json.parseFromSlice(std.json.Value, a, "{\"chat_template_kwargs\":{\"enable_thinking\":false}}", .{})).value;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("go")};
    const body = try requestBody(a, &cfg, "m", &msgs, null, 8192, .off, null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"chat_template_kwargs\":{\"enable_thinking\":false}") != null);
    try std.testing.expect(std.mem.lastIndexOf(u8, body, "\"chat_template_kwargs\"").? > std.mem.indexOf(u8, body, "\"max_tokens\"").?);
}

test "m11: penalties emit only when set, between the fixed keys and extra_body" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = config.Config{};
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("go")};
    // off (the strike-free shape): no penalty key anywhere — the default
    // body keeps its byte shape and its prefix-cache key
    const off = try requestBody(a, &cfg, "m", &msgs, null, 8192, .off, null);
    try std.testing.expect(std.mem.indexOf(u8, off, "penalty") == null);
    // the strike retry: repetition 1.1 and frequency 0.3 ride; presence
    // unset stays absent; extra_body still merges last
    cfg.extra_body = (try std.json.parseFromSlice(std.json.Value, a, "{\"top_k\":40}", .{})).value;
    const body = try requestBody(a, &cfg, "m", &msgs, null, 8192, .{ .repetition_milli = 1100, .frequency_milli = 300 }, null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"repetition_penalty\":1.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"frequency_penalty\":0.3") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"presence_penalty\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"repetition_penalty\"").? < std.mem.indexOf(u8, body, "\"top_k\"").?);
}

test "chat_stream: canned SSE replays through the real parser; retries see failures" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var cfg = config.Config{};
    cfg.tuning.chat_retries = 3;
    const frames =
        \\data: {"choices":[{"delta":{"content":"Hel"}}]}
        \\data: {"choices":[{"delta":{"content":"lo"},"finish_reason":"stop"}]}
        \\data: [DONE]
    ;
    var fp = FakePost{ .body = frames, .fail_first = 1 }; // first attempt transport-fails
    var acc: std.ArrayList(u8) = .empty;
    defer acc.deinit(std.testing.allocator);
    const sink = Sink{ .ptr = &acc, .f = struct {
        fn f(p: ?*const anyopaque, s: []const u8) void {
            const l: *std.ArrayList(u8) = @ptrCast(@alignCast(@constCast(p)));
            l.appendSlice(std.testing.allocator, s) catch {};
        }
    }.f };
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    const res = try chatStream(a, io, &cfg, fp.iface(), "m", "http://h:1/v1", &msgs, null, 128, null, sink, .{}, .{}, null, &held, null, .off, no_sleep, null);
    try std.testing.expectEqual(@as(usize, 2), fp.calls);
    try std.testing.expectEqualStrings("Hello", res.msg.content.?);
}

// declared-window retry tests (the rate-limit fix) ----

test "retry_wait_s honours the window between floor and cap" {
    try std.testing.expectEqual(@as(u64, 9), retryWaitS(9, 2, 120));
    try std.testing.expectEqual(@as(u64, 5), retryWaitS(1, 9, 120)); // floor
    try std.testing.expectEqual(@as(u64, 5), retryWaitS(0, 9, 120));
    try std.testing.expectEqual(@as(u64, 120), retryWaitS(300, 2, 120)); // cap
    try std.testing.expectEqual(@as(u64, 5), retryWaitS(30, 2, 3)); // cap under floor
    try std.testing.expectEqual(@as(u64, 5), retryWaitS(null, 4, 120)); // schedule floored
    try std.testing.expectEqual(@as(u64, 9), retryWaitS(null, 9, 120));
    try std.testing.expectEqual(@as(u64, 120), retryWaitS(null, 200, 120)); // schedule capped
}

test "parse_retry_after reads whole seconds only" {
    try std.testing.expectEqual(@as(?u64, 105), parseRetryAfter("105"));
    try std.testing.expectEqual(@as(?u64, 7), parseRetryAfter(" 7 "));
    try std.testing.expectEqual(@as(?u64, 0), parseRetryAfter("0"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("Wed, 21 Oct 2015 07:28:00 GMT"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("soon"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("-3"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter("1.5"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfter(null));
}

const OK_BODY =
    \\data: {"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}
    \\
    \\data: [DONE]
    \\
;

/// An endpoint that first rejects with a declared window, then answers.
/// The streaming path replays the canned SSE after the rejection; the plain
/// path answers with JSON. `retry_after` rides the iface the way the real
/// HttpError does — the window is a fact about the answer, not the test.
const WindowPost = struct {
    limit: usize,
    calls: usize = 0,
    retry_after: u64,
    body: []const u8 = OK_BODY,
    json_reply: []const u8 =
        \\{"choices":[{"message":{"role":"assistant","content":"sum"}}]}
    ,
    postJson400: bool = false,
    /// F25: when set, the STREAM path scripts this status instead of 429
    stream_err_status: u16 = 0,
    http_err: ?HttpError = null,
    fn streamPostFn(ptr: *anyopaque, _: Allocator, _: []const u8, _: []const u8, arena: Allocator) StreamPostError!ChunkStream {
        const self: *WindowPost = @ptrCast(@alignCast(ptr));
        if (self.calls < self.limit) {
            self.calls += 1;
            if (self.stream_err_status != 0) {
                self.http_err = .{ .status = self.stream_err_status, .body = "scripted", .retry_after = null };
            } else {
                self.http_err = .{ .status = 429, .body = "scripted", .retry_after = self.retry_after };
            }
            return error.HttpError;
        }
        self.calls += 1;
        const fc = try arena.create(FakeChunk);
        fc.* = .{ .data = self.body };
        return .{ .ptr = fc, .nextFn = FakeChunk.nextFn };
    }
    fn postJsonFn(ptr: *anyopaque, a: Allocator, _: []const u8, _: []const u8, _: Allocator) StreamPostError![]const u8 {
        const self: *WindowPost = @ptrCast(@alignCast(ptr));
        if (self.calls < self.limit) {
            self.calls += 1;
            if (self.postJson400) {
                self.http_err = .{ .status = 400, .body = "scripted", .retry_after = null };
            } else {
                self.http_err = .{ .status = 429, .body = "scripted", .retry_after = self.retry_after };
            }
            return error.HttpError;
        }
        self.calls += 1;
        return a.dupe(u8, self.json_reply);
    }
    fn lastStatusFn(ptr: *anyopaque) u16 {
        const self: *WindowPost = @ptrCast(@alignCast(ptr));
        return if (self.http_err) |h| h.status else 0;
    }
    fn lastRetryAfterFn(ptr: *anyopaque) u64 {
        const self: *WindowPost = @ptrCast(@alignCast(ptr));
        return if (self.http_err) |h| (h.retry_after orelse 0) else 0;
    }
    fn iface(self: *WindowPost) StreamPost {
        return .{
            .ptr = self,
            .streamPostFn = streamPostFn,
            .postJsonFn = postJsonFn,
            .lastStatusFn = lastStatusFn,
            .lastRetryAfterFn = lastRetryAfterFn,
        };
    }
};

test "chat_stream sleeps a declared window and the notice says whose it is" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 1, .retry_after = 1 };
    var cfg = config.Config{};
    cfg.tuning.retry_backoff_s = 4; // an unanswered retry would wait 4 s
    var aside: std.ArrayList(u8) = .empty;
    const sink = Sink{ .ptr = &aside, .f = struct {
        fn f(p: ?*const anyopaque, s: []const u8) void {
            const l: *std.ArrayList(u8) = @ptrCast(@alignCast(@constCast(p)));
            l.appendSlice(std.testing.allocator, s) catch {};
        }
    }.f };
    const think = Sink{ .ptr = &aside, .f = sink.f };
    const note = Sink{ .ptr = &aside, .f = sink.f };
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    var clock = TestClock{};
    const res = try chatStream(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, 10, null, sink, think, note, null, &held, null, .off, clock.sleeper(), null);
    defer aside.deinit(std.testing.allocator); // notices: Allocator.print used the arena; the sink used testing
    try std.testing.expectEqualStrings("hi", res.msg.content.?);
    try std.testing.expectEqual(@as(usize, 2), wp.calls);
    // the declared 1 s window sleeps at the 5 s floor: exactly one wait of
    // 5 s, asked of the injected sleeper. The wall clock is NOT measured —
    // sleeping real seconds and reading a `.awake` clock made these tests
    // CI-flaky (timer vs clock drift on loaded runners); virtual time is
    // exact, and the floor case is asserted at the retryWaitS site anyway.
    try std.testing.expectEqual(@as(usize, 1), clock.sleeps);
    try std.testing.expectEqual(@as(u64, 5_000), clock.total_ms());
    try std.testing.expect(std.mem.indexOf(u8, aside.items, "[retry 1 after server said: waiting 5s]") != null);
}

test "chat_plain rides out a rate limit — the fold survives a 429" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 2, .retry_after = 5 }; // serve on the 3rd POST
    var cfg = config.Config{};
    cfg.tuning.retry_backoff_s = 1; // pre-fix path would have aborted before this
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    const m = try chatPlain(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, no_sleep);
    try std.testing.expectEqual(@as(usize, 3), wp.calls);
    try std.testing.expectEqualStrings("sum", m.content.?);
}

test "chat_plain gives up visibly when the budget runs out" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 99, .retry_after = 0 };
    var cfg = config.Config{};
    cfg.tuning.chat_retries = 2;
    cfg.tuning.retry_backoff_s = 1;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    const r = chatPlain(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, no_sleep);
    try std.testing.expectError(error.HttpError, r);
    try std.testing.expectEqual(@as(usize, 2), wp.calls);
}

test "budgetAllows: zero never stops, any wait fits, a spent budget stops" {
    try std.testing.expect(budgetAllows(0, 1_000, 10));
    try std.testing.expect(budgetAllows(30, 0, 30));
    try std.testing.expect(budgetAllows(30, 25, 5));
    try std.testing.expect(!budgetAllows(30, 20, 20));
    try std.testing.expect(!budgetAllows(30, 0, 31));
}

test "a window inside the budget is slept as declared" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 1, .retry_after = 9 };
    var cfg = config.Config{};
    cfg.tuning.chat_retry_budget_s = 30;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    var clock = TestClock{};
    const res = try chatStream(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, 10, null, nullSink(), nullSink(), nullSink(), null, &held, null, .off, clock.sleeper(), null);
    try std.testing.expectEqualStrings("hi", res.msg.content.?);
    // the declared 9 s window (between the 5 s floor and the cap, inside the
    // 30 s budget) is slept exactly as stated. The pre-rewrite fixture asked
    // for 4 s — floored up to 5 by retryWaitS, so the old test only ever
    // re-checked the floor case under a "slept as declared" name.
    try std.testing.expectEqual(@as(usize, 1), clock.sleeps);
    try std.testing.expectEqual(@as(u64, 9_000), clock.total_ms());
}

test "the budget stops a call before its attempts are exhausted" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 99, .retry_after = 20 };
    var cfg = config.Config{};
    cfg.tuning.chat_retry_budget_s = 30;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    var clock = TestClock{};
    const r = chatStream(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, 10, null, nullSink(), nullSink(), nullSink(), null, &held, null, .off, clock.sleeper(), null);
    try std.testing.expectError(error.HttpError, r);
    // exactly one 20 s window slept: the second (40 > 30) must never start
    try std.testing.expectEqual(@as(usize, 1), clock.sleeps);
    try std.testing.expectEqual(@as(u64, 20_000), clock.total_ms());
    try std.testing.expectEqual(@as(usize, 2), wp.calls);
}

test "the plain call stops at its budget too" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 99, .retry_after = 20 };
    var cfg = config.Config{};
    cfg.tuning.chat_retry_budget_s = 30;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var clock = TestClock{};
    const r = chatPlain(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, clock.sleeper());
    try std.testing.expectError(error.HttpError, r);
    // one 20 s window; the next (40 > 30) is never asked of the sleeper
    try std.testing.expectEqual(@as(usize, 1), clock.sleeps);
    try std.testing.expectEqual(@as(u64, 20_000), clock.total_ms());
    try std.testing.expectEqual(@as(usize, 2), wp.calls);
}

test "the retry/stall notice reaches the operator (note) sink, not the answer sink" {
    // RED: the retry notice rode only the `think` sink, which exec maps to a
    // null sink for a no-reasoning model — an unattended run sat in a
    // stall/backoff with nothing on screen. It must reach the operator note
    // channel (stderr), and must NOT leak into the answer/token sink.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 1, .retry_after = 1 };
    var cfg = config.Config{};
    cfg.tuning.chat_retry_budget_s = 30;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    var answer_buf: std.ArrayList(u8) = .empty;
    var note_buf: std.ArrayList(u8) = .empty;
    const cap = struct {
        fn makeAnswer(p: ?*const anyopaque, s: []const u8) void {
            const b: *std.ArrayList(u8) = @ptrCast(@alignCast(@constCast(p)));
            b.appendSlice(std.heap.page_allocator, s) catch {};
        }
        fn makeNote(p: ?*const anyopaque, s: []const u8) void {
            const b: *std.ArrayList(u8) = @ptrCast(@alignCast(@constCast(p)));
            b.appendSlice(std.heap.page_allocator, s) catch {};
        }
    };
    const answer = Sink{ .ptr = &answer_buf, .f = cap.makeAnswer };
    const note = Sink{ .ptr = &note_buf, .f = cap.makeNote };
    defer answer_buf.deinit(std.heap.page_allocator);
    defer note_buf.deinit(std.heap.page_allocator);
    _ = try chatStream(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, 10, null, answer, nullSink(), note, null, &held, null, .off, no_sleep, null);
    // the retry notice is on the operator channel...
    try std.testing.expect(std.mem.indexOf(u8, note_buf.items, "[retry 1 after") != null);
    //...and never in the answer stream (stdout must stay the model's reply)
    try std.testing.expect(std.mem.indexOf(u8, answer_buf.items, "[retry") == null);
}

test "no budget by default paces purely on attempts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 99, .retry_after = 5 };
    var cfg = config.Config{}; // budget = 0
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    var clock = TestClock{};
    const r = chatStream(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, 10, null, nullSink(), nullSink(), nullSink(), null, &held, null, .off, clock.sleeper(), null);
    try std.testing.expectError(error.HttpError, r);
    // chat_retries = 3: exactly two 5 s windows honored, never a third
    try std.testing.expectEqual(@as(usize, 2), clock.sleeps);
    try std.testing.expectEqual(@as(u64, 10_000), clock.total_ms());
    try std.testing.expectEqual(@as(usize, 3), wp.calls);
}

test "chat_plain refuses to retry what will never change" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 99, .retry_after = 0 };
    wp.http_err = .{ .status = 400, .body = "x", .retry_after = null };
    // status comes from http_err only: make postJson answer 400 once
    wp.postJson400 = true;
    var cfg = config.Config{};
    cfg.tuning.chat_retries = 3;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    const r = chatPlain(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, no_sleep);
    try std.testing.expectError(error.HttpError, r);
    try std.testing.expectEqual(@as(usize, 1), wp.calls);
}

// real-socket timeout tests (/1527 equivalents) ----

/// Saturating u64→i64 millisecond cast for the slow-server mocks. The serve
/// loop runs on a detached thread; if it ever reads a stale/corrupt delay, a
/// plain @intCast traps ("integer does not fit") and ABRTs the whole test
/// process, misattributing the crash to whatever test was co-scheduled.
/// Clamping keeps a bad value a slow sleep, never a process abort.
fn sleepMs(v: u64) i64 {
    const cap: u64 = @intCast(std.math.maxInt(i64));
    return @intCast(if (v > cap) cap else v);
}

pub const SlowServer = struct {
    io: std.Io,
    server: Io.net.Server,
    drip_delay_ms: u64 = 0,
    body: []const u8 = "",
    silent_close_ms: u64 = 0,
    silent_head: bool = false,
    /// F28: 200 + Transfer-Encoding: chunked + ONE chunk payload, then
    /// silence forever (no close). The payload's framing residue sits in
    /// the kernel socket, so the next poll reads as "data ready" and the
    /// chunk-header pull inside the following fill blocks unbounded —
    /// exactly the live q2 freeze shape.
    chunked_silent: bool = false,
    /// 500 + Content-Length + a byte every drip_delay_ms, then the
    /// socket held open forever. The error-body drain's 400-byte cap
    /// bounds size, not time: fill(1) waits a drip per byte and then
    /// hangs on the held-open socket — the plain path's unbounded error
    /// drain shape.
    drip_error: bool = false,
    /// big_error: a 400 whose body is `big_error_body` bytes, sent whole.
    /// Proves the error-body capture keeps far more than the old 500-byte
    /// head (a strict chat-template host answers with a huge per-message dump).
    big_error_body: usize = 0,
    /// keepalive_drip: 200 + chunked SSE, then a `: keepalive\n\n` comment
    /// every `keepalive_ms` forever, never a `data:` event. The socket is
    /// readable each window (poll satisfied), so the byte-level stall probe
    /// never fires — the live shape that held an unattended run ~25 min on
    /// a real endpoint that keeps the connection warm but makes no progress.
    keepalive_drip: bool = false,
    keepalive_ms: u64 = 200,

    pub fn run(self: *SlowServer) void {
        const io = self.io;
        var stream = self.server.accept(io) catch return;
        defer stream.close(io);
        // drain the request head (bounded: the client sends it whole).
        // net.Stream.read is uninstantiable (Io/net.zig destructures a
        // named struct — a std bug); the Reader surface is the supported
        // shape.
        var rbuf: [4096]u8 = undefined;
        var r = stream.reader(io, &rbuf);
        _ = r.interface.fill(1) catch {};
        if (self.silent_head) {
            // accept + read the body, then never respond
            Io.sleep(io, Io.Duration.fromSeconds(30), .awake) catch {};
            return;
        }
        if (self.chunked_silent) {
            var wbuf: [512]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\n") catch return;
            const payload = "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n";
            const chunk = std.heap.page_allocator.print("{x}\r\n{s}\r\n", .{ payload.len, payload }) catch return;
            defer std.heap.page_allocator.free(chunk);
            w.interface.writeAll(chunk) catch return;
            w.interface.flush() catch return;
            Io.sleep(io, Io.Duration.fromSeconds(3600), .awake) catch {};
            return;
        }
        if (self.drip_error) {
            var wbuf: [512]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 40\r\nConnection: close\r\n\r\n") catch return;
            w.interface.flush() catch return;
            var i: usize = 0;
            while (i < 40) : (i += 1) {
                Io.sleep(io, Io.Duration.fromMilliseconds(sleepMs(self.drip_delay_ms)), .awake) catch {};
                w.interface.writeAll("x") catch return;
                w.interface.flush() catch return;
            }
            // body length reached but the socket held open: the reader
            // would wait for the next byte forever — the live shape
            Io.sleep(io, Io.Duration.fromSeconds(3600), .awake) catch {};
            return;
        }
        if (self.big_error_body > 0) {
            var wbuf: [512]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            const head = std.heap.page_allocator.print("HTTP/1.1 400 Bad Request\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{self.big_error_body}) catch return;
            defer std.heap.page_allocator.free(head);
            w.interface.writeAll(head) catch return;
            var left = self.big_error_body;
            while (left > 0) {
                const n = @min(left, 256);
                var chunk: [256]u8 = undefined;
                @memset(chunk[0..n], 'e');
                w.interface.writeAll(chunk[0..n]) catch return;
                left -= n;
            }
            w.interface.flush() catch return;
            return;
        }
        if (self.silent_close_ms > 0) {
            var wbuf: [512]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n") catch return;
            w.interface.flush() catch return;
            Io.sleep(io, Io.Duration.fromMilliseconds(sleepMs(self.silent_close_ms)), .awake) catch {};
            return; // close without body
        }
        if (self.keepalive_drip) {
            var wbuf: [512]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\n") catch return;
            w.interface.flush() catch return;
            const ka = ": keepalive\n\n";
            var i: usize = 0;
            while (i < 1000) : (i += 1) {
                Io.sleep(io, Io.Duration.fromMilliseconds(sleepMs(self.keepalive_ms)), .awake) catch {};
                const chunk = std.heap.page_allocator.print("{x}\r\n{s}\r\n", .{ ka.len, ka }) catch return;
                defer std.heap.page_allocator.free(chunk);
                w.interface.writeAll(chunk) catch return;
                w.interface.flush() catch return;
            }
            return;
        }
        const head = std.heap.page_allocator.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{self.body.len}) catch return;
        defer std.heap.page_allocator.free(head);
        var wbuf: [512]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        w.interface.writeAll(head) catch return;
        w.interface.flush() catch return;
        for (self.body) |b| {
            Io.sleep(io, Io.Duration.fromMilliseconds(sleepMs(self.drip_delay_ms)), .awake) catch {};
            w.interface.writeAll(&.{b}) catch return;
            w.interface.flush() catch return;
        }
    }
};

test "a huge error body is captured whole, not truncated to a head" {
    // a strict chat-template host answers a bad request with a per-message
    // validation dump far larger than the old 500-byte head. The operator
    // needs that whole text to see what the server rejected.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    const big: usize = 20000; // 40x the old 500-byte cap, well under the 1 MiB new cap
    var slow = SlowServer{ .io = std.testing.io, .server = server, .big_error_body = big };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer t.join();
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", .{});
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    try std.testing.expectError(error.HttpError, http.streamPost(a, url, "{}", a));
    const he = http.lastHttpError().?;
    try std.testing.expectEqual(@as(u16, 400), he.status);
    try std.testing.expectEqual(big, he.body.len);
}

test "a drip-feeding endpoint dies at the post timeout, not after it" {
    //.timeout(post_json_timeout_s) covers the WHOLE exchange:
    // a server that dribbles the body slower than the deadline is cut
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    try std.testing.expect(port != 0);
    var slow = SlowServer{
        .io = std.testing.io,
        .server = server,
        .drip_delay_ms = 300,
        .body = "abcdefgh", // 8 * 300ms = 2.4s of drip
    };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer t.join();
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", .{});
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const r = http.sendBytes(a, url, "{}", a, 1);
    try std.testing.expectError(error.Transport, r);
}

test "a silent endpoint dies at the stall timeout, not at the close" {
    // wraps stream.next in a stall timeout: headers arrive,
    // then nothing — the read is cut by the stall window, not by the
    // server's eventual close
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{
        .io = std.testing.io,
        .server = server,
        .silent_close_ms = 2500, // closes late; the stall must fire first
    };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer t.join();
    var tun = config.Tuning{};
    tun.stall_timeout_s = 1;
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    var stream = try http.streamPost(a, url, "{}", a);
    var sink_buf: std.ArrayList(u8) = .empty;
    const first = stream.next(&sink_buf, a); // one read: stalled, no data, no clean close
    try std.testing.expectError(error.Transport, first);
}

test "a server that never sends the head dies at the stall window" {
    // F19: the stall watchdog armed only after the response head existed,
    // so a server that accepts the POST and then goes silent blocked
    // receiveHead forever (hit live: a mid-run freeze outlasted
    // stall_timeout_s=120 with no retry, no error). The bound must cover
    // the head exchange too.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .silent_head = true };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    // RED state: the client thread blocks forever; the test fails on the
    // done-flag deadline (the blocked thread is reaped at process exit).
    // GREEN state: Transport arrives inside the window and the join below
    // completes.
    defer t.join();
    var tun = config.Tuning{};
    tun.stall_timeout_s = 1;
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const Holder = struct {
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), hp: *HttpClientPost, u: []const u8, al: Allocator) void {
            var stream = hp.streamPost(al, u, "{}", al) catch |e| {
                h.err = e;
                h.done.store(true, .monotonic);
                return;
            };
            var sink_buf: std.ArrayList(u8) = .empty;
            _ = stream.next(&sink_buf, al) catch |e| {
                h.err = e;
            };
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, http, url, a });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 5000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // must not outlive the window
    try std.testing.expectEqual(@as(?anyerror, error.Transport), h.err);
}

test "the run deadline clamps a silent head: post_timeout_s 600, deadline 1s" {
    // the run deadline (max_run_seconds, armed by chatStream via
    // setDeadline) must reach the CONNECT and the silent-head poll: a run
    // limit of 2 s must not overrun by post_timeout_s (600 s) or even by
    // stall_timeout_s (120 s). The head poll is sliced and clamped to the
    // exchange timeout, which streamPost clamps to the time left.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .silent_head = true };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer t.join();
    var tun = config.Tuning{};
    tun.stall_timeout_s = 120; // would hold the head 120 s: the clamp must win
    tun.post_timeout_s = 600;
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const now: i96 = Io.Clock.Timestamp.now(std.testing.io, .awake).raw.nanoseconds;
    http.active_deadline_ns = @intCast(now + 1 * std.time.ns_per_s);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const t0 = Io.Clock.Timestamp.now(std.testing.io, .awake);
    const r = http.streamPost(a, url, "{}", a);
    const elapsed_ms: i64 = @intCast(@divTrunc(t0.durationTo(Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds, std.time.ns_per_ms));
    try std.testing.expectError(error.Transport, r);
    try std.testing.expect(elapsed_ms < 5000); // ~1 s, not 120 s and not 600 s
}

test "the run deadline clamps a streaming read: silent body, deadline 1s" {
    // the body read itself: stall_timeout_s 120 would allow a 120 s silence;
    // with the run deadline armed the exchange timeout (clamped to the time
    // left) and the sliced body poll end the read at the deadline.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .silent_close_ms = 30_000 };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer t.join();
    var tun = config.Tuning{};
    tun.stall_timeout_s = 120;
    tun.post_timeout_s = 600;
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const now: i96 = Io.Clock.Timestamp.now(std.testing.io, .awake).raw.nanoseconds;
    http.active_deadline_ns = @intCast(now + 1 * std.time.ns_per_s);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const t0 = Io.Clock.Timestamp.now(std.testing.io, .awake);
    // streamPost returns the 200 head; the FIRST next() still needs data
    // (head arrives, then silence). The active_cancel path is not armed, so
    // the poll only notices the clamped total_s deadline.
    var stream = try http.streamPost(a, url, "{}", a);
    var sink_buf: std.ArrayList(u8) = .empty;
    const err = stream.next(&sink_buf, a);
    const elapsed_ms: i64 = @intCast(@divTrunc(t0.durationTo(Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds, std.time.ns_per_ms));
    try std.testing.expectError(error.Transport, err);
    try std.testing.expect(elapsed_ms < 5000);
}

test "a keepalive-dripping stream dies at the stall window, not the post deadline" {
    // red state: the stall probe keyed on raw socket readability, so a
    // server that sends `: keepalive` comments (never a data: event) kept
    // every window "readable" — the byte stall never fired and the read ran
    // until the whoLe-exchange deadline (post_timeout_s, 600s default),
    // which on a real endpoint held an unattended run ~25 min with no
    // progress. A comment is not progress: the stall window must count time
    // since the last real SSE payload, not since the last byte.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .keepalive_drip = true, .keepalive_ms = 100 };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer t.join();
    var tun = config.Tuning{};
    tun.stall_timeout_s = 1; // 1s stall window
    tun.post_timeout_s = 30; // 30s deadline: if the bug is live the test waits ~30s
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    var stream = try http.streamPost(a, url, "{}", a);
    var sink_buf: std.ArrayList(u8) = .empty;
    var saw_transport = false;
    var waited_ms: u64 = 0;
    while (waited_ms < 6000) : (waited_ms += 100) {
        const more = stream.next(&sink_buf, a) catch |e| {
            try std.testing.expectEqual(@as(anyerror, error.Transport), e);
            saw_transport = true;
            break;
        };
        if (!more) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
    stream.close();
    // must trip the ~1s stall, never live to the 30s deadline
    try std.testing.expect(saw_transport);
    try std.testing.expect(waited_ms < 6000);
}

test "a silent endpoint kills post_json at the declared window" {
    // sendBytes' head exchange had no bound — boundedConnect bounded
    // only the connect, so a server that accepted the POST and never sent
    // a head blocked receiveHead forever (the F19 shape, unfixed on the
    // plain path). The poll kills a silent head where the platform's poll
    // is honest; on darwin it passes spuriously (idle loopback sockets
    // report POLLIN|POLLOUT with no data pending — raw-probe verified),
    // so the honest cut here is the RCVTIMEO backstop: the recv inside
    // receiveHead returns EAGAIN at the window, and the io wrapper maps
    // that to Transport in ReleaseSafe but panics in Debug (the same GAP
    // the F28 bound documents), so this test asserts where it is honest.
    if (comptime @import("builtin").optimize == .debug) return; // ReleaseSafe-honest bound
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .silent_head = true };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    // the mock sleeps 30s past its read; detached so the test does not
    // wait out the silence — the CLIENT thread's outcome is the assert
    t.detach();
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", .{});
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const Holder = struct {
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), hp: *HttpClientPost, u: []const u8, al: Allocator) void {
            _ = hp.sendBytes(al, u, "{}", al, 1) catch |e| {
                h.err = e;
            };
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, http, url, a });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 5000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // must not outlive the window
    try std.testing.expectEqual(@as(?anyerror, error.Transport), h.err);
}

test "an OOM at the final slice never re-deinits the request (round-7)" {
    // r7 q2: the round-4 fix (req.connection = null) guarded only the
    // pool-release half of the armed errdefer's second deinit — std's
    // Request.deinit reads r.client.io BEFORE the connection guard and
    // ends r.* = undefined [std: http/Client.zig], so the second
    // entry dereferenced undefined memory (a 0xaa-pointer crash in
    // Debug). The trigger is a SIZE, not an index: the final
    // toOwnedSlice is the only allocation of exactly the body length
    // (the drain's growth allocations round up, and FailingAllocator's
    // non-atomic counters race with the connect worker's allocations —
    // an index sweep fired at the wrong site and hung the mock). The
    // armed errdefer must stay disarmed there. Red state: this run died
    // the test runner. page_allocator backs the wrapper: the OOM path
    // leaks the duped body by contract (arena-absorbed in production),
    // so the leak-checking testing.allocator would flag the bug's own
    // shape.
    const io = std.testing.io;
    const body_len = 61001;
    const body = try std.testing.allocator.alloc(u8, body_len);
    defer std.testing.allocator.free(body);
    @memset(body, 'x');
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(io, .{});
    defer server.deinit(io);
    const port = server.socket.address.ip4.port;
    const url = try std.testing.allocator.print("http://127.0.0.1:{d}/v1/x", .{port});
    defer std.testing.allocator.free(url);

    const SizeFail = struct {
        backing: Allocator,
        trigger: usize,
        const Self = @This();
        fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (len == self.trigger) return null;
            return self.backing.rawAlloc(len, a, ra);
        }
        fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(m, a, new_len, ra);
        }
        fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (new_len == self.trigger) return null;
            return self.backing.rawRemap(m, a, new_len, ra);
        }
        fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(m, a, ra);
        }
        fn allocator(self: *Self) Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };
    var sf = SizeFail{ .backing = std.heap.page_allocator, .trigger = body_len };

    var slow = SlowServer{ .io = io, .server = server, .body = body };
    const st = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    defer st.join();
    var http = HttpClientPost.init(sf.allocator(), io, "", .{});
    const r = http.sendBytes(sf.allocator(), url, "{}", sf.allocator(), 5);
    try std.testing.expectError(error.OutOfMemory, r);
}

test "a drip-feeding error body dies at the post_json window" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .drip_error = true, .drip_delay_ms = 300 };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    // the mock sleeps 3600s after its 40 bytes; detached for the same
    // reason as the chunked_silent mock
    t.detach();
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", .{});
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const Holder = struct {
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), hp: *HttpClientPost, u: []const u8, al: Allocator) void {
            _ = hp.sendBytes(al, u, "{}", al, 1) catch |e| {
                h.err = e;
            };
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, http, url, a });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 5000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // must not outlive the window
    try std.testing.expectEqual(@as(?anyerror, error.Transport), h.err);
}

test "a drip-feeding STREAMING error body dies at the post window (round-5)" {
    // round-5: the streaming path's non-2xx drain (500-byte cap) had the
    // byte cap but no total-deadline check — the plain path got the
    // check in the identical loop, the streaming twin did not. A drip
    // server held fill(1) ~500 × stall_window; overDeadline must cut it.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .drip_error = true, .drip_delay_ms = 300 };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    t.detach(); // the mock sleeps 3600s past its drip; detached like
    var tun = config.Tuning{};
    tun.post_timeout_s = 2; // the drip needs 12s; the window must cut it
    tun.stall_timeout_s = 60; // the per-recv backstop must NOT be the cut
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const Holder = struct {
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), hp: *HttpClientPost, u: []const u8, al: Allocator) void {
            var stream = hp.streamPost(al, u, "{}", al) catch |e| {
                h.err = e;
                h.done.store(true, .monotonic);
                return;
            };
            var sink_buf: std.ArrayList(u8) = .empty;
            _ = stream.next(&sink_buf, al) catch |e| {
                h.err = e;
            };
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, http, url, a });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 5000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // cut inside the window
    try std.testing.expectEqual(@as(?anyerror, error.Transport), h.err);
}

test "a server that stops reading the streaming write dies at the window (round-5)" {
    // round-5: send's streaming write had no SO_SNDTIMEO — a server
    // that accepts the POST and never drains the body fills the client's
    // TCP window and blocked sendBodyComplete forever (the plain path
    // armed SNDTIMEO since; the streaming path did not). A 1 MiB
    // body overflows loopback buffers; the window must cut the send.
    if (comptime @import("builtin").optimize == .debug) return; // ReleaseSafe-honest bound
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .silent_head = true };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    t.detach(); // sleeps 30s then closes; the CLIENT outcome is the assert
    var tun = config.Tuning{};
    tun.post_timeout_s = 1;
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const big = try a.alloc(u8, 1 << 20);
    @memset(big, 'x');
    const Holder = struct {
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), hp: *HttpClientPost, u: []const u8, b: []const u8, al: Allocator) void {
            _ = hp.streamPost(al, u, b, al) catch |e| {
                h.err = e;
            };
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, http, url, big, a });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 5000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // the send must not block past the window
    try std.testing.expectEqual(@as(?anyerror, error.Transport), h.err);
}

test "chat_stream does not retry what will never change" {
    // F25: chatStream's retry loop marked EVERY HttpError retryable —
    // `break:blk true` for any status — contradicting the documented
    // isRetryable doctrine ("other 4xx are the same answer every time").
    // Live shape: a 400 "maximum context length" answered the same on
    // every retry, so the ladder burned chat_retries × backoff and
    // surfaced an opaque HttpError with the status swallowed.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = std.Io.Threaded.init(a, .{});
    defer t.deinit();
    const io = t.io();
    var wp = WindowPost{ .limit = 99, .retry_after = 0 };
    wp.stream_err_status = 400;
    var cfg = config.Config{};
    cfg.tuning.chat_retries = 3;
    const msgs = [_]wire.ChatMessage{wire.ChatMessage.user("hi")};
    var held: std.ArrayList(u8) = .empty;
    defer held.deinit(a);
    const r = chatStream(a, io, &cfg, wp.iface(), "m", "http://h:1/v1", &msgs, null, 10, null, nullSink(), nullSink(), nullSink(), null, &held, null, .off, no_sleep, null);
    try std.testing.expectError(error.HttpError, r);
    try std.testing.expectEqual(@as(usize, 1), wp.calls); // RED: 3 today
}

test "a silent chunked stream dies at the stall window" {
    // F28: the stall poll reads the chunked framing residue as "data
    // ready" and skips the silence probe; the fill then blocks pulling
    // the NEXT chunk header from a dead socket. The bound that covers a
    // fill is the per-recv SO_RCVTIMEO — armed through the body reads.
    // The EAGAIN path maps to Transport in ReleaseSafe only (the
    // documented GAP: in Debug std turns the socket EAGAIN into a
    // programmer-bug panic), so this test asserts the bound where it is
    // honest.
    if (comptime @import("builtin").optimize == .debug) return; // ReleaseSafe-honest bound
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const addr = Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var server = try addr.listen(std.testing.io, .{});
    defer server.deinit(std.testing.io);
    const port = server.socket.address.ip4.port;
    var slow = SlowServer{ .io = std.testing.io, .server = server, .chunked_silent = true };
    const t = try std.Thread.spawn(.{}, SlowServer.run, .{&slow});
    // the mock sleeps 3600s after its one chunk; detached so the test does
    // not wait out the silence — the CLIENT thread's outcome is the assert
    t.detach();
    var tun = config.Tuning{};
    tun.stall_timeout_s = 1;
    const http = try a.create(HttpClientPost);
    http.* = HttpClientPost.init(a, std.testing.io, "", tun);
    const url = try a.print("http://127.0.0.1:{d}/v1/x", .{port});
    const Holder = struct {
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(h: *@This(), hp: *HttpClientPost, u: []const u8, al: Allocator) void {
            var stream = hp.streamPost(al, u, "{}", al) catch |e| {
                h.err = e;
                h.done.store(true, .monotonic);
                return;
            };
            var sink_buf: std.ArrayList(u8) = .empty;
            const first = stream.next(&sink_buf, al) catch |e| { // the head chunk
                h.err = e;
                h.done.store(true, .monotonic);
                return;
            };
            if (!first) {
                h.done.store(true, .monotonic);
                return;
            }
            _ = stream.next(&sink_buf, al) catch |e| { // the stalled one
                h.err = e;
            };
            h.done.store(true, .monotonic);
        }
    };
    var h = Holder{};
    const ct = try std.Thread.spawn(.{}, Holder.run, .{ &h, http, url, a });
    defer ct.join();
    var waited_ms: u64 = 0;
    while (waited_ms < 8000) : (waited_ms += 50) {
        if (h.done.load(.monotonic)) break;
        Io.sleep(std.testing.io, Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(h.done.load(.monotonic)); // must not outlive the window
    try std.testing.expectEqual(@as(?anyerror, error.Transport), h.err);
}
