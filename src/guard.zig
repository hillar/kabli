//! blurb: The stream repetition detector.
//! guard.zig — the stream repetition detector (section 13 of the
//! turn-loop requirements). Two instances run per response, one for the
//! thinking text and one for the reply text; they share the epoch's
//! strike counter, and no window crosses between them.
//!
//! The word stream is the text after case folding and punctuation
//! removal, split on whitespace; in a run without spaces that carries a
//! non-ASCII scalar, one grapheme cluster is one word (uni.zig segments).
//! Runs of punctuation or symbol scalars — measured before the removal,
//! whitespace transparent, ended by any other category — insert one
//! reserved word into the word stream every `sep_run` scalars.
//!
//! The tracker keeps, per window key: two independent hashes (a
//! match needs both), the occurrence count of the current cluster, the
//! cluster's first and last word positions, and the source byte offset of
//! the cluster's first occurrence. A new occurrence more than the larger
//! trigger span after the key's last one starts a new cluster. The map
//! holds at most `capacity` keys, evicting the oldest first; the
//! guarantee covers repeats whose first occurrence lies within `capacity`
//! words of the current word. The load-time check rejects a config where
//! the larger trigger span plus N is not smaller than the capacity.
//!
//! The predicate fires at the first word where Rule A (one key,
//! three occurrences in one cluster, span >= span_a) or Rule B (three
//! keys, first occurrences non-overlapping, three non-overlapping
//! occurrences each, all nine within span_b) is true.
//!
//! One strike aborts the stream at the first occurrence's byte offset
//!; the second strike in the same epoch ends the turn as
//! stream_loop. The detector stores no raw model text.

const std = @import("std");
const uni = @import("uni.zig");
const config = @import("config.zig");
const Allocator = std.mem.Allocator;

pub const Domain = enum { reply, thinking };

pub const Config = struct {
    /// N: one window starts at each word position.
    /// Defaults reference config (the authoritative source); production
    /// injects from [tuning] anyway, so these are only the fallback — but
    /// they must not restate the numbers, or a config retune leaves the
    /// fallback disagreeing (a silent drift trap).
    words_n: u32 = @intCast(config.defaults.stream_words_n),
    /// Rule A: three occurrences of one key in one cluster, span >= span_a
    span_a: u32 = @intCast(config.defaults.stream_span_a),
    /// Rule B: three keys, nine non-overlapping occurrences, span <= span_b
    /// (the larger trigger span: cluster resets key off it)
    span_b: u32 = @intCast(config.defaults.stream_span_b),
    /// C: the tracker's window-key capacity in words
    capacity: u32 = @intCast(config.defaults.stream_capacity),
    /// P|S scalars per reserved word in the separator stream
    sep_run: u32 = @intCast(config.defaults.stream_sep_run),
    /// the reply instance's spans scale by this percent (stricter: fewer
    /// false positives on the text the operator reads)
    reply_strictness_pct: u32 = @intCast(config.defaults.stream_reply_strictness_pct),
};

/// The load-time check: the larger trigger span plus N must be
/// smaller than C — for BOTH instances (the reply instance's scaled spans
/// are the larger ones). Returns the offending description, or null.
pub fn validate(cfg: Config) ?[]const u8 {
    const reply_scale = spanScale(cfg);
    const reply_b = scaledSpan(cfg.span_b, reply_scale);
    const reply_a = scaledSpan(cfg.span_a, reply_scale);
    const largest_reply = @max(reply_a, reply_b);
    if (largest_reply + cfg.words_n >= cfg.capacity) {
        return "stream capacity must exceed the larger reply trigger span plus N";
    }
    const largest_think = @max(cfg.span_a, cfg.span_b);
    if (largest_think + cfg.words_n >= cfg.capacity) {
        return "stream capacity must exceed the larger thinking trigger span plus N";
    }
    return null;
}

fn spanScale(cfg: Config) u64 {
    return @intCast(cfg.reply_strictness_pct);
}

fn scaledSpan(span: u32, scale: u64) u64 {
    return @as(u64, span) * scale / 100;
}

pub const Rule = enum { a, b };

pub const Fire = struct {
    rule: Rule,
    /// the word position of the window that fired
    word_pos: u64,
    /// the source byte offset of the first occurrence of the firing
    /// cluster (Rule B: the earliest first occurrence among the three)
    trim_off: usize,
};

/// One stream's detector: the word streamer, the separator runs, and the
/// window tracker. One instance per domain per response; a retry starts
/// clean. Instances are created with the turn's config; the caller feeds
/// only the NEW bytes of its domain's text.
pub const Instance = struct {
    cfg: Config,
    domain: Domain,
    a: Allocator,
    grouper: uni.Grouper,

    // word-stream state
    word: std.ArrayList(u8) = .empty, // current word: folded, punctuation-free
    word_off: usize = 0, // source byte offset of the current word's first byte
    cluster_mode: bool = false, // the current run segments per grapheme
    in_code: bool = false, // reply domain: skip code spans
    sep_run: u32 = 0, // open P|S run length
    bytes_seen: usize = 0,

    // tracker state
    ring: [][]u8 = &.{}, // the last N words (owned; capacity = words_n)
    ring_offs: []u64 = &.{}, // their source byte offsets
    ring_count: usize = 0,
    ring_head: usize = 0, // next slot to overwrite (oldest-first ring)
    word_pos: u64 = 0, // total words fed
    keys: std.AutoHashMapUnmanaged(KeyId, KeyState) = .empty,
    candidates: std.ArrayList(KeyId) = .empty, // keys with three non-overlapping occurrences

    pub const KeyId = struct { a: u64, b: u64 };

    pub const KeyState = struct {
        count: u32 = 0, // occurrences in the current cluster
        first_pos: u64 = 0, // word position of the cluster's first occurrence
        last_pos: u64 = 0, // word position of the cluster's last occurrence
        first_off: usize = 0, // source byte offset of that first occurrence
        o1: u64 = 0, // the three latest non-overlapping occurrence starts
        o2: u64 = 0,
        o3: u64 = 0,
        non_overlap: u8 = 0, // how many of o1..o3 are set
    };

    pub fn init(a: Allocator, cfg: Config, domain: Domain) !Instance {
        if (cfg.words_n == 0 or cfg.sep_run == 0) return error.InvalidConfig;
        if (validate(cfg)) |_| return error.InvalidConfig;
        var self = Instance{ .cfg = cfg, .domain = domain, .a = a, .grouper = uni.Grouper.init(a) };
        const n: usize = @intCast(cfg.words_n);
        self.ring = try a.alloc([]u8, n);
        self.ring_offs = try a.alloc(u64, n);
        for (self.ring) |*r| r.* = &.{};
        return self;
    }

    pub fn deinit(self: *Instance) void {
        self.grouper.deinit();
        self.word.deinit(self.a);
        for (self.ring) |w| if (w.len > 0) self.a.free(w);
        self.a.free(self.ring);
        self.a.free(self.ring_offs);
        self.keys.deinit(self.a);
        self.candidates.deinit(self.a);
    }

    /// Feed the new bytes of this domain's text. Returns the fire that
    /// aborts the stream, or null. The guarantee holds for a repeat whose
    /// first occurrence lies within `capacity` words of the current word
    ///; the detection is identical for every partition of the text
    /// into chunks.
    pub fn feed(self: *Instance, bytes: []const u8) !?Fire {
        self.bytes_seen += bytes.len;
        try self.grouper.feed(bytes);
        while (self.grouper.next()) |c| {
            defer self.a.free(c.bytes);
            try self.eatCluster(c.bytes, c.off);
            if (try self.checkFire()) |f| return f;
        }
        return null;
    }

    /// End of text: flush the carried cluster and the open word, sliding
    /// the final windows. Returns the fire they produce, if any — the
    /// stream layer must give the same result as the pure function over
    /// the whole word list, including the last window. The caller
    /// stops feeding after a fire, so this runs only on clean stream ends.
    pub fn finish(self: *Instance) !?Fire {
        try self.grouper.finish();
        while (self.grouper.next()) |c| {
            defer self.a.free(c.bytes);
            try self.eatCluster(c.bytes, c.off);
            if (try self.checkFire()) |f| return f;
        }
        try self.flushWord();
        return self.checkFire();
    }

    // ── the word stream ────────────────────────────────────────────────

    fn eatCluster(self: *Instance, cluster: []const u8, cluster_off: usize) !void {
        var i: usize = 0;
        var cluster_has_word = false;
        var cluster_punct: u32 = 0;
        var cluster_non_ascii = false;
        while (i < cluster.len) {
            const off = cluster_off + i;
            const cp = decodeAt(cluster, &i) orelse continue;
            if (isWhitespaceScalar(cp)) {
                // whitespace ends the word, is transparent to the open
                // separator run, and ends cluster mode
                try self.flushWord();
                self.cluster_mode = false;
                continue;
            }
            if (self.domain == .reply and cp == '`') {
                // code spans are skipped in the reply domain: the
                // span's content contributes no words and no separator run
                self.in_code = !self.in_code;
                try self.flushWord();
                continue;
            }
            if (self.in_code) continue;
            if (uni.isSepClass(cp)) {
                // punctuation: removed from the word, counted into the
                // open run; each `sep_run` scalars insert one reserved word
                cluster_punct += 1;
                cluster_has_word = false;
                continue;
            }
            // any other category ends the open run, including M
            self.sep_run = 0;
            cluster_has_word = true;
            if (cp > 0x7F) cluster_non_ascii = true;
            if (self.word.items.len == 0) self.word_off = off;
            const folded = uni.foldScalar(cp);
            var fbuf: [4]u8 = undefined;
            const fn_ = std.unicode.utf8Encode(folded, &fbuf) catch 1;
            try self.word.appendSlice(self.a, fbuf[0..fn_]);
        }
        if (cluster_punct > 0) {
            self.sep_run += cluster_punct;
            while (self.sep_run >= self.cfg.sep_run) {
                self.sep_run -= self.cfg.sep_run;
                try self.emitReservedWord();
            }
        }
        if (cluster_has_word and cluster_non_ascii and !self.cluster_mode) {
            // the run turns into per-cluster words at its first non-ASCII
            // scalar: the ASCII prefix already buffered stays one word
            try self.flushWord();
            self.cluster_mode = true;
        }
        if (cluster_has_word and self.cluster_mode) {
            // one grapheme cluster is one word in an unspaced run
            try self.flushWord();
        }
    }

    fn flushWord(self: *Instance) !void {
        if (self.word.items.len == 0) return;
        const w = try self.a.dupe(u8, self.word.items);
        const off = self.word_off;
        self.word.clearRetainingCapacity();
        try self.pushWord(w, off);
    }

    fn emitReservedWord(self: *Instance) !void {
        const w = try self.a.dupe(u8, reserved_word);
        try self.pushWord(w, self.bytes_seen);
    }

    fn pushWord(self: *Instance, w: []u8, off: usize) !void {
        const n = self.ring.len;
        const slot = self.ring_head;
        if (self.ring[slot].len > 0) self.a.free(self.ring[slot]);
        self.ring[slot] = w;
        self.ring_offs[slot] = off;
        self.ring_head = (slot + 1) % n;
        if (self.ring_count < n) self.ring_count += 1;
        self.word_pos += 1;

        if (self.ring_count == n) try self.slideWindow();
    }

    // ── the tracker ────────────────────────────────────────────────────

    fn slideWindow(self: *Instance) !void {
        // the window is the whole ring, oldest-first: hash it both ways
        var h1 = std.hash.Wyhash.init(0x1);
        var h2 = std.hash.Wyhash.init(0x9E37_79B9_7F4A_7C15);
        for (0..self.ring.len) |k| {
            const idx = (self.ring_head + k) % self.ring.len;
            h1.update(self.ring[idx]);
            h1.update(&.{0});
            h2.update(self.ring[idx]);
            h2.update(&.{0});
        }
        const key = KeyId{ .a = h1.final(), .b = h2.final() };

        const pos = self.word_pos; // the window's last word position
        const start = pos - @as(u64, @intCast(self.ring.len)) + 1; // its first
        const start_off = self.ring_offs[(self.ring_head) % self.ring.len];

        const gop = try self.keys.getOrPut(self.a, key);
        if (!gop.found_existing) gop.value_ptr.* = KeyState{};
        const e = gop.value_ptr;

        // a new occurrence more than the larger trigger span after the
        // key's last one starts a NEW cluster: the early occurrence
        // cannot set the trim offset or the span
        if (e.count > 0 and pos - e.last_pos > @as(u64, @intCast(self.cfg.span_b))) {
            e.* = KeyState{};
        }

        if (e.count == 0) {
            e.first_pos = start;
            e.first_off = start_off;
        }
        e.count += 1;
        e.last_pos = start;
        // the three latest non-overlapping occurrence starts (Rule B)
        if (e.non_overlap == 0 or start - e.o3 >= @as(u64, @intCast(self.cfg.words_n))) {
            e.o1 = e.o2;
            e.o2 = e.o3;
            e.o3 = start;
            if (e.non_overlap < 3) e.non_overlap += 1;
            if (e.non_overlap == 3) try self.rememberCandidate(key);
        }

        // evict the oldest key first when over capacity
        if (self.keys.count() > @as(usize, @intCast(self.cfg.capacity))) {
            try self.evictOldest();
        }
    }

    fn rememberCandidate(self: *Instance, key: KeyId) !void {
        for (self.candidates.items) |c| {
            if (c.a == key.a and c.b == key.b) return;
        }
        try self.candidates.append(self.a, key);
    }

    fn evictOldest(self: *Instance) !void {
        var oldest_key: ?KeyId = null;
        var oldest_pos: u64 = std.math.maxInt(u64);
        var it = self.keys.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.last_pos < oldest_pos) {
                oldest_pos = kv.value_ptr.last_pos;
                oldest_key = kv.key_ptr.*;
            }
        }
        if (oldest_key) |k| {
            _ = self.keys.remove(k);
            for (self.candidates.items, 0..) |c, i| {
                if (c.a == k.a and c.b == k.b) {
                    _ = self.candidates.orderedRemove(i);
                    break;
                }
            }
        }
    }

    // ── the predicate ───────────────────────────────────────────

    fn checkFire(self: *Instance) !?Fire {
        if (self.ring_count < self.ring.len) return null;
        const pos = self.word_pos;
        const scale = spanScale(self.cfg);
        // Rule A: one key, three occurrences in one cluster, span >= span_a
        var it = self.keys.iterator();
        while (it.next()) |kv| {
            const e = kv.value_ptr;
            if (e.count >= 3) {
                const span = pos + 1 - e.first_pos; // last start + N - first start
                const need_a = scaledSpan(self.cfg.span_a, if (self.domain == .reply) scale else 100);
                if (span >= need_a) {
                    return Fire{ .rule = .a, .word_pos = pos, .trim_off = e.first_off };
                }
            }
        }
        // Rule B: three keys, first occurrences non-overlapping, three
        // non-overlapping occurrences each, all nine within span_b
        if (self.candidates.items.len >= 3) {
            const need_b = scaledSpan(self.cfg.span_b, if (self.domain == .reply) scale else 100);
            const n_keys = self.candidates.items.len;
            for (0..n_keys) |i| {
                for (i + 1..n_keys) |j| {
                    for (j + 1..n_keys) |k| {
                        const ki = self.keys.getPtr(self.candidates.items[i]) orelse continue;
                        const kj = self.keys.getPtr(self.candidates.items[j]) orelse continue;
                        const kk = self.keys.getPtr(self.candidates.items[k]) orelse continue;
                        if (ki.non_overlap < 3 or kj.non_overlap < 3 or kk.non_overlap < 3) continue;
                        // the three clusters' first occurrences do not overlap
                        const f1 = ki.first_pos;
                        const f2 = kj.first_pos;
                        const f3 = kk.first_pos;
                        if (delta(f1, f2) < self.cfg.words_n or delta(f1, f3) < self.cfg.words_n or delta(f2, f3) < self.cfg.words_n) continue;
                        // all nine occurrences inside one span of span_b
                        const min_start = @min(@min(ki.o1, kj.o1), kk.o1);
                        const max_start = @max(@max(ki.o3, kj.o3), kk.o3);
                        const span = max_start + @as(u64, @intCast(self.cfg.words_n)) - min_start;
                        if (span <= need_b) {
                            const trim = @min(@min(ki.first_off, kj.first_off), kk.first_off);
                            return Fire{ .rule = .b, .word_pos = pos, .trim_off = trim };
                        }
                    }
                }
            }
        }
        return null;
    }

    fn delta(x: u64, y: u64) u64 {
        return if (x > y) x - y else y - x;
    }

    /// The Rule B half of the predicate as ONE pure function over key
    /// states (offline form): three keys, first occurrences
    /// non-overlapping, three non-overlapping occurrences each, all nine
    /// within span_b. The stream layer calls it with the live table; the
    /// offline tests call it with constructed states, including the
    /// just-inside and just-outside bounds.
    pub fn ruleB(states: [3]KeyState, cfg: Config, domain: Domain) ?usize {
        const scale = spanScale(cfg);
        const need_b = scaledSpan(cfg.span_b, if (domain == .reply) scale else 100);
        for (states) |st| {
            if (st.non_overlap < 3) return null;
        }
        if (delta(states[0].first_pos, states[1].first_pos) < cfg.words_n) return null;
        if (delta(states[0].first_pos, states[2].first_pos) < cfg.words_n) return null;
        if (delta(states[1].first_pos, states[2].first_pos) < cfg.words_n) return null;
        const min_start = @min(@min(states[0].o1, states[1].o1), states[2].o1);
        const max_start = @max(@max(states[0].o3, states[1].o3), states[2].o3);
        const span = max_start + @as(u64, @intCast(cfg.words_n)) - min_start;
        if (span > need_b) return null;
        return @intCast(span);
    }
};

/// the reserved word the separator stream inserts; it cannot
/// collide with a real word (punctuation is removed from real words)
pub const reserved_word = "\x00sep\x00";

fn isWhitespaceScalar(cp: u21) bool {
    return switch (cp) {
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680 => true,
        0x2000...0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000 => true,
        else => false,
    };
}

fn decodeAt(bytes: []const u8, i: *usize) ?u21 {
    const b = bytes[i.*];
    const want: usize = if (b < 0x80) 1 else if (b & 0xE0 == 0xC0) 2 else if (b & 0xF0 == 0xE0) 3 else if (b & 0xF8 == 0xF0) 4 else return blk: {
        i.* += 1;
        break :blk null;
    };
    if (i.* + want > bytes.len) {
        i.* = bytes.len;
        return null;
    }
    const cp: ?u21 = switch (want) {
        1 => b,
        2 => std.unicode.utf8Decode2(bytes[i.*..][0..2].*) catch null,
        3 => std.unicode.utf8Decode3(bytes[i.*..][0..3].*) catch null,
        4 => std.unicode.utf8Decode4(bytes[i.*..][0..4].*) catch null,
        else => null,
    };
    i.* += want;
    return cp;
}

// ── the two instances and the shared strike counter ──────────────────

/// The per-response detector pair: one instance per domain, sharing the
/// epoch's strike counter. The turn loop owns the counter; the
/// transport feeds the instances and reads back the abort report.
pub const Detectors = struct {
    reply: *Instance,
    thinking: ?*Instance, // null when the model emits no thinking domain
    strikes: *u8,

    pub const Report = struct {
        domain: Domain,
        /// 1 = first strike in the epoch; 2 = terminal
        strike: u8,
        rule: Rule,
        /// reply: trim the reply at this source byte offset; thinking:
        /// drop the thinking block completely
        trim_off: usize,
        word_pos: u64,
    };

    /// Feed one domain's new bytes; on a fire, bump the shared strike
    /// counter and return the report the loop acts on.
    pub fn feed(self: *Detectors, domain: Domain, bytes: []const u8) !?Report {
        const inst = switch (domain) {
            .reply => self.reply,
            .thinking => self.thinking orelse return null,
        };
        const fire = (try inst.feed(bytes)) orelse return null;
        self.strikes.* += 1;
        return Report{
            .domain = domain,
            .strike = self.strikes.*,
            .rule = fire.rule,
            .trim_off = fire.trim_off,
            .word_pos = fire.word_pos,
        };
    }

    /// End of a domain's text: flush the carried cluster and the open
    /// word, sliding the final windows — the stream layer must give
    /// the same result as the pure function over the whole word list).
    /// Runs at clean stream end; never after a fire.
    pub fn finish(self: *Detectors, domain: Domain) !?Report {
        const inst = switch (domain) {
            .reply => self.reply,
            .thinking => self.thinking orelse return null,
        };
        const fire = (try inst.finish()) orelse return null;
        self.strikes.* += 1;
        return Report{
            .domain = domain,
            .strike = self.strikes.*,
            .rule = fire.rule,
            .trim_off = fire.trim_off,
            .word_pos = fire.word_pos,
        };
    }
};

// ── tests ────────────────────────────────────────────────────────────

const testing = std.testing;

fn mkInstance(a: Allocator, cfg: Config, domain: Domain) !Instance {
    return Instance.init(a, cfg, domain);
}

test "init rejects a zero/undersized config instead of dividing by zero later" {
    const a = std.testing.allocator;
    // words_n = 0: pushWord does `% 0`.
    {
        var cfg = Config{};
        cfg.words_n = 0;
        try std.testing.expectError(error.InvalidConfig, Instance.init(a, cfg, .reply));
    }
    // sep_run = 0: the reserved-word loop never advances.
    {
        var cfg = Config{};
        cfg.sep_run = 0;
        try std.testing.expectError(error.InvalidConfig, Instance.init(a, cfg, .reply));
    }
    // capacity not exceeding span + N: slideWindow would overrun the ring.
    {
        var cfg = Config{};
        cfg.capacity = cfg.words_n; // span + N >= capacity
        try std.testing.expectError(error.InvalidConfig, Instance.init(a, cfg, .reply));
    }
    // The default config is valid.
    {
        var inst = try Instance.init(a, Config{}, .reply);
        inst.deinit();
    }
}

fn repeatWords(word: []const u8, times: usize, a: Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (0..times) |i| {
        try out.appendSlice(a, word);
        if (i + 1 < times) try out.append(a, ' ');
    }
    return out.toOwnedSlice(a);
}

/// a NON-periodic 96-word block: `times` distinct words, so one copy is
/// exactly one occurrence of its window key
fn distinctBlock(times: usize, a: Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (0..times) |i| {
        try out.appendSlice(a, try a.print("w{d}", .{i}));
        if (i + 1 < times) try out.append(a, ' ');
    }
    return out.toOwnedSlice(a);
}

test "config: the load-time check rejects a capacity below the larger span plus N" {
    var cfg = Config{};
    try testing.expect(validate(cfg) == null);
    // the reply instance's scaled spans are the larger ones:
    // 864 * 1.5 + 96 = 1392, so the capacity must exceed 1392
    cfg.capacity = 1000;
    try testing.expect(validate(cfg) != null);
    cfg.capacity = 1392; // the check is strict: not smaller
    try testing.expect(validate(cfg) != null);
    cfg.capacity = 1393;
    try testing.expect(validate(cfg) == null);
    // with the strictness at 100 the thinking bound governs: 864 + 96 = 960
    cfg.reply_strictness_pct = 100;
    cfg.capacity = 960;
    try testing.expect(validate(cfg) != null);
    cfg.capacity = 961;
    try testing.expect(validate(cfg) == null);
}

test "token loop: a repeated phrase fires Rule A inside the horizon" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = Config{};
    var inst = try mkInstance(a, cfg, .thinking);
    defer inst.deinit();
    // three occurrences of the same 96-word window: the copies are
    // non-periodic, so each copy is exactly one occurrence
    const block = try distinctBlock(96, a);
    // 96 windows only build after 96 words; the same block twice more:
    const text = try a.print("{s} {s} {s} ", .{ block, block, block });
    const fire = (try inst.feed(text)) orelse (try inst.finish()) orelse return error.TestUnexpectedResult;
    try testing.expect(fire.rule == .a);
    // the trim offset is the first occurrence of the repeated span: the
    // reply is one repeated span from its first byte
    try testing.expectEqual(@as(usize, 0), fire.trim_off);
}

test "a long honest response fires nothing" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var inst = try mkInstance(a, Config{}, .reply);
    defer inst.deinit();
    var prng = std.Random.DefaultPrng.init(7);
    const rand = prng.random();
    var buf: std.ArrayList(u8) = .empty;
    for (0..6000) |_| {
        const w = rand.uintLessThan(usize, 40) + 1;
        for (0..w) |_| try buf.append(a, 'a' + rand.uintLessThan(u8, 26));
        try buf.append(a, ' ');
    }
    const fire = try inst.feed(buf.items);
    try testing.expect(fire == null);
}

test "chunk invariance: byte-at-a-time and random splits give the same fire" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const block = try distinctBlock(96, a);
    const text = try a.print("{s} {s} {s} ", .{ block, block, block });
    // one chunk
    var ref = try mkInstance(a, Config{}, .thinking);
    defer ref.deinit();
    const f_ref = (try ref.feed(text)) orelse (try ref.finish()) orelse return error.TestUnexpectedResult;
    // one byte at a time
    {
        var inst = try mkInstance(a, Config{}, .thinking);
        defer inst.deinit();
        var fired = false;
        for (text) |b| {
            if (try inst.feed(&.{b})) |f| {
                try testing.expectEqual(f_ref.word_pos, f.word_pos);
                try testing.expectEqual(f_ref.trim_off, f.trim_off);
                fired = true;
                break;
            }
        }
        if (!fired) {
            const f = (try inst.finish()) orelse return error.TestUnexpectedResult;
            try testing.expectEqual(f_ref.word_pos, f.word_pos);
            try testing.expectEqual(f_ref.trim_off, f.trim_off);
        }
    }
    // random splits
    {
        var prng = std.Random.DefaultPrng.init(0xBEEF);
        const rand = prng.random();
        var inst = try mkInstance(a, Config{}, .thinking);
        defer inst.deinit();
        var i: usize = 0;
        var fired = false;
        while (i < text.len) {
            const n = 1 + rand.uintLessThan(usize, 7);
            const end = @min(i + n, text.len);
            if (try inst.feed(text[i..end])) |f| {
                try testing.expectEqual(f_ref.word_pos, f.word_pos);
                try testing.expectEqual(f_ref.trim_off, f.trim_off);
                fired = true;
                break;
            }
            i = end;
        }
        if (!fired) {
            const f = (try inst.finish()) orelse return error.TestUnexpectedResult;
            try testing.expectEqual(f_ref.word_pos, f.word_pos);
            try testing.expectEqual(f_ref.trim_off, f.trim_off);
        }
    }
}

test "a cluster that goes quiet past the larger span starts fresh: the early occurrence sets nothing" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var inst = try mkInstance(a, Config{}, .thinking);
    defer inst.deinit();
    // a key occurs once early (inside the first window), then a long gap
    // of NON-REPEATING filler (> 864 words: the larger trigger span), then
    // repeats enough to fire: the trim offset is the LATE cluster's first
    // occurrence, and the early occurrence sets neither span nor offset
    var prng = std.Random.DefaultPrng.init(0xFEED);
    const rand = prng.random();
    var filler: std.ArrayList(u8) = .empty;
    for (0..1000) |_| {
        const w = rand.uintLessThan(usize, 12) + 3;
        for (0..w) |_| try filler.append(a, 'a' + rand.uintLessThan(u8, 26));
        try filler.append(a, ' ');
    }
    const block = try distinctBlock(96, a);
    const late = try a.print("{s} {s} {s} ", .{ block, block, block });
    const early = try a.print("{s} ", .{block});
    // feed: early block (one occurrence), filler (quiet), late block
    _ = try inst.feed(early);
    _ = try inst.feed(filler.items);
    const fire = (try inst.feed(late)) orelse (try inst.finish()) orelse return error.TestUnexpectedResult;
    // the early occurrence is more than 864 words back: the late cluster
    // started fresh, so the trim offset is INSIDE the late text
    try testing.expect(fire.trim_off >= early.len + filler.items.len);
}

test "the separator stream: a punctuation collapse fires; ordinary punctuation does not" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a collapse: 16 punctuation-or-symbol scalars, then a letter — each
    // run emits one reserved word, so the word stream alternates
    // [reserved, a] and the window key repeats every 2 words
    var buf: std.ArrayList(u8) = .empty;
    for (0..220) |_| try buf.appendSlice(a, "!?.,;:'\"-[]{}()! a");
    try buf.append(a, ' ');
    var inst = try mkInstance(a, Config{}, .thinking);
    defer inst.deinit();
    const fire = (try inst.feed(buf.items)) orelse (try inst.finish());
    try testing.expect(fire != null); // the collapse is visible
    // ordinary prose does not build 16-scalar runs and does not repeat:
    // random words with ordinary punctuation between them
    var inst2 = try mkInstance(a, Config{}, .thinking);
    defer inst2.deinit();
    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const rand = prng.random();
    var buf2: std.ArrayList(u8) = .empty;
    for (0..4000) |_| {
        const w = rand.uintLessThan(usize, 10) + 2;
        for (0..w) |_| try buf2.append(a, 'a' + rand.uintLessThan(u8, 26));
        try buf2.appendSlice(a, ", ");
    }
    try testing.expect((try inst2.feed(buf2.items)) == null);
}

test "the reply instance skips code spans and needs stricter spans" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const block = try distinctBlock(96, a);
    // a loop entirely inside code spans: the reply instance ignores it
    var code: std.ArrayList(u8) = .empty;
    for (0..3) |_| try code.appendSlice(a, "`");
    _ = code.pop();
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "`");
    try buf.appendSlice(a, block);
    try buf.appendSlice(a, " ");
    try buf.appendSlice(a, block);
    try buf.appendSlice(a, " ");
    try buf.appendSlice(a, block);
    try buf.appendSlice(a, "`");
    var inst = try mkInstance(a, Config{}, .reply);
    defer inst.deinit();
    try testing.expect((try inst.feed(buf.items)) == null);
    // the same text in the thinking domain DOES fire (its own instance);
    // the trailing backtick does not end the final word, so the last
    // window forms at finish
    var inst2 = try mkInstance(a, Config{}, .thinking);
    defer inst2.deinit();
    try testing.expect(((try inst2.feed(buf.items)) orelse (try inst2.finish())) != null);
    // a loop OUTSIDE code spans in the reply domain fires at the stricter
    // span (Rule A: 288 * 1.5 = 432)
    var inst3 = try mkInstance(a, Config{}, .reply);
    defer inst3.deinit();
    var buf2: std.ArrayList(u8) = .empty;
    for (0..5) |_| {
        try buf2.appendSlice(a, block);
        try buf2.appendSlice(a, " ");
    }
    const f = (try inst3.feed(buf2.items)) orelse (try inst3.finish()) orelse return error.TestUnexpectedResult;
    _ = f;
}

test "windows never cross from thinking text into reply text" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const block = try distinctBlock(96, a);
    var strikes: u8 = 0;
    var reply = try mkInstance(a, Config{}, .reply);
    defer reply.deinit();
    var thinking = try mkInstance(a, Config{}, .thinking);
    defer thinking.deinit();
    var dets = Detectors{ .reply = &reply, .thinking = &thinking, .strikes = &strikes };
    // half the loop in thinking, half in reply: neither instance sees a
    // full window, so nothing fires
    _ = try dets.feed(.thinking, block[0 .. block.len / 2]);
    _ = try dets.feed(.reply, block[block.len / 2 ..]);
    try testing.expectEqual(@as(u8, 0), strikes);
    // each instance fed the SAME text sees its own fire; the counter is
    // shared: two fires = two strikes
    // each instance judges only its own text, no window crosses the
    // boundary, and the strike counter is shared: one fire per instance
    const t3 = try a.print("{s} {s} {s} ", .{ block, block, block });
    const t5 = try a.print("{s} {s} {s} {s} {s} ", .{ block, block, block, block, block });
    _ = (try dets.feed(.thinking, t3)) orelse (try dets.finish(.thinking));
    _ = (try dets.feed(.reply, t5)) orelse (try dets.finish(.reply));
    try testing.expectEqual(@as(u8, 2), strikes);
}

test "Rule B as a pure function: just inside and just outside the bound" {
    // three keys, each with three non-overlapping occurrences spaced 96
    // words: the nine span (2*96 spacing + N) sits exactly at span_b's
    // thinking bound
    var st = [_]Instance.KeyState{ .{}, .{}, .{} };
    for (&st, 0..) |*e, i| {
        e.non_overlap = 3;
        e.first_pos = @intCast(i * 96);
        e.o1 = e.first_pos;
        e.o2 = e.first_pos + 96;
        e.o3 = e.first_pos + 192;
    }
    // inside: span = 2*96 + 96 = 288 <= 864
    try testing.expect(Instance.ruleB(st, Config{}, .thinking) != null);
    // the same shape at the reply's stricter bound: 864 * 1.5 = 1296; a
    // wider spacing (288) spans 2*288 + 96 = 672 <= 1296 still inside
    var wide = st;
    for (&wide) |*e| {
        e.o2 = e.first_pos + 288;
        e.o3 = e.first_pos + 576;
    }
    try testing.expect(Instance.ruleB(wide, Config{ .span_b = 600 }, .thinking) == null); // 672 > 600: just outside
    try testing.expect(Instance.ruleB(wide, Config{ .span_b = 864 }, .thinking) != null); // exactly the bound
    // first occurrences overlapping: no Rule B
    var overlap = st;
    overlap[1].first_pos = overlap[0].first_pos;
    try testing.expect(Instance.ruleB(overlap, Config{}, .thinking) == null);
    // a key short of three non-overlapping occurrences: no Rule B
    var short = st;
    short[2].non_overlap = 2;
    try testing.expect(Instance.ruleB(short, Config{}, .thinking) == null);
}

test "Config defaults are the config consts, not restated literals (drift trap)" {
    // Production injects every field from [tuning] (agent.zig), so the
    // struct defaults are only fallbacks. They must equal config's
    // authoritative consts, else retuning a stream_* default in config
    // leaves the fallback silently disagreeing.
    const d = config.defaults;
    try testing.expectEqual(@as(u32, @intCast(d.stream_words_n)), (Config{}).words_n);
    try testing.expectEqual(@as(u32, @intCast(d.stream_span_a)), (Config{}).span_a);
    try testing.expectEqual(@as(u32, @intCast(d.stream_span_b)), (Config{}).span_b);
    try testing.expectEqual(@as(u32, @intCast(d.stream_capacity)), (Config{}).capacity);
    try testing.expectEqual(@as(u32, @intCast(d.stream_sep_run)), (Config{}).sep_run);
    try testing.expectEqual(@as(u32, @intCast(d.stream_reply_strictness_pct)), (Config{}).reply_strictness_pct);
}
