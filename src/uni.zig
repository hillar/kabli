//! blurb: Unicode primitives for the stream detector.
//! uni.zig — Unicode primitives the stream detector needs: simple case
//! folding, the P*/S* separator class, and UAX #29 extended grapheme
//! segmentation with a carry state that survives any chunk partition
//!. Tables are vendored in uni_tables.zig, generated from UCD
//! 18.0.0.

const std = @import("std");
const tables = @import("uni_tables.zig");

/// simple case folding, one scalar to one scalar
pub fn foldScalar(cp: u21) u21 {
    return tables.fold(cp);
}

/// the separator class: one scalar in Unicode general category P or S
/// — punctuation removal and separator runs key on this
pub fn isSepClass(cp: u21) bool {
    return tables.isPunctOrSymbol(cp);
}

pub const GbpClass = tables.GbpClass;

pub fn gbpClass(cp: u21) GbpClass {
    return tables.gbpClass(cp);
}

pub fn isExtendedPictographic(cp: u21) bool {
    return tables.isExtendedPictographic(cp);
}

/// One incremental extended-grapheme segmenter. Feed UTF-8 chunks in any
/// partition; completed clusters are emitted one call at a time from
/// `next`, in order. The carry holds the incomplete scalar's bytes, the
/// open cluster's bytes, and the UAX #29 pair state — the segmentation of
/// a text is the same for every partition of it.
pub const Grouper = struct {
    // partial UTF-8 of the scalar currently being decoded
    partial: [4]u8 = undefined,
    partial_len: usize = 0,
    partial_off: usize = 0, // source offset of the partial scalar's first byte
    consumed: usize = 0, // total bytes fed
    open_start: usize = 0, // source offset of the open cluster's first byte
    // the open cluster's bytes (owned by the grouper's allocator)
    open: std.ArrayList(u8) = .empty,
    // UAX #29 pair state
    last_cls: GbpClass = .Other,
    ri_run: u8 = 0, // consecutive Regional_Indicator scalars, counted per pair
    a: std.mem.Allocator,
    out: std.ArrayList([]u8) = .empty, // completed clusters, in order
    out_offs: std.ArrayList(usize) = .empty, // each cluster's source byte offset

    pub fn init(a: std.mem.Allocator) Grouper {
        return .{ .a = a };
    }

    pub fn deinit(self: *Grouper) void {
        self.open.deinit(self.a);
        for (self.out.items) |c| self.a.free(c);
        self.out.deinit(self.a);
        self.out_offs.deinit(self.a);
    }

    /// The completed cluster that ends before scalar X, if one is open.
    /// Per UAX #29 the pair rules decide whether X continues the open
    /// cluster; only on a break does the cluster emit.
    fn continuesCluster(self: *Grouper, x: GbpClass, x_epict: bool) bool {
        // GB3: CR × LF
        if (self.last_cls == .CR and x == .LF) return true;
        // GB4/5: Control, CR, LF break on both sides
        if (self.last_cls == .Control or self.last_cls == .CR or self.last_cls == .LF) return false;
        if (x == .Control or x == .CR or x == .LF) return false;
        // GB6-8: Hangul
        if (self.last_cls == .L and (x == .L or x == .V or x == .LV or x == .LVT)) return true;
        if ((self.last_cls == .LV or self.last_cls == .V) and (x == .V or x == .LVT)) return true;
        if ((self.last_cls == .LVT or self.last_cls == .T) and x == .T) return true;
        // GB9: × (Extend | ZWJ)
        if (x == .Extend or x == .ZWJ) return true;
        // GB9a: × SpacingMark
        if (x == .SpacingMark) return true;
        // GB9b: Prepend × (Prepend | Extend | ZWJ)
        if (self.last_cls == .Prepend) return true;
        // GB11: Extend* ZWJ × Extended_Pictographic — the official test
        // rows (GraphemeBreakTest #845/#846) fire it whenever the previous
        // scalar is the ZWJ, with or without Extends in front
        if (x_epict and self.last_cls == .ZWJ) return true;
        // GB12/13: Regional_Indicator × Regional_Indicator, in pairs
        if (self.last_cls == .Regional_Indicator and x == .Regional_Indicator and self.ri_run % 2 == 1) return true;
        // GB999: otherwise break
        return false;
    }

    /// Feed one chunk. Invalid UTF-8 bytes are treated as one-cluster
    /// Others: the stream layer never produces them, so this is defensive.
    pub fn feed(self: *Grouper, bytes: []const u8) !void {
        defer self.consumed += bytes.len;
        var i: usize = 0;
        while (i < bytes.len) {
            // continue a partial scalar
            if (self.partial_len > 0) {
                _ = &i;
                const want: usize = utf8LenHint(self.partial[0]);
                while (self.partial_len < want and i < bytes.len) : (i += 1) {
                    self.partial[self.partial_len] = bytes[i];
                    self.partial_len += 1;
                }
                if (self.partial_len < want) return; // still partial
                const cp = decode(&self.partial, want) orelse 0xFFFD;
                self.partial_len = 0;
                try self.pushScalar(cp, self.partial_off);
                continue;
            }
            const want = utf8Len(bytes[i]);
            if (want == 0) {
                // invalid lead byte: one defensive Other cluster
                try self.pushScalar(0xFFFD, self.consumed + i);
                i += 1;
                continue;
            }
            if (i + want > bytes.len) {
                // hold the partial scalar between chunks
                const n = bytes.len - i;
                @memcpy(self.partial[0..n], bytes[i..]);
                self.partial_len = n;
                self.partial_off = self.consumed + i;
                return;
            }
            const cp = decode(bytes[i..][0..want], want) orelse 0xFFFD;
            try self.pushScalar(cp, self.consumed + i);
            i += want;
        }
    }

    fn pushScalar(self: *Grouper, cp: u21, off: usize) !void {
        const cls = gbpClass(cp);
        const epict = isExtendedPictographic(cp);
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(cp, &buf) catch 1;
        if (self.open.items.len > 0 and self.continuesCluster(cls, epict)) {
            try self.open.appendSlice(self.a, buf[0..n]);
        } else {
            // the cluster breaks before this scalar: flush, start a new one
            try self.flushOpen();
            self.open_start = off;
            try self.open.appendSlice(self.a, buf[0..n]);
            self.ri_run = 0;
        }
        switch (cls) {
            .Regional_Indicator => self.ri_run +%= 1,
            else => self.ri_run = 0,
        }
        self.last_cls = cls;
    }

    fn flushOpen(self: *Grouper) !void {
        if (self.open.items.len == 0) return;
        try self.out.append(self.a, try self.a.dupe(u8, self.open.items));
        try self.out_offs.append(self.a, self.open_start);
        self.open.clearRetainingCapacity();
    }

    /// Pop the next completed cluster with its source byte offset, or
    /// null. Partial trailing state is flushed by `finish`.
    pub fn next(self: *Grouper) ?struct { bytes: []u8, off: usize } {
        if (self.out.items.len == 0) return null;
        const c = self.out.orderedRemove(0);
        const off = self.out_offs.orderedRemove(0);
        return .{ .bytes = c, .off = off };
    }

    /// Flush the open cluster (end of text).
    pub fn finish(self: *Grouper) !void {
        try self.flushOpen();
    }
};

fn utf8LenHint(b: u8) usize {
    return utf8Len(b);
}

fn utf8Len(b: u8) usize {
    if (b < 0x80) return 1;
    if (b & 0xE0 == 0xC0) return 2;
    if (b & 0xF0 == 0xE0) return 3;
    if (b & 0xF8 == 0xF8) return 0; // 0xF8..0xFF are invalid leads
    if (b & 0xF8 == 0xF0) return 4;
    return 0; // continuation byte as a lead: invalid
}

fn decode(bytes: []const u8, want: usize) ?u21 {
    if (bytes.len < want) return null;
    return switch (want) {
        1 => bytes[0],
        2 => std.unicode.utf8Decode2(bytes[0..2].*) catch null,
        3 => std.unicode.utf8Decode3(bytes[0..3].*) catch null,
        4 => std.unicode.utf8Decode4(bytes[0..4].*) catch null,
        else => null,
    };
}

test "fold: ascii, Greek, and the table's range entries" {
    try std.testing.expectEqual(@as(u21, 'a'), foldScalar('A'));
    try std.testing.expectEqual(@as(u21, 0x03B5), foldScalar(0x0395)); // Ε -> ε
    try std.testing.expectEqual(@as(u21, 'k'), foldScalar('K')); // K folds like every ASCII letter
    try std.testing.expectEqual(@as(u21, 0x00E5), foldScalar(0x212B)); // ANGSTROM SIGN -> å
    try std.testing.expectEqual(@as(u21, 0x00FF), foldScalar(0x0178)); // Ÿ -> ÿ (a delta-range row)
    try std.testing.expectEqual(@as(u21, 0x4E00), foldScalar(0x4E00)); // an unmapped CJK ideograph stays itself
}

test "separator class: punctuation and symbols in, letters out" {
    try std.testing.expect(isSepClass('!'));
    try std.testing.expect(isSepClass(0x2014)); // em dash Pd
    try std.testing.expect(isSepClass('$')); // Sc
    try std.testing.expect(isSepClass('+')); // Sm
    try std.testing.expect(!isSepClass('a'));
    try std.testing.expect(!isSepClass(0x0301)); // combining acute: category M
    try std.testing.expect(!isSepClass(' '));
}

test "graphemes: the UAX #29 test rows the detector leans on" {
    var g = Grouper.init(std.testing.allocator);
    defer g.deinit();
    try g.feed("a\u{0301}"); // a + combining acute: one cluster
    try g.finish();
    try std.testing.expectEqual(@as(usize, 1), g.out.items.len);
    try std.testing.expectEqualStrings("a\u{0301}", g.out.items[0]);

    var g2 = Grouper.init(std.testing.allocator);
    defer g2.deinit();
    try g2.feed("\u{1F468}\u{200D}\u{1F469}"); // family ZWJ sequence: one cluster
    try g2.finish();
    try std.testing.expectEqual(@as(usize, 1), g2.out.items.len);

    var g3 = Grouper.init(std.testing.allocator);
    defer g3.deinit();
    try g3.feed("\u{4F60}\u{597D}"); // CJK: two clusters, one per character
    try g3.finish();
    try std.testing.expectEqual(@as(usize, 2), g3.out.items.len);

    var g4 = Grouper.init(std.testing.allocator);
    defer g4.deinit();
    try g4.feed("\u{1F1EF}\u{1F1F5}"); // regional indicators pair: one flag cluster
    try g4.finish();
    try std.testing.expectEqual(@as(usize, 1), g4.out.items.len);
    try std.testing.expectEqualStrings("\u{1F1EF}\u{1F1F5}", g4.out.items[0]);
}

test "graphemes: the same text in every chunk partition gives the same clusters" {
    const text = "cafe\u{0301} \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F466} thai \u{0E01}\u{0E33}";
    const expected = [_][]const u8{ "c", "a", "f", "e\u{0301}", " ", "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F466}", " ", "t", "h", "a", "i", " ", "\u{0E01}\u{0E33}" };
    // one chunk
    {
        var g = Grouper.init(std.testing.allocator);
        defer g.deinit();
        try g.feed(text);
        try g.finish();
        try std.testing.expectEqual(@as(usize, expected.len), g.out.items.len);
        for (expected, g.out.items) |want, got| try std.testing.expectEqualStrings(want, got);
    }
    // one byte at a time
    {
        var g = Grouper.init(std.testing.allocator);
        defer g.deinit();
        for (text) |b| try g.feed(&.{b});
        try g.finish();
        try std.testing.expectEqual(@as(usize, expected.len), g.out.items.len);
        for (expected, g.out.items) |want, got| try std.testing.expectEqualStrings(want, got);
    }
    // random splits inside words and inside Unicode sequences
    {
        var prng = std.Random.DefaultPrng.init(0xC0FFEE);
        const rand = prng.random();
        for (0..32) |_| {
            var g = Grouper.init(std.testing.allocator);
            defer g.deinit();
            var i: usize = 0;
            while (i < text.len) {
                const n = 1 + rand.uintLessThan(usize, 5);
                const end = @min(i + n, text.len);
                try g.feed(text[i..end]);
                i = end;
            }
            try g.finish();
            try std.testing.expectEqual(@as(usize, expected.len), g.out.items.len);
            for (expected, g.out.items) |want, got| try std.testing.expectEqualStrings(want, got);
        }
    }
}
