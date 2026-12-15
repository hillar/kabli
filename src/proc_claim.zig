//! blurb: The set of child pids kabli spawned and reaps itself.
//! proc_claim — the set of child pids this process spawned and reaps
//! itself. The orphan reaper (tools_shell) must never touch a pid in this
//! set: reaping it there would steal the wait from the owner. No allocator
//! (fixed table), so no leak surface; safe to import from any module without
//! creating an import cycle.

const std = @import("std");

/// Raw atomic boolean spin lock, io-free (used from a reaper thread).
const SpinLock = struct {
    v: std.atomic.Value(bool) = .init(false),

    fn lock(self: *SpinLock) void {
        while (self.v.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }
    fn unlock(self: *SpinLock) void {
        self.v.store(false, .release);
    }
};

var mu: SpinLock = .{};
var pids: [64]u32 = @splat(0);
var n: usize = 0;

/// Claim a spawned child as ours to reap.
pub fn claim(pid: u32) void {
    mu.lock();
    defer mu.unlock();
    if (n < pids.len) {
        pids[n] = pid;
        n += 1;
    }
}

/// Release a pid once it is reaped or torn down.
pub fn release(pid: u32) void {
    mu.lock();
    defer mu.unlock();
    for (pids[0..n], 0..) |p, i| {
        if (p == pid) {
            pids[i] = pids[n - 1];
            n -= 1;
            return;
        }
    }
}

/// True if this pid is one we spawned and will reap ourselves.
pub fn contains(pid: u32) bool {
    mu.lock();
    defer mu.unlock();
    for (pids[0..n]) |p| {
        if (p == pid) return true;
    }
    return false;
}

test "claim, contains, release, and idempotent release" {
    const testing = std.testing;
    const pid: u32 = 424242;
    try testing.expect(!contains(pid));
    claim(pid);
    try testing.expect(contains(pid));
    release(pid);
    try testing.expect(!contains(pid));
    release(pid); // releasing again is a no-op, not an error
    try testing.expect(!contains(pid));
}
