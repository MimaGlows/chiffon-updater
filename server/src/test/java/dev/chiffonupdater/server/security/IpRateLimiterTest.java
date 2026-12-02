package dev.chiffonupdater.server.security;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for P0-4: IPv6 {@code /64} prefix aggregation, strict capacity bounds under rotating IPv6 flood,
 * and TTL eviction of idle global buckets and auth states.
 */
class IpRateLimiterTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void advance(Duration d) {
            current.updateAndGet(t -> t.plus(d));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current.get();
        }
    }

    @Test
    void aggregatesIpv6BySlash64PrefixWhileKeepingIpv4SingleIp() {
        assertEquals("2001:db8:1:2::/64", IpRateLimiter.normalizeClientKey("2001:0db8:0001:0002::1"));
        assertEquals("2001:db8:1:2::/64", IpRateLimiter.normalizeClientKey("2001:db8:1:2:abcd:ef01:2345:6789"));
        assertEquals("2001:db8:1:2::/64", IpRateLimiter.normalizeClientKey("[2001:db8:1:2::99]"));
        assertEquals("2001:db8:1:2::/64", IpRateLimiter.normalizeClientKey("2001:db8:1:2::/64"));
        assertEquals("203.0.113.42", IpRateLimiter.normalizeClientKey("203.0.113.42"));
        assertEquals("203.0.113.42", IpRateLimiter.normalizeClientKey("::ffff:203.0.113.42"));

        MutableClock clock = new MutableClock(Instant.parse("2026-12-01T12:00:00Z"));
        IpRateLimiter limiter = new IpRateLimiter(3, 3, Duration.ofSeconds(60), clock);

        // 3 requests from 3 DIFFERENT host addresses within the SAME /64 share 1 bucket
        assertEquals(0, limiter.tryAcquireGlobal("2001:db8:aaaa:bbbb::1"));
        assertEquals(0, limiter.tryAcquireGlobal("2001:db8:aaaa:bbbb::2"));
        assertEquals(0, limiter.tryAcquireGlobal("2001:db8:aaaa:bbbb:ffff::9999"));
        assertTrue(limiter.tryAcquireGlobal("2001:db8:aaaa:bbbb::dead") > 0,
                "4th request in same IPv6 /64 must be rate-limited");
        assertEquals(1, limiter.globalBucketCount(), "All addresses in same /64 must collapse into 1 entry");

        // Different /64 is NOT affected
        assertEquals(0, limiter.tryAcquireGlobal("2001:db8:aaaa:cccc::1"));
        assertEquals(2, limiter.globalBucketCount());

        // Auth brute-force also aggregates by /64
        assertFalse(limiter.recordAuthFailure("2001:db8:1111:2222::1").lockedOut());
        assertFalse(limiter.recordAuthFailure("2001:db8:1111:2222::2").lockedOut());
        assertTrue(limiter.recordAuthFailure("2001:db8:1111:2222::3").lockedOut());
        assertTrue(limiter.authLockoutRemainingSeconds("2001:db8:1111:2222::9999") > 0);
        assertEquals(1, limiter.authStateCount());

        // Unblocking by either a specific IPv6 address or /64 clears the prefix
        assertTrue(limiter.unblockIp("2001:db8:1111:2222::/64"));
        assertEquals(0, limiter.authLockoutRemainingSeconds("2001:db8:1111:2222::1"));

        // IPv4 stays single-IP
        assertEquals(0, limiter.tryAcquireGlobal("198.51.100.1"));
        assertEquals(0, limiter.tryAcquireGlobal("198.51.100.1"));
        assertEquals(0, limiter.tryAcquireGlobal("198.51.100.1"));
        assertTrue(limiter.tryAcquireGlobal("198.51.100.1") > 0);
        assertEquals(0, limiter.tryAcquireGlobal("198.51.100.2"), "Adjacent IPv4 must have its own bucket");
    }

    @Test
    void enforcesHardCapacityCapUnderMassiveRotatingIpv6FloodAndEvictsExpiredEntries() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-01T12:00:00Z"));
        int maxCap = 256;
        IpRateLimiter limiter = new IpRateLimiter(60, 5, Duration.ofSeconds(120), clock, "passcode", maxCap);

        // Simulate 4,000 distinct rotating IPv6 /64 prefixes hitting both global & auth maps within 1 second
        for (int i = 0; i < 4_000; i++) {
            String ipv6 = String.format("2001:db8:%x:%x::1", (i >>> 8) & 0xFFFF, i & 0xFF);
            limiter.tryAcquireGlobal(ipv6);
            limiter.recordAuthFailure(ipv6);
            assertTrue(limiter.globalBucketCount() <= maxCap,
                    "globalBuckets exceeded maxCap: " + limiter.globalBucketCount());
            assertTrue(limiter.authStateCount() <= maxCap,
                    "authStates exceeded maxCap: " + limiter.authStateCount());
        }

        // Advance clock past global 60s window -> TTL sweep removes expired global buckets, keeps auth states (<15m)
        clock.advance(Duration.ofSeconds(61));
        limiter.evictExpiredNow();
        assertEquals(0, limiter.globalBucketCount(), "All expired global buckets must be evicted after 60s window");
        assertTrue(limiter.authStateCount() > 0, "Recent unlocked auth failures (<15m) should still exist");

        // Advance clock past 15 minutes inactivity -> TTL sweep removes unlocked inactive auth states
        clock.advance(Duration.ofMinutes(16));
        limiter.evictExpiredNow();
        assertEquals(0, limiter.authStateCount(), "All inactive unlocked auth states (>15m) must be evicted");
    }

    @Test
    void twoTierAuthEvictionProtectsLockedIpsAndNormalizeClientKeyNeverQueriesDns() {
        // Pure syntactic IP parsing: hex-looking hostnames must NEVER trigger DNS lookups
        long dnsStartNanos = System.nanoTime();
        assertEquals("cafe.de", IpRateLimiter.normalizeClientKey("cafe.de"));
        assertEquals("dead.beef", IpRateLimiter.normalizeClientKey("dead.beef"));
        assertEquals("a.b.c.d", IpRateLimiter.normalizeClientKey("a.b.c.d"));
        long elapsedMs = Duration.ofNanos(System.nanoTime() - dnsStartNanos).toMillis();
        assertTrue(elapsedMs < 500, "normalizeClientKey must not perform blocking DNS lookups, took " + elapsedMs + "ms");

        MutableClock clock = new MutableClock(Instant.parse("2026-12-01T12:00:00Z"));
        int maxCap = 8;
        IpRateLimiter limiter = new IpRateLimiter(60, 2, Duration.ofSeconds(300), clock, "passcode", maxCap);

        // Lock out attacker IP early (oldest lastActiveEpochSec!)
        String attackerIp = "203.0.113.99";
        assertFalse(limiter.recordAuthFailure(attackerIp).lockedOut());
        assertTrue(limiter.recordAuthFailure(attackerIp).lockedOut());
        assertTrue(limiter.authLockoutRemainingSeconds(attackerIp) > 0);

        // Advance time slightly and flood 50 distinct unlocked IPs (single failure each)
        clock.advance(Duration.ofSeconds(5));
        for (int i = 1; i <= 50; i++) {
            clock.advance(Duration.ofSeconds(1));
            String decoyIp = "198.51.100." + i;
            assertFalse(limiter.recordAuthFailure(decoyIp).lockedOut());
            assertTrue(limiter.authStateCount() <= maxCap);
        }

        // Tier-1 eviction must have evicted ONLY unlocked decoys and preserved the actively locked attacker IP
        assertTrue(limiter.authLockoutRemainingSeconds(attackerIp) > 0,
                "Actively locked IP must NOT be evicted by flooding unlocked IPs");

        // Tier-2 fallback: fill the entire map with actively locked IPs having staggered lockedUntil times
        MutableClock clock2 = new MutableClock(Instant.parse("2026-12-01T13:00:00Z"));
        IpRateLimiter allLockedLimiter = new IpRateLimiter(60, 1, Duration.ofSeconds(600), clock2, "passcode", 3);
        assertTrue(allLockedLimiter.recordAuthFailure("192.0.2.1").lockedOut()); // earliest lockedUntil
        clock2.advance(Duration.ofSeconds(10));
        assertTrue(allLockedLimiter.recordAuthFailure("192.0.2.2").lockedOut());
        clock2.advance(Duration.ofSeconds(10));
        assertTrue(allLockedLimiter.recordAuthFailure("192.0.2.3").lockedOut());
        assertEquals(3, allLockedLimiter.authStateCount());

        // 4th IP arrives while all 3 entries are actively locked -> evicts earliest-expiring locked IP (192.0.2.1)
        clock2.advance(Duration.ofSeconds(10));
        assertTrue(allLockedLimiter.recordAuthFailure("192.0.2.4").lockedOut());
        assertEquals(3, allLockedLimiter.authStateCount());
        assertEquals(0, allLockedLimiter.authLockoutRemainingSeconds("192.0.2.1"),
                "Earliest-expiring locked IP should be evicted first when all entries are locked");
        assertTrue(allLockedLimiter.authLockoutRemainingSeconds("192.0.2.2") > 0);
        assertTrue(allLockedLimiter.authLockoutRemainingSeconds("192.0.2.3") > 0);
        assertTrue(allLockedLimiter.authLockoutRemainingSeconds("192.0.2.4") > 0);
    }
}
