package dev.chiffonupdater.server.security;

import dev.chiffonupdater.core.bootstrap.SsrfGuard;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Thread-safe per-IP (IPv4 single IP, IPv6 {@code /64} prefix) global request rate limiter and brute-force
 * lockout tracker (FR-3.19a, P0-4), with bounded capacity, lazy/periodic TTL eviction, LRU overflow eviction,
 * bounded recent-429 telemetry, and one-click unblock support for the ops WebUI.
 */
public final class IpRateLimiter {
    public static final int DEFAULT_MAX_ENTRIES = 16_384;
    public static final long GLOBAL_WINDOW_SECONDS = 60L;
    public static final Duration AUTH_INACTIVE_TTL = Duration.ofMinutes(15);

    private static final int MAX_RECENT_EVENTS = 128;
    private static final int SWEEP_INTERVAL_OPS = 256;

    public record AuthFailureResult(
            boolean lockedOut,
            int remainingAttempts,
            int retryAfterSeconds
    ) {
    }

    public record RateLimitRecord(
            String ip,
            String scope,
            Instant lastTriggeredAt,
            int remainingSeconds,
            boolean currentlyBlocked
    ) {
    }

    private static final class WindowBucket {
        long windowStartEpochSec;
        int count;
        volatile long lastActiveEpochSec;

        WindowBucket(long nowSec) {
            this.lastActiveEpochSec = nowSec;
        }
    }

    private static final class PathQuotaBucket {
        long windowStartEpochSec;
        final java.util.Set<String> uniquePaths = new java.util.HashSet<>();
        boolean exhausted;
        volatile long lastActiveEpochSec;

        PathQuotaBucket(long nowSec) {
            this.lastActiveEpochSec = nowSec;
        }
    }

    private static final class AuthState {
        int consecutiveFailures;
        Instant lockedUntil;
        volatile long lastActiveEpochSec;

        AuthState(long nowSec) {
            this.lastActiveEpochSec = nowSec;
        }
    }

    private record RecentEvent(String ip, String scope, Instant triggeredAt, Instant blockedUntil) {
    }

    private final int maxRequestsPerMinute;
    private final int maxAuthFailedAttempts;
    private final Duration authLockoutDuration;
    private final Clock clock;
    private final String authScopeLabel;
    private final int maxEntries;

    private final ConcurrentHashMap<String, WindowBucket> globalBuckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, PathQuotaBucket> pathQuotaBuckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AuthState> authStates = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, RecentEvent> recent429ByIp = new ConcurrentHashMap<>();

    private final Object globalCapacityLock = new Object();
    private final Object pathQuotaCapacityLock = new Object();
    private final Object authCapacityLock = new Object();
    private final AtomicInteger globalOpCounter = new AtomicInteger();
    private final AtomicInteger pathQuotaOpCounter = new AtomicInteger();
    private final AtomicInteger authOpCounter = new AtomicInteger();

    public IpRateLimiter(int maxRequestsPerMinute, int maxAuthFailedAttempts, Duration authLockoutDuration, Clock clock) {
        this(maxRequestsPerMinute, maxAuthFailedAttempts, authLockoutDuration, clock, "passcode", DEFAULT_MAX_ENTRIES);
    }

    public IpRateLimiter(
            int maxRequestsPerMinute,
            int maxAuthFailedAttempts,
            Duration authLockoutDuration,
            Clock clock,
            String authScopeLabel
    ) {
        this(maxRequestsPerMinute, maxAuthFailedAttempts, authLockoutDuration, clock, authScopeLabel, DEFAULT_MAX_ENTRIES);
    }

    public IpRateLimiter(
            int maxRequestsPerMinute,
            int maxAuthFailedAttempts,
            Duration authLockoutDuration,
            Clock clock,
            String authScopeLabel,
            int maxEntries
    ) {
        if (maxRequestsPerMinute <= 0) {
            throw new IllegalArgumentException("maxRequestsPerMinute must be positive");
        }
        if (maxAuthFailedAttempts <= 0) {
            throw new IllegalArgumentException("maxAuthFailedAttempts must be positive");
        }
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        this.maxRequestsPerMinute = maxRequestsPerMinute;
        this.maxAuthFailedAttempts = maxAuthFailedAttempts;
        this.authLockoutDuration = Objects.requireNonNull(authLockoutDuration, "authLockoutDuration");
        if (authLockoutDuration.isNegative() || authLockoutDuration.isZero()) {
            throw new IllegalArgumentException("authLockoutDuration must be positive");
        }
        this.clock = Objects.requireNonNull(clock, "clock");
        this.authScopeLabel = (authScopeLabel == null || authScopeLabel.isBlank()) ? "passcode" : authScopeLabel;
        this.maxEntries = maxEntries;
    }

    public int maxEntries() {
        return maxEntries;
    }

    public int globalBucketCount() {
        return globalBuckets.size();
    }

    public int authStateCount() {
        return authStates.size();
    }

    /**
     * Normalizes a client IP into its rate-limiting key:
     * <ul>
     *   <li>IPv4 (including IPv4-mapped IPv6 such as {@code ::ffff:192.0.2.1}): exact canonical IPv4 address</li>
     *   <li>IPv6: aggregated {@code /64} prefix (e.g. {@code 2001:db8:1:2::/64}) to defeat address rotation OOM/bypass</li>
     * </ul>
     *
     * <p>Never performs DNS lookups: non-literal IP strings are returned sanitized as-is.
     */
    public static String normalizeClientKey(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) {
            return "unknown";
        }
        String trimmed = clientIp.trim();
        if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length() > 2) {
            trimmed = trimmed.substring(1, trimmed.length() - 1).trim();
        }
        int zoneIdx = trimmed.indexOf('%');
        if (zoneIdx > 0) {
            trimmed = trimmed.substring(0, zoneIdx);
        }
        if (trimmed.endsWith("/64")) {
            trimmed = trimmed.substring(0, trimmed.length() - 3);
        }
        if (trimmed.isEmpty() || trimmed.length() > 64) {
            return "unknown";
        }
        InetAddress addr = SsrfGuard.parseIpLiteralOrNull(trimmed);
        if (addr == null) {
            return trimmed;
        }
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            return addr.getHostAddress();
        }
        if (bytes.length == 16) {
            int g0 = ((bytes[0] & 0xFF) << 8) | (bytes[1] & 0xFF);
            int g1 = ((bytes[2] & 0xFF) << 8) | (bytes[3] & 0xFF);
            int g2 = ((bytes[4] & 0xFF) << 8) | (bytes[5] & 0xFF);
            int g3 = ((bytes[6] & 0xFF) << 8) | (bytes[7] & 0xFF);
            return String.format("%x:%x:%x:%x::/64", g0, g1, g2, g3);
        }
        return addr.getHostAddress();
    }

    /**
     * Attempts to consume one slot from the per-IP general rate limit window (60 seconds).
     *
     * @return {@code 0} if allowed, or {@code retryAfterSeconds > 0} if rate-limited
     */
    public int tryAcquireGlobal(String clientIp) {
        String key = normalizeClientKey(clientIp);
        Instant now = clock.instant();
        long nowSec = now.getEpochSecond();

        if ((globalOpCounter.incrementAndGet() & (SWEEP_INTERVAL_OPS - 1)) == 0) {
            synchronized (globalCapacityLock) {
                sweepExpiredGlobalLocked(nowSec);
            }
        }

        WindowBucket bucket = getOrCreateGlobalBucket(key, nowSec);
        synchronized (bucket) {
            bucket.lastActiveEpochSec = nowSec;
            if (bucket.windowStartEpochSec == 0L || (nowSec - bucket.windowStartEpochSec) >= GLOBAL_WINDOW_SECONDS) {
                bucket.windowStartEpochSec = nowSec;
                bucket.count = 1;
                return 0;
            }
            if (bucket.count >= maxRequestsPerMinute) {
                int remaining = (int) Math.max(1L, GLOBAL_WINDOW_SECONDS - (nowSec - bucket.windowStartEpochSec));
                record429Event(key, "global", now, now.plusSeconds(remaining));
                return remaining;
            }
            bucket.count++;
            return 0;
        }
    }

    /**
     * Attempts to consume {@code pathCount} units from the per-IP signed-path quota window (60 seconds).
     */
    public int tryAcquirePathQuota(String clientIp, int pathCount, int maxPathsPerMinute) {
        if (pathCount <= 0 || maxPathsPerMinute <= 0) {
            return 0;
        }
        List<String> synthetic = new ArrayList<>(pathCount);
        long base = pathQuotaOpCounter.incrementAndGet();
        for (int i = 0; i < pathCount; i++) {
            synthetic.add("#" + base + ":" + i);
        }
        return tryAcquireUniquePathQuota(clientIp, synthetic, maxPathsPerMinute);
    }

    /**
     * Attempts to admit {@code paths} against the per-IP 60-second deduplicated unique-path quota (F-04, §2.2).
     * Re-requesting already-counted paths within the same window (e.g. Range retries) does NOT burn additional quota.
     *
     * @return {@code 0} if allowed, or {@code retryAfterSeconds > 0} if the per-IP unique path quota is exhausted
     */
    public int tryAcquireUniquePathQuota(String clientIp, List<String> paths, int maxUniquePathsPerMinute) {
        if (paths == null || paths.isEmpty() || maxUniquePathsPerMinute <= 0) {
            return 0;
        }
        String key = normalizeClientKey(clientIp);
        Instant now = clock.instant();
        long nowSec = now.getEpochSecond();

        if ((pathQuotaOpCounter.incrementAndGet() & (SWEEP_INTERVAL_OPS - 1)) == 0) {
            synchronized (pathQuotaCapacityLock) {
                sweepExpiredPathQuotaLocked(nowSec);
            }
        }

        PathQuotaBucket bucket = getOrCreatePathQuotaBucket(key, nowSec);
        synchronized (bucket) {
            bucket.lastActiveEpochSec = nowSec;
            if (bucket.windowStartEpochSec == 0L || (nowSec - bucket.windowStartEpochSec) >= GLOBAL_WINDOW_SECONDS) {
                bucket.windowStartEpochSec = nowSec;
                bucket.uniquePaths.clear();
                bucket.exhausted = false;
            }
            int newCount = 0;
            for (String p : paths) {
                if (p != null && !bucket.uniquePaths.contains(p)) {
                    newCount++;
                }
            }
            if ((long) bucket.uniquePaths.size() + newCount > maxUniquePathsPerMinute) {
                bucket.exhausted = true;
                int remaining = (int) Math.max(1L, GLOBAL_WINDOW_SECONDS - (nowSec - bucket.windowStartEpochSec));
                record429Event(key, "auth_quota", now, now.plusSeconds(remaining));
                return remaining;
            }
            for (String p : paths) {
                if (p != null) {
                    bucket.uniquePaths.add(p);
                }
            }
            return 0;
        }
    }

    /**
     * Checks whether {@code clientIp} is currently locked out from authentication attempts.
     *
     * @return remaining lockout seconds ({@code > 0}), or {@code 0} if not locked out
     */
    public int authLockoutRemainingSeconds(String clientIp) {
        String key = normalizeClientKey(clientIp);
        AuthState state = authStates.get(key);
        if (state == null) {
            return 0;
        }
        Instant now = clock.instant();
        boolean removeAfterUnlock = false;
        int remaining = 0;
        synchronized (state) {
            if (state.lockedUntil == null) {
                if (isAuthStateInactiveExpiredLocked(state, now)) {
                    removeAfterUnlock = true;
                }
                remaining = 0;
            } else if (!now.isBefore(state.lockedUntil)) {
                state.lockedUntil = null;
                state.consecutiveFailures = 0;
                removeAfterUnlock = true;
                remaining = 0;
            } else {
                Duration diff = Duration.between(now, state.lockedUntil);
                long seconds = diff.toSeconds();
                remaining = (int) Math.max(1L, seconds + (diff.toNanosPart() > 0 ? 1L : 0L));
            }
        }
        if (removeAfterUnlock) {
            authStates.remove(key, state);
        }
        return remaining;
    }

    /**
     * Records a failed auth attempt for {@code clientIp}, tripping a {@code 429} lockout once
     * {@code maxAuthFailedAttempts} consecutive failures are reached.
     */
    public AuthFailureResult recordAuthFailure(String clientIp) {
        String key = normalizeClientKey(clientIp);
        Instant now = clock.instant();
        long nowSec = now.getEpochSecond();

        if ((authOpCounter.incrementAndGet() & (SWEEP_INTERVAL_OPS - 1)) == 0) {
            synchronized (authCapacityLock) {
                sweepExpiredAuthLocked(now);
            }
        }

        AuthState state = getOrCreateAuthState(key, now);
        synchronized (state) {
            if (state.lockedUntil != null && !now.isBefore(state.lockedUntil)) {
                state.lockedUntil = null;
                state.consecutiveFailures = 0;
            } else if (state.lockedUntil == null && isAuthStateInactiveExpiredLocked(state, now)) {
                state.consecutiveFailures = 0;
            }
            state.lastActiveEpochSec = nowSec;
            if (state.lockedUntil != null) {
                int retryAfter = (int) Math.max(1L, Duration.between(now, state.lockedUntil).toSeconds());
                record429Event(key, authScopeLabel, now, state.lockedUntil);
                return new AuthFailureResult(true, 0, retryAfter);
            }
            state.consecutiveFailures++;
            int remaining = Math.max(0, maxAuthFailedAttempts - state.consecutiveFailures);
            if (state.consecutiveFailures >= maxAuthFailedAttempts) {
                state.lockedUntil = now.plus(authLockoutDuration);
                int retryAfter = (int) Math.max(1L, authLockoutDuration.toSeconds());
                record429Event(key, authScopeLabel, now, state.lockedUntil);
                return new AuthFailureResult(true, 0, retryAfter);
            }
            return new AuthFailureResult(false, remaining, 0);
        }
    }

    public int currentRemainingAttempts(String clientIp) {
        String key = normalizeClientKey(clientIp);
        AuthState state = authStates.get(key);
        if (state == null) {
            return maxAuthFailedAttempts;
        }
        Instant now = clock.instant();
        synchronized (state) {
            if (state.lockedUntil != null && now.isBefore(state.lockedUntil)) {
                return 0;
            }
            if (state.lockedUntil != null && !now.isBefore(state.lockedUntil)) {
                state.lockedUntil = null;
                state.consecutiveFailures = 0;
            } else if (isAuthStateInactiveExpiredLocked(state, now)) {
                state.consecutiveFailures = 0;
            }
            return Math.max(0, maxAuthFailedAttempts - state.consecutiveFailures);
        }
    }

    public void resetAuthFailures(String clientIp) {
        String key = normalizeClientKey(clientIp);
        AuthState state = authStates.remove(key);
        if (state != null) {
            synchronized (state) {
                state.consecutiveFailures = 0;
                state.lockedUntil = null;
            }
        }
    }

    /**
     * Unblocks an IP (or IPv6 {@code /64} prefix) across both global window counters and auth brute-force
     * lockouts, and clears its 429 entry.
     *
     * @return {@code true} if any state existed for this IP
     */
    public boolean unblockIp(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) {
            return false;
        }
        String key = normalizeClientKey(clientIp);
        boolean removed = false;
        if (globalBuckets.remove(key) != null) {
            removed = true;
        }
        if (pathQuotaBuckets.remove(key) != null) {
            removed = true;
        }
        AuthState state = authStates.remove(key);
        if (state != null) {
            synchronized (state) {
                state.consecutiveFailures = 0;
                state.lockedUntil = null;
            }
            removed = true;
        }
        if (recent429ByIp.remove(key) != null) {
            removed = true;
        }
        return removed;
    }

    /**
     * Forces a TTL sweep of both maps (also useful for deterministic unit testing).
     */
    public void evictExpiredNow() {
        Instant now = clock.instant();
        synchronized (globalCapacityLock) {
            sweepExpiredGlobalLocked(now.getEpochSecond());
        }
        synchronized (pathQuotaCapacityLock) {
            sweepExpiredPathQuotaLocked(now.getEpochSecond());
        }
        synchronized (authCapacityLock) {
            sweepExpiredAuthLocked(now);
        }
    }

    /**
     * Returns a snapshot of recent/active 429 rate-limited IPs ordered most-recent first.
     */
    public List<RateLimitRecord> listRateLimitedIps() {
        Instant now = clock.instant();
        List<RateLimitRecord> out = new ArrayList<>();
        for (RecentEvent ev : recent429ByIp.values()) {
            int remAuth = authLockoutRemainingSeconds(ev.ip());
            int remWindow = 0;
            if (ev.blockedUntil() != null && now.isBefore(ev.blockedUntil())) {
                Duration diff = Duration.between(now, ev.blockedUntil());
                long secs = diff.toSeconds();
                remWindow = (int) Math.max(1L, secs + (diff.toNanosPart() > 0 ? 1L : 0L));
            }
            int remaining = Math.max(remAuth, remWindow);
            out.add(new RateLimitRecord(ev.ip(), ev.scope(), ev.triggeredAt(), remaining, remaining > 0));
        }
        out.sort(Comparator.comparing(RateLimitRecord::lastTriggeredAt).reversed());
        return List.copyOf(out);
    }

    private WindowBucket getOrCreateGlobalBucket(String key, long nowSec) {
        return getOrCreateWindowBucket(globalBuckets, globalCapacityLock, key, nowSec);
    }

    private PathQuotaBucket getOrCreatePathQuotaBucket(String key, long nowSec) {
        PathQuotaBucket existing = pathQuotaBuckets.get(key);
        if (existing != null) {
            return existing;
        }
        synchronized (pathQuotaCapacityLock) {
            existing = pathQuotaBuckets.get(key);
            if (existing != null) {
                return existing;
            }
            if (pathQuotaBuckets.size() >= maxEntries) {
                sweepExpiredPathQuotaLocked(nowSec);
                if (pathQuotaBuckets.size() >= maxEntries) {
                    evictOldestPathQuotaLocked();
                }
            }
            PathQuotaBucket created = new PathQuotaBucket(nowSec);
            pathQuotaBuckets.put(key, created);
            return created;
        }
    }

    private void sweepExpiredPathQuotaLocked(long nowSec) {
        for (Map.Entry<String, PathQuotaBucket> entry : pathQuotaBuckets.entrySet()) {
            PathQuotaBucket b = entry.getValue();
            boolean expired;
            synchronized (b) {
                expired = b.windowStartEpochSec > 0L
                        && (nowSec - b.windowStartEpochSec) >= GLOBAL_WINDOW_SECONDS;
            }
            if (expired) {
                pathQuotaBuckets.remove(entry.getKey(), b);
            }
        }
    }

    private void evictOldestPathQuotaLocked() {
        int targetRemove = Math.max(1, Math.max(pathQuotaBuckets.size() - maxEntries + 1, maxEntries / 8));
        List<Map.Entry<String, Long>> normal = new ArrayList<>();
        List<Map.Entry<String, Long>> exhausted = new ArrayList<>();
        for (Map.Entry<String, PathQuotaBucket> e : pathQuotaBuckets.entrySet()) {
            PathQuotaBucket b = e.getValue();
            boolean isEx;
            long last;
            synchronized (b) {
                isEx = b.exhausted;
                last = b.lastActiveEpochSec;
            }
            if (isEx) {
                exhausted.add(Map.entry(e.getKey(), last));
            } else {
                normal.add(Map.entry(e.getKey(), last));
            }
        }
        // Tier 1: Always evict non-exhausted buckets first so attackers cannot flush rate-limited IPs (§2.5)
        if (!normal.isEmpty()) {
            normal.sort(Comparator.comparingLong(Map.Entry::getValue));
            int limit = Math.min(targetRemove, normal.size());
            for (int i = 0; i < limit; i++) {
                pathQuotaBuckets.remove(normal.get(i).getKey());
            }
        }
        if (pathQuotaBuckets.size() >= maxEntries && !exhausted.isEmpty()) {
            exhausted.sort(Comparator.comparingLong(Map.Entry::getValue));
            int needed = Math.min(Math.max(1, pathQuotaBuckets.size() - maxEntries + 1), exhausted.size());
            for (int i = 0; i < needed; i++) {
                pathQuotaBuckets.remove(exhausted.get(i).getKey());
            }
        }
    }

    private WindowBucket getOrCreateWindowBucket(
            ConcurrentHashMap<String, WindowBucket> map,
            Object capacityLock,
            String key,
            long nowSec
    ) {
        WindowBucket existing = map.get(key);
        if (existing != null) {
            return existing;
        }
        synchronized (capacityLock) {
            existing = map.get(key);
            if (existing != null) {
                return existing;
            }
            if (map.size() >= maxEntries) {
                sweepExpiredWindowMapLocked(map, nowSec);
                if (map.size() >= maxEntries) {
                    evictOldestWindowMapLocked(map);
                }
            }
            WindowBucket created = new WindowBucket(nowSec);
            map.put(key, created);
            return created;
        }
    }

    private AuthState getOrCreateAuthState(String key, Instant now) {
        AuthState existing = authStates.get(key);
        if (existing != null) {
            return existing;
        }
        synchronized (authCapacityLock) {
            existing = authStates.get(key);
            if (existing != null) {
                return existing;
            }
            if (authStates.size() >= maxEntries) {
                sweepExpiredAuthLocked(now);
                if (authStates.size() >= maxEntries) {
                    evictOldestAuthLocked(now);
                }
            }
            AuthState created = new AuthState(now.getEpochSecond());
            authStates.put(key, created);
            return created;
        }
    }

    private void sweepExpiredGlobalLocked(long nowSec) {
        sweepExpiredWindowMapLocked(globalBuckets, nowSec);
    }

    private void sweepExpiredWindowMapLocked(ConcurrentHashMap<String, WindowBucket> map, long nowSec) {
        for (Map.Entry<String, WindowBucket> entry : map.entrySet()) {
            WindowBucket b = entry.getValue();
            boolean expired;
            synchronized (b) {
                expired = b.windowStartEpochSec > 0L
                        && (nowSec - b.windowStartEpochSec) >= GLOBAL_WINDOW_SECONDS;
            }
            if (expired) {
                map.remove(entry.getKey(), b);
            }
        }
    }

    private void evictOldestWindowMapLocked(ConcurrentHashMap<String, WindowBucket> map) {
        int targetRemove = Math.max(1, Math.max(map.size() - maxEntries + 1, maxEntries / 8));
        List<Map.Entry<String, Long>> snapshot = new ArrayList<>(map.size());
        for (Map.Entry<String, WindowBucket> e : map.entrySet()) {
            snapshot.add(Map.entry(e.getKey(), e.getValue().lastActiveEpochSec));
        }
        snapshot.sort(Comparator.comparingLong(Map.Entry::getValue));
        int limit = Math.min(targetRemove, snapshot.size());
        for (int i = 0; i < limit; i++) {
            map.remove(snapshot.get(i).getKey());
        }
    }

    private void sweepExpiredAuthLocked(Instant now) {
        for (Map.Entry<String, AuthState> entry : authStates.entrySet()) {
            AuthState s = entry.getValue();
            boolean expired;
            synchronized (s) {
                if (s.lockedUntil != null && !now.isBefore(s.lockedUntil)) {
                    s.lockedUntil = null;
                    s.consecutiveFailures = 0;
                }
                expired = s.lockedUntil == null && isAuthStateInactiveExpiredLocked(s, now);
            }
            if (expired) {
                authStates.remove(entry.getKey(), s);
            }
        }
    }

    private void evictOldestAuthLocked(Instant now) {
        int targetRemove = Math.max(1, Math.max(authStates.size() - maxEntries + 1, maxEntries / 8));
        List<Map.Entry<String, Long>> unlocked = new ArrayList<>();
        List<LockedEntry> locked = new ArrayList<>();
        for (Map.Entry<String, AuthState> e : authStates.entrySet()) {
            AuthState s = e.getValue();
            Instant lockedUntil;
            long lastActive;
            synchronized (s) {
                lockedUntil = s.lockedUntil;
                lastActive = s.lastActiveEpochSec;
            }
            if (lockedUntil == null || !now.isBefore(lockedUntil)) {
                unlocked.add(Map.entry(e.getKey(), lastActive));
            } else {
                locked.add(new LockedEntry(e.getKey(), lockedUntil, lastActive));
            }
        }
        // Tier 1: always evict unlocked entries first (oldest lastActiveEpochSec first)
        if (!unlocked.isEmpty()) {
            unlocked.sort(Comparator.comparingLong(Map.Entry::getValue));
            int limit = Math.min(targetRemove, unlocked.size());
            for (int i = 0; i < limit; i++) {
                authStates.remove(unlocked.get(i).getKey());
            }
        }
        // Tier 2: only if ALL remaining entries are actively locked and map is still at/over capacity,
        // evict only the minimum required entries with earliest lockedUntil (closest to natural unlock).
        if (authStates.size() >= maxEntries && !locked.isEmpty()) {
            locked.sort(Comparator.comparing(LockedEntry::lockedUntil)
                    .thenComparingLong(LockedEntry::lastActiveEpochSec));
            int stillNeeded = Math.min(Math.max(1, authStates.size() - maxEntries + 1), locked.size());
            for (int i = 0; i < stillNeeded; i++) {
                authStates.remove(locked.get(i).key());
            }
        }
    }

    private record LockedEntry(String key, Instant lockedUntil, long lastActiveEpochSec) {
    }

    private static boolean isAuthStateInactiveExpiredLocked(AuthState state, Instant now) {
        if (state.consecutiveFailures == 0) {
            return true;
        }
        return !now.isBefore(Instant.ofEpochSecond(state.lastActiveEpochSec).plus(AUTH_INACTIVE_TTL));
    }

    private void record429Event(String ip, String scope, Instant now, Instant blockedUntil) {
        if (recent429ByIp.size() >= MAX_RECENT_EVENTS && !recent429ByIp.containsKey(ip)) {
            // Evict oldest entry to keep map bounded
            recent429ByIp.values().stream()
                    .min(Comparator.comparing(RecentEvent::triggeredAt))
                    .ifPresent(oldest -> recent429ByIp.remove(oldest.ip()));
        }
        recent429ByIp.put(ip, new RecentEvent(ip, scope, now, blockedUntil));
    }
}
