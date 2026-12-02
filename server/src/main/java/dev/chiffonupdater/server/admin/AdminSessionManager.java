package dev.chiffonupdater.server.admin;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pure in-memory session store for the ops WebUI.
 * All sessions use 256-bit high-entropy tokens, expire after 2 hours of inactivity,
 * and vanish automatically on server restart.
 */
public final class AdminSessionManager {
    public static final String SESSION_COOKIE_NAME = "chiffon_admin_sid";
    public static final Duration DEFAULT_IDLE_TIMEOUT = Duration.ofHours(2);
    private static final int MAX_ACTIVE_SESSIONS = 256;

    private static final class SessionEntry {
        final String clientIp;
        final String csrfToken;
        final Instant createdAt;
        volatile Instant lastAccessedAt;

        SessionEntry(String clientIp, String csrfToken, Instant now) {
            this.clientIp = clientIp;
            this.csrfToken = csrfToken;
            this.createdAt = now;
            this.lastAccessedAt = now;
        }
    }

    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, SessionEntry> sessions = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Duration idleTimeout;

    public AdminSessionManager(Clock clock) {
        this(clock, DEFAULT_IDLE_TIMEOUT);
    }

    public AdminSessionManager(Clock clock, Duration idleTimeout) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.idleTimeout = Objects.requireNonNull(idleTimeout, "idleTimeout");
    }

    public Duration idleTimeout() {
        return idleTimeout;
    }

    public String createSession(String clientIp) {
        Instant now = clock.instant();
        evictExpired(now);
        if (sessions.size() >= MAX_ACTIVE_SESSIONS) {
            // Evict least-recently-used session if cap reached
            sessions.entrySet().stream()
                    .min(Map.Entry.comparingByValue((a, b) -> a.lastAccessedAt.compareTo(b.lastAccessedAt)))
                    .ifPresent(oldest -> sessions.remove(oldest.getKey()));
        }
        byte[] raw = new byte[32];
        secureRandom.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        byte[] csrfRaw = new byte[32];
        secureRandom.nextBytes(csrfRaw);
        String csrfToken = Base64.getUrlEncoder().withoutPadding().encodeToString(csrfRaw);
        sessions.put(token, new SessionEntry(clientIp != null ? clientIp : "unknown", csrfToken, now));
        return token;
    }

    public String getCsrfToken(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        SessionEntry entry = sessions.get(sessionId);
        return entry != null ? entry.csrfToken : null;
    }

    public boolean verifyCsrfToken(String sessionId, String candidateCsrfToken) {
        if (sessionId == null || sessionId.isBlank() || candidateCsrfToken == null || candidateCsrfToken.isBlank()) {
            return false;
        }
        SessionEntry entry = sessions.get(sessionId);
        if (entry == null || entry.csrfToken == null) {
            return false;
        }
        return java.security.MessageDigest.isEqual(
                entry.csrfToken.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                candidateCsrfToken.trim().getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    public boolean validateAndTouch(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        SessionEntry entry = sessions.get(sessionId);
        if (entry == null) {
            return false;
        }
        Instant now = clock.instant();
        if (!now.isBefore(entry.lastAccessedAt.plus(idleTimeout))) {
            sessions.remove(sessionId, entry);
            return false;
        }
        entry.lastAccessedAt = now;
        return true;
    }

    public void invalidate(String sessionId) {
        if (sessionId != null && !sessionId.isBlank()) {
            sessions.remove(sessionId);
        }
    }

    public void clearAll() {
        sessions.clear();
    }

    private void evictExpired(Instant now) {
        sessions.entrySet().removeIf(e -> !now.isBefore(e.getValue().lastAccessedAt.plus(idleTimeout)));
    }
}
