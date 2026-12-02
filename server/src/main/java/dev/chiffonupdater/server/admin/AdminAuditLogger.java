package dev.chiffonupdater.server.admin;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Append-only operation audit logger for the ops WebUI ({@code <dataDir>/admin-audit.log}).
 * Records UTC timestamp, resolved client IP, action type, and non-sensitive detail ONLY;
 * NEVER records plaintext passcodes, admin tokens, session IDs, or CDN secrets.
 */
public final class AdminAuditLogger {
    public static final String AUDIT_LOG_FILENAME = "admin-audit.log";

    private final Path logFile;
    private final Clock clock;
    private final Object writeLock = new Object();

    public AdminAuditLogger(Path dataDir, Clock clock) {
        Objects.requireNonNull(dataDir, "dataDir");
        this.logFile = dataDir.toAbsolutePath().normalize().resolve(AUDIT_LOG_FILENAME);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Path logFile() {
        return logFile;
    }

    public void record(String clientIp, String action, String outcome, String safeDetail) {
        Instant now = clock.instant();
        String line = now + " | ip=" + sanitize(clientIp)
                + " | action=" + sanitize(action)
                + " | outcome=" + sanitize(outcome)
                + (safeDetail != null && !safeDetail.isBlank() ? " | " + sanitize(safeDetail) : "")
                + "\n";
        synchronized (writeLock) {
            try {
                Path parent = logFile.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(
                        logFile,
                        line,
                        StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.APPEND,
                        StandardOpenOption.WRITE
                );
            } catch (IOException ignored) {
                // Best-effort audit persistence must never crash HTTP response handling
            }
        }
    }

    private static String sanitize(String value) {
        if (value == null || value.isBlank()) {
            return "-";
        }
        return value.replace('\r', ' ').replace('\n', ' ').replace('|', '/').trim();
    }
}
