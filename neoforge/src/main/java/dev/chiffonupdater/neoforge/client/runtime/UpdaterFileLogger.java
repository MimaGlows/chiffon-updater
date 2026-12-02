package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Set;

/**
 * Redacted file + SLF4J logger writing to {@code <instance>/logs/chiffon-updater.log} (FR-3.11, FR-9.8, §12.4).
 */
public final class UpdaterFileLogger {
    public static final String LOG_RELATIVE_PATH = "logs/chiffon-updater.log";
    private static final Slf4jSink SLF4J = initSlf4jQuietly();

    private interface Slf4jSink {
        void log(String level, String safeMessage);
    }

    private static Slf4jSink initSlf4jQuietly() {
        try {
            Logger logger = LoggerFactory.getLogger("ChiffonUpdater");
            return (level, safe) -> {
                switch (level) {
                    case "ERROR" -> logger.error("[ChiffonUpdater] {}", safe);
                    case "WARN" -> logger.warn("[ChiffonUpdater] {}", safe);
                    default -> logger.info("[ChiffonUpdater] {}", safe);
                }
            };
        } catch (Throwable ignored) {
            // Pure-Java unit test classpath without SLF4J runtime
            return null;
        }
    }

    private final Path logFile;

    public UpdaterFileLogger(Path instanceRoot) {
        this.logFile = instanceRoot.toAbsolutePath().normalize().resolve("logs").resolve("chiffon-updater.log");
    }

    public Path logFile() {
        return logFile;
    }

    public Path logsDir() {
        return logFile.getParent();
    }

    public void info(String message) {
        write("INFO", message, Set.of());
    }

    public void info(String message, Set<String> extraRedactKeys) {
        write("INFO", message, extraRedactKeys);
    }

    public void warn(String message) {
        write("WARN", message, Set.of());
    }

    public void error(String message, Throwable cause, Set<String> extraRedactKeys) {
        StringBuilder sb = new StringBuilder(message == null ? "" : message);
        if (cause != null) {
            sb.append(" | ").append(cause.getClass().getSimpleName());
            if (cause.getMessage() != null && !cause.getMessage().isBlank()) {
                sb.append(": ").append(cause.getMessage());
            }
        }
        write("ERROR", sb.toString(), extraRedactKeys);
    }

    private synchronized void write(String level, String rawMessage, Set<String> extraRedactKeys) {
        String safe = SensitiveDataRedactor.redactText(rawMessage == null ? "" : rawMessage, extraRedactKeys);
        if (SLF4J != null) {
            SLF4J.log(level, safe);
        }
        String line = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS)
                + " [" + level + "] " + safe + System.lineSeparator();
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
            // Never crash updater due to log I/O
        }
    }
}
