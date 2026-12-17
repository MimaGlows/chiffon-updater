package dev.chiffonupdater.client.runtime;

import dev.chiffonupdater.client.port.ClientLogger;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Set;

/**
 * Redacted file + pluggable platform logger writing to {@code <instance>/logs/chiffon-updater.log}
 * (FR-3.11, FR-9.8, §12.4). Strictly zero SLF4J or loader imports.
 */
public final class UpdaterFileLogger implements ClientLogger {
    public static final String LOG_RELATIVE_PATH = "logs/chiffon-updater.log";
    private static volatile ClientLogger globalPlatformLogger = ClientLogger.noop();

    public static void installPlatformLogger(ClientLogger platformLogger) {
        globalPlatformLogger = platformLogger != null ? platformLogger : ClientLogger.noop();
    }

    private final Path logFile;
    private final ClientLogger platformLogger;

    public UpdaterFileLogger(Path instanceRoot) {
        this(instanceRoot, null);
    }

    public UpdaterFileLogger(Path instanceRoot, ClientLogger platformLogger) {
        this.logFile = instanceRoot.toAbsolutePath().normalize().resolve("logs").resolve("chiffon-updater.log");
        this.platformLogger = platformLogger;
    }

    public Path logFile() {
        return logFile;
    }

    public Path logsDir() {
        return logFile.getParent();
    }

    @Override
    public void info(String message) {
        write("INFO", message, Set.of());
    }

    public void info(String message, Set<String> extraRedactKeys) {
        write("INFO", message, extraRedactKeys);
    }

    @Override
    public void warn(String message) {
        write("WARN", message, Set.of());
    }

    @Override
    public void error(String message, Throwable cause) {
        error(message, cause, Set.of());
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
        ClientLogger sink = this.platformLogger != null ? this.platformLogger : globalPlatformLogger;
        if (sink != null) {
            try {
                switch (level) {
                    case "ERROR" -> sink.error("[ChiffonUpdater] " + safe, null);
                    case "WARN" -> sink.warn("[ChiffonUpdater] " + safe);
                    default -> sink.info("[ChiffonUpdater] " + safe);
                }
            } catch (Throwable ignored) {
                // Never crash updater due to platform logging bridge failure
            }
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
