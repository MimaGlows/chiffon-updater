package dev.chiffonupdater.core.state;

import java.time.Instant;
import java.util.Objects;

/**
 * Restart loop guard state persisted in {@code .chiffon-state.json} (FR-5.8~5.11, A36).
 */
public record RestartAttemptRecord(
        String targetVersion,
        int attempts,
        Instant lastAttemptAt,
        String lastFailureCategory,
        String lastFailedPath,
        String lastErrorMessage
) {
    public RestartAttemptRecord {
        Objects.requireNonNull(targetVersion, "targetVersion");
        if (targetVersion.isBlank()) {
            throw new IllegalArgumentException("targetVersion must not be blank");
        }
        if (attempts < 0) {
            throw new IllegalArgumentException("attempts must not be negative");
        }
        Objects.requireNonNull(lastAttemptAt, "lastAttemptAt");
    }
}
