package dev.chiffonupdater.core.progress;

import java.time.Instant;
import java.util.Objects;

/**
 * Thread-safe, immutable progress snapshot consumable by UI render threads without locking (NFR-4).
 */
public record ProgressSnapshot(
        SyncPhase phase,
        String currentVersion,
        String targetVersion,
        ChangeSummary changeSummary,
        int totalItems,
        int completedItems,
        long totalBytes,
        long downloadedBytes,
        double bytesPerSecond,
        long estimatedRemainingSeconds,
        String currentItemPath,
        String statusMessage,
        Instant updatedAt
) {
    public ProgressSnapshot {
        Objects.requireNonNull(phase, "phase");
        Objects.requireNonNull(updatedAt, "updatedAt");
        statusMessage = statusMessage == null ? "" : statusMessage;
        if (totalItems < 0) {
            totalItems = 0;
        }
        if (completedItems < 0) {
            completedItems = 0;
        }
        if (downloadedBytes < 0) {
            downloadedBytes = 0;
        }
        if (bytesPerSecond < 0.0 || Double.isNaN(bytesPerSecond) || Double.isInfinite(bytesPerSecond)) {
            bytesPerSecond = 0.0;
        }
    }

    public static ProgressSnapshot idle() {
        return new ProgressSnapshot(
                SyncPhase.IDLE,
                null,
                null,
                null,
                0,
                0,
                -1L,
                0L,
                0.0,
                -1L,
                null,
                "",
                Instant.now()
        );
    }

    /**
     * Returns overall progress fraction in {@code [0.0, 1.0]}, preferring byte progress when known,
     * and falling back to item count progress.
     */
    public double fraction() {
        if (phase == SyncPhase.COMPLETED) {
            return 1.0;
        }
        if (totalBytes > 0) {
            return Math.min(1.0, Math.max(0.0, (double) downloadedBytes / (double) totalBytes));
        }
        if (totalItems > 0) {
            return Math.min(1.0, Math.max(0.0, (double) completedItems / (double) totalItems));
        }
        return 0.0;
    }

    public int percentInt() {
        return (int) Math.round(fraction() * 100.0);
    }
}
