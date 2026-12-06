package dev.chiffonupdater.core.state;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Tracks repeated successful commit+restart cycles for the exact same already-installed pack version
 * within a rolling time window, preventing infinite restart loops when a mod rewrites a managed config
 * file on startup (e.g., partial FancyMenu {@code options.txt} expanded on launch).
 */
public record SameVersionLoopRecord(
        String version,
        int cycles,
        Instant firstAt,
        Instant lastAt,
        List<String> offendingPaths,
        int totalOffendingCount
) {
    public static final int MAX_CYCLES = 2;
    public static final Duration WINDOW = Duration.ofMinutes(10);
    public static final int MAX_RECORDED_PATHS = 15;

    public SameVersionLoopRecord(
            String version,
            int cycles,
            Instant firstAt,
            Instant lastAt,
            List<String> offendingPaths
    ) {
        this(
                version,
                cycles,
                firstAt,
                lastAt,
                offendingPaths,
                offendingPaths == null ? 0 : offendingPaths.size()
        );
    }

    public SameVersionLoopRecord {
        Objects.requireNonNull(version, "version");
        if (cycles < 0) {
            throw new IllegalArgumentException("cycles must not be negative");
        }
        Objects.requireNonNull(firstAt, "firstAt");
        Objects.requireNonNull(lastAt, "lastAt");
        offendingPaths = offendingPaths == null ? List.of() : List.copyOf(offendingPaths);
        totalOffendingCount = Math.max(totalOffendingCount, offendingPaths.size());
    }

    public boolean isWithinWindow(Instant now) {
        Instant ref = now != null ? now : Instant.now();
        return !ref.isBefore(firstAt) && !Duration.between(firstAt, ref).minus(WINDOW).isPositive();
    }

    public boolean isTrippedFor(String targetVersion, Instant now) {
        return version.equals(targetVersion) && cycles >= MAX_CYCLES && isWithinWindow(now);
    }
}
