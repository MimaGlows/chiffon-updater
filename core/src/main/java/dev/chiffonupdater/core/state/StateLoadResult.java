package dev.chiffonupdater.core.state;

import java.util.Objects;

/**
 * Result of loading {@code .chiffon-state.json}, distinguishing valid state from missing or corrupt state (FR-9.6).
 */
public record StateLoadResult(
        LocalState state,
        Status status,
        String diagnosticMessage
) {
    public enum Status {
        LOADED,
        RECOVERED_FROM_BACKUP,
        MISSING,
        CORRUPT
    }

    public StateLoadResult {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(status, "status");
    }

    /**
     * Returns {@code true} only when state was validly loaded from disk and safe cleanup is permitted (FR-9.5, FR-9.6).
     */
    public boolean canTrustForCleanup() {
        return status == Status.LOADED;
    }
}
