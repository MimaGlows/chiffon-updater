package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.RestartAttemptRecord;
import dev.chiffonupdater.core.state.StateStore;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Restart Loop Guard preventing infinite auto-restart cycles when committing the same target version
 * fails repeatedly (FR-5.8~5.11, A36).
 *
 * <p>Trips the circuit breaker once {@link #MAX_CONSECUTIVE_ATTEMPTS} (2) consecutive auto-restart attempts
 * fail for the same {@code targetVersion}. Closing the error UI preserves the counter; only an explicit
 * manual retry ({@link #resetOnManualRetry(Path)}) resets it to zero.
 */
public final class RestartLoopGuard {
    public static final int MAX_CONSECUTIVE_ATTEMPTS = 2;

    public record RestartDecision(
            boolean circuitBroken,
            String targetVersion,
            int attempts,
            int maxAttempts,
            CommitFailure lastFailure
    ) {
        public int remainingAttempts() {
            return Math.max(0, maxAttempts - attempts);
        }
    }

    private RestartLoopGuard() {
    }

    /**
     * Evaluates whether automatic restart is currently permitted for {@code targetVersion} given {@code state}.
     */
    public static RestartDecision evaluate(LocalState state, String targetVersion) {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(targetVersion, "targetVersion");

        Optional<RestartAttemptRecord> opt = state.restartAttempts();
        if (opt.isEmpty() || !targetVersion.equals(opt.get().targetVersion())) {
            return new RestartDecision(false, targetVersion, 0, MAX_CONSECUTIVE_ATTEMPTS, null);
        }
        RestartAttemptRecord rec = opt.get();
        CommitFailure restoredFailure = restoreFailure(rec);
        boolean tripped = rec.attempts() >= MAX_CONSECUTIVE_ATTEMPTS;
        return new RestartDecision(tripped, targetVersion, rec.attempts(), MAX_CONSECUTIVE_ATTEMPTS, restoredFailure);
    }

    /**
     * Records a failed commit/restart attempt for {@code targetVersion} into {@code .chiffon-state.json}
     * (without touching {@code installed_version}) and returns the resulting {@link RestartDecision}.
     */
    public static RestartDecision recordFailure(
            Path instanceRoot,
            String targetVersion,
            CommitFailure failure,
            Instant now
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(targetVersion, "targetVersion");
        Objects.requireNonNull(failure, "failure");
        Instant ts = now != null ? now : Instant.now();

        LocalState current = StateStore.load(instanceRoot).state();
        int nextAttempts = 1;
        if (current.restartAttempts().isPresent()
                && targetVersion.equals(current.restartAttempts().get().targetVersion())) {
            nextAttempts = current.restartAttempts().get().attempts() + 1;
        }

        RestartAttemptRecord updatedRecord = new RestartAttemptRecord(
                targetVersion,
                nextAttempts,
                ts,
                failure.category().name(),
                failure.offendingPath(),
                failure.messageZhCn()
        );
        StateStore.save(instanceRoot, current.withRestartAttempts(Optional.of(updatedRecord)));

        boolean tripped = nextAttempts >= MAX_CONSECUTIVE_ATTEMPTS;
        return new RestartDecision(tripped, targetVersion, nextAttempts, MAX_CONSECUTIVE_ATTEMPTS, failure);
    }

    /**
     * Resets {@code restart_attempts} in {@code .chiffon-state.json}. Must ONLY be called when the player
     * explicitly clicks "Retry" (FR-5.10), never when simply closing the error screen.
     */
    public static void resetOnManualRetry(Path instanceRoot) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        LocalState current = StateStore.load(instanceRoot).state();
        if (current.restartAttempts().isPresent() || current.sameVersionLoop().isPresent()) {
            LocalState cleared = current.withRestartAttempts(Optional.empty()).withSameVersionLoop(Optional.empty());
            boolean hasInstallMetadata = cleared.installedVersion() != null
                    || cleared.platform() != null
                    || cleared.indexHash() != null
                    || cleared.lastKeyId() != null
                    || cleared.sourceId() != null
                    || cleared.acceptedAgreementSha256() != null
                    || !cleared.managedFiles().isEmpty()
                    || cleared.ffmpeg().isPresent();
            if (hasInstallMetadata) {
                StateStore.save(instanceRoot, cleared);
            } else {
                java.nio.file.Files.deleteIfExists(StateStore.stateFilePath(instanceRoot));
                java.nio.file.Files.deleteIfExists(StateStore.stateBackupFilePath(instanceRoot));
            }
        }
    }

    private static CommitFailure restoreFailure(RestartAttemptRecord rec) {
        if (rec.lastFailureCategory() == null) {
            return null;
        }
        CommitFailureCategory cat;
        try {
            cat = CommitFailureCategory.valueOf(rec.lastFailureCategory());
        } catch (IllegalArgumentException e) {
            cat = CommitFailureCategory.IO_ERROR;
        }
        String msg = rec.lastErrorMessage() != null ? rec.lastErrorMessage() : cat.name();
        return new CommitFailure(cat, rec.lastFailedPath(), msg, msg, msg);
    }
}
