package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.state.LocalState;

import java.nio.file.Path;
import java.util.Objects;

/**
 * End-to-end outcome of running {@link SyncEngine}.
 */
public record SyncResult(
        Status status,
        String targetVersion,
        ChangeSummary changeSummary,
        LocalState finalState,
        Path pendingJournalPath,
        CommitFailure commitFailure,
        RestartLoopGuard.RestartDecision restartDecision,
        boolean recoveredFromPendingJournal,
        ApplyMode applyMode
) {
    public enum Status {
        UP_TO_DATE,
        COMMITTED_IN_PROCESS,
        PENDING_HELPER_COMMIT,
        COMMIT_FAILED_RETRYABLE,
        CIRCUIT_BROKEN,
        CANCELLED
    }

    public SyncResult(
            Status status,
            String targetVersion,
            ChangeSummary changeSummary,
            LocalState finalState,
            Path pendingJournalPath,
            CommitFailure commitFailure,
            RestartLoopGuard.RestartDecision restartDecision,
            boolean recoveredFromPendingJournal
    ) {
        this(
                status,
                targetVersion,
                changeSummary,
                finalState,
                pendingJournalPath,
                commitFailure,
                restartDecision,
                recoveredFromPendingJournal,
                ApplyMode.RESTART
        );
    }

    public SyncResult {
        Objects.requireNonNull(status, "status");
        applyMode = applyMode != null ? applyMode : ApplyMode.RESTART;
    }

    public boolean requiresRestart() {
        return status == Status.PENDING_HELPER_COMMIT
                || (status == Status.COMMITTED_IN_PROCESS && applyMode.requiresRestart());
    }
}
