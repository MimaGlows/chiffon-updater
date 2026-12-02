package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.tx.CommitResult;
import dev.chiffonupdater.core.tx.RestartLoopGuard;

import java.util.Objects;

/**
 * Structured outcome of a {@link HelperRunner} execution.
 */
public record HelperExecutionResult(
        int exitCode,
        Status status,
        String targetVersion,
        CommitResult commitResult,
        RestartLoopGuard.RestartDecision restartDecision,
        boolean relaunchAttempted,
        boolean relaunchSucceeded,
        Long relaunchedPid,
        String relaunchError,
        String message
) {
    public static final int EXIT_OK = 0;
    public static final int EXIT_USAGE_ERROR = 2;
    public static final int EXIT_JOURNAL_MISSING = 3;
    public static final int EXIT_JOURNAL_ERROR = 4;
    public static final int EXIT_PID_WAIT_TIMEOUT = 10;
    public static final int EXIT_COMMIT_FAILED_RETRYABLE = 11;
    public static final int EXIT_CIRCUIT_BROKEN = 12;
    public static final int EXIT_ALREADY_LOCKED = 13;

    public enum Status {
        SUCCEEDED,
        USAGE_ERROR,
        JOURNAL_MISSING,
        JOURNAL_ERROR,
        PID_WAIT_TIMEOUT,
        COMMIT_FAILED_RETRYABLE,
        CIRCUIT_BROKEN,
        ALREADY_LOCKED,
        FATAL_ERROR
    }

    public HelperExecutionResult {
        Objects.requireNonNull(status, "status");
    }
}
