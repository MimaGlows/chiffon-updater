package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.state.LocalState;

import java.util.Objects;

/**
 * Outcome of executing {@link TransactionCommitter#commit}.
 */
public record CommitResult(
        boolean succeeded,
        int committedOperations,
        int totalOperations,
        LocalState updatedState,
        CommitFailure failure
) {
    public static CommitResult success(int committedOperations, int totalOperations, LocalState updatedState) {
        Objects.requireNonNull(updatedState, "updatedState");
        return new CommitResult(true, committedOperations, totalOperations, updatedState, null);
    }

    public static CommitResult failure(int committedOperations, int totalOperations, CommitFailure failure) {
        Objects.requireNonNull(failure, "failure");
        return new CommitResult(false, committedOperations, totalOperations, null, failure);
    }
}
