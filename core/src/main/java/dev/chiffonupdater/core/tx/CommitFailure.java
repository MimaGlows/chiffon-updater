package dev.chiffonupdater.core.tx;

import java.util.Objects;

/**
 * Structured commit failure payload naming the exact offending file and human-readable cause (FR-5.9, FR-5.11).
 */
public record CommitFailure(
        CommitFailureCategory category,
        String offendingPath,
        String messageZhCn,
        String messageEnUs,
        String technicalDetail
) {
    public CommitFailure {
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(messageZhCn, "messageZhCn");
        Objects.requireNonNull(messageEnUs, "messageEnUs");
    }
}
