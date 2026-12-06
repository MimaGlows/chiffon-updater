package dev.chiffonupdater.core.tx;

import java.util.List;
import java.util.Objects;

/**
 * Structured commit failure payload naming the exact offending file(s) and human-readable cause (FR-5.9, FR-5.11).
 */
public record CommitFailure(
        CommitFailureCategory category,
        String offendingPath,
        String messageZhCn,
        String messageEnUs,
        String technicalDetail,
        List<String> offendingPaths,
        int totalOffendingCount
) {
    public CommitFailure(
            CommitFailureCategory category,
            String offendingPath,
            String messageZhCn,
            String messageEnUs,
            String technicalDetail
    ) {
        this(
                category,
                offendingPath,
                messageZhCn,
                messageEnUs,
                technicalDetail,
                (offendingPath == null || offendingPath.isBlank()) ? List.of() : List.of(offendingPath),
                (offendingPath == null || offendingPath.isBlank()) ? 0 : 1
        );
    }

    public CommitFailure {
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(messageZhCn, "messageZhCn");
        Objects.requireNonNull(messageEnUs, "messageEnUs");
        offendingPaths = offendingPaths == null ? List.of() : List.copyOf(offendingPaths);
        totalOffendingCount = Math.max(totalOffendingCount, offendingPaths.size());
    }
}
