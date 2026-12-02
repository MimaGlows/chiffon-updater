package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.progress.ChangeSummary;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Output of Phase 2 ({@code stage}): verified staged files on the same filesystem plus durable {@code .chiffon-journal.json}.
 */
public record StagedTransaction(
        TransactionJournal journal,
        Path journalPath,
        Path stagingDirectory,
        ChangeSummary updatedSummary,
        long totalStagedBytes
) {
    public StagedTransaction {
        Objects.requireNonNull(journal, "journal");
        Objects.requireNonNull(journalPath, "journalPath");
        Objects.requireNonNull(stagingDirectory, "stagingDirectory");
        Objects.requireNonNull(updatedSummary, "updatedSummary");
    }
}
