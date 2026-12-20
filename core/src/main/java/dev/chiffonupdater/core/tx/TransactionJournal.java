package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.state.InstalledFfmpegRecord;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;
import dev.chiffonupdater.core.state.ManagedFileRecord;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Durable transaction journal written to {@code <instance>/.chiffon-journal.json} after staging succeeds
 * and before committing begins (FR-5.3~5.6, §12.4).
 *
 * <p>Self-contained so both POSIX in-process commit and the standalone Windows {@code helper} process
 * can execute, verify, resume after crash, and finalize {@code .chiffon-state.json} identically.
 */
public record TransactionJournal(
        int schemaVersion,
        String transactionId,
        String targetVersion,
        String platform,
        String indexHash,
        String keyId,
        Instant createdAt,
        int attempts,
        String stagingRelativeDir,
        List<JournalOperation> operations,
        Map<String, ManagedFileRecord> retainedManagedFiles,
        Optional<InstalledFfmpegRecord> retainedFfmpeg,
        String sourceId,
        List<BackupMove> backupMoves,
        Optional<InstalledMcefRuntimeRecord> retainedMcefRuntime,
        CommitPhase commitPhase,
        String rollbackFailureDetail,
        Set<Integer> mergedDirOpIndices
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    /**
     * Durable commit/rollback lifecycle phase persisted in {@code .chiffon-journal.json} so startup
     * recovery distinguishes pre-commit staging from an interrupted commit or failed rollback.
     */
    public enum CommitPhase {
        STAGED,
        COMMITTING,
        ROLLING_BACK,
        ROLLBACK_FAILED
    }

    public TransactionJournal(
            int schemaVersion,
            String transactionId,
            String targetVersion,
            String platform,
            String indexHash,
            String keyId,
            Instant createdAt,
            int attempts,
            String stagingRelativeDir,
            List<JournalOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles,
            Optional<InstalledFfmpegRecord> retainedFfmpeg,
            String sourceId,
            List<BackupMove> backupMoves,
            Optional<InstalledMcefRuntimeRecord> retainedMcefRuntime
    ) {
        this(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                sourceId,
                backupMoves,
                retainedMcefRuntime,
                CommitPhase.STAGED,
                null,
                Set.of()
        );
    }

    public TransactionJournal(
            int schemaVersion,
            String transactionId,
            String targetVersion,
            String platform,
            String indexHash,
            String keyId,
            Instant createdAt,
            int attempts,
            String stagingRelativeDir,
            List<JournalOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles,
            Optional<InstalledFfmpegRecord> retainedFfmpeg,
            String sourceId,
            List<BackupMove> backupMoves
    ) {
        this(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                sourceId,
                backupMoves,
                Optional.empty()
        );
    }

    public TransactionJournal(
            int schemaVersion,
            String transactionId,
            String targetVersion,
            String platform,
            String indexHash,
            String keyId,
            Instant createdAt,
            int attempts,
            String stagingRelativeDir,
            List<JournalOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles,
            Optional<InstalledFfmpegRecord> retainedFfmpeg,
            String sourceId
    ) {
        this(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                sourceId,
                List.of()
        );
    }

    public TransactionJournal(
            int schemaVersion,
            String transactionId,
            String targetVersion,
            String platform,
            String indexHash,
            String keyId,
            Instant createdAt,
            int attempts,
            String stagingRelativeDir,
            List<JournalOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles,
            Optional<InstalledFfmpegRecord> retainedFfmpeg
    ) {
        this(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                null,
                List.of()
        );
    }

    public TransactionJournal {
        if (schemaVersion <= 0) {
            throw new IllegalArgumentException("schemaVersion must be positive");
        }
        Objects.requireNonNull(transactionId, "transactionId");
        Objects.requireNonNull(targetVersion, "targetVersion");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(indexHash, "indexHash");
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(createdAt, "createdAt");
        if (attempts < 0) {
            throw new IllegalArgumentException("attempts must not be negative");
        }
        Objects.requireNonNull(stagingRelativeDir, "stagingRelativeDir");
        operations = List.copyOf(Objects.requireNonNull(operations, "operations"));
        retainedManagedFiles = Collections.unmodifiableMap(
                new LinkedHashMap<>(Objects.requireNonNull(retainedManagedFiles, "retainedManagedFiles"))
        );
        Objects.requireNonNull(retainedFfmpeg, "retainedFfmpeg");
        if (sourceId != null && sourceId.isBlank()) {
            sourceId = null;
        }
        backupMoves = List.copyOf(Objects.requireNonNullElse(backupMoves, List.of()));
        retainedMcefRuntime = Objects.requireNonNullElse(retainedMcefRuntime, Optional.empty());
        commitPhase = commitPhase != null ? commitPhase : CommitPhase.STAGED;
        if (rollbackFailureDetail != null && rollbackFailureDetail.isBlank()) {
            rollbackFailureDetail = null;
        }
        mergedDirOpIndices = mergedDirOpIndices == null || mergedDirOpIndices.isEmpty()
                ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(mergedDirOpIndices));
    }

    public TransactionJournal withIncrementedAttempts() {
        return new TransactionJournal(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts + 1,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                sourceId,
                backupMoves,
                retainedMcefRuntime,
                commitPhase,
                rollbackFailureDetail,
                mergedDirOpIndices
        );
    }

    public TransactionJournal withCommitPhase(CommitPhase nextPhase, String nextRollbackFailureDetail) {
        return new TransactionJournal(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                sourceId,
                backupMoves,
                retainedMcefRuntime,
                nextPhase,
                nextRollbackFailureDetail,
                mergedDirOpIndices
        );
    }

    public TransactionJournal withMergedDirOp(int opIndex) {
        if (mergedDirOpIndices.contains(opIndex)) {
            return this;
        }
        Set<Integer> next = new LinkedHashSet<>(mergedDirOpIndices);
        next.add(opIndex);
        return new TransactionJournal(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingRelativeDir,
                operations,
                retainedManagedFiles,
                retainedFfmpeg,
                sourceId,
                backupMoves,
                retainedMcefRuntime,
                commitPhase,
                rollbackFailureDetail,
                next
        );
    }
}
