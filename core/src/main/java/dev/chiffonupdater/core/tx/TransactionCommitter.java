package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.progress.SyncPhase;
import dev.chiffonupdater.core.security.FfmpegBinaryAllowance;
import dev.chiffonupdater.core.security.McefRuntimeAllowance;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.InstalledFfmpegRecord;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.SameVersionLoopRecord;
import dev.chiffonupdater.core.state.StateStore;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Unified, idempotent, crash-resumable transaction committer shared by POSIX in-process commits
 * and the standalone Windows {@code helper} process (FR-5.4~5.7, FR-6.4, FR-7.5, FR-7.9, FR-7.10, A35, A38).
 *
 * <p>Key guarantees:
 * <ul>
 *   <li>Logs every operation to {@code <instance>/logs/chiffon-commit.log} with immediate flush (FR-5.7)</li>
 *   <li>Verifies every staged file's expected hash before moving it into place (FR-5.6)</li>
 *   <li>Resumes cleanly if an earlier commit crashed partway through (already-moved targets whose hash matches
 *       are recognized as {@code ALREADY_COMMITTED}, FR-5.4, A38)</li>
 *   <li>Grants POSIX {@code 755} permissions ONLY to verified FFmpeg binaries on macOS/Linux (FR-6.4, FR-7.6)</li>
 *   <li>Updates {@code .chiffon-state.json} and deletes {@code .chiffon-journal.json} ONLY after ALL operations
 *       succeed (FR-5.5)</li>
 * </ul>
 */
public final class TransactionCommitter {
    /**
     * Optional hook invoked before each operation (used in tests to deterministically simulate mid-commit crashes
     * or file locks without OS-specific flakiness).
     */
    @FunctionalInterface
    public interface OperationHook {
        void beforeOperation(int index, JournalOperation op) throws IOException;

        OperationHook NO_OP = (index, op) -> {};
    }

    private static final long[] DEFAULT_LOCK_RETRY_DELAYS_MS = {250L, 500L, 1000L, 2000L, 3000L, 3250L};

    private final PathSafetyPolicy pathPolicy;
    private final OperationHook operationHook;
    private final long[] lockRetryDelaysMs;

    public TransactionCommitter() {
        this(new PathSafetyPolicy(), OperationHook.NO_OP, DEFAULT_LOCK_RETRY_DELAYS_MS);
    }

    public TransactionCommitter(PathSafetyPolicy pathPolicy) {
        this(pathPolicy, OperationHook.NO_OP, DEFAULT_LOCK_RETRY_DELAYS_MS);
    }

    public TransactionCommitter(PathSafetyPolicy pathPolicy, OperationHook operationHook) {
        this(pathPolicy, operationHook, DEFAULT_LOCK_RETRY_DELAYS_MS);
    }

    public TransactionCommitter(PathSafetyPolicy pathPolicy, OperationHook operationHook, long[] lockRetryDelaysMs) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        this.operationHook = Objects.requireNonNull(operationHook, "operationHook");
        this.lockRetryDelaysMs = lockRetryDelaysMs != null ? lockRetryDelaysMs.clone() : DEFAULT_LOCK_RETRY_DELAYS_MS;
    }

    /**
     * Result of pre-flight verification of all staged artifacts referenced by a {@link TransactionJournal}.
     */
    public record StagingVerificationResult(
            boolean valid,
            int totalChecked,
            int invalidCount,
            CommitFailure firstFailure
    ) {
        public static StagingVerificationResult ok(int totalChecked) {
            return new StagingVerificationResult(true, totalChecked, 0, null);
        }

        public static StagingVerificationResult invalid(int totalChecked, int invalidCount, CommitFailure firstFailure) {
            return new StagingVerificationResult(false, totalChecked, invalidCount, firstFailure);
        }
    }

    /**
     * Verifies that every pending {@code REPLACE}, {@code REPLACE_EXECUTABLE}, and {@code REPLACE_DIR}
     * operation in {@code journal} either has an intact, hash-verified artifact in {@code .chiffon-staging}
     * or is already committed on disk with matching hash (crash-resume safe).
     *
     * <p>Never mutates any file in the instance or staging directory.
     */
    public StagingVerificationResult verifyStagingIntegrity(Path instanceRoot, TransactionJournal journal) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(journal, "journal");
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();

        try {
            resolveStagingChild(normalizedRoot, journal.stagingRelativeDir());
        } catch (Throwable error) {
            return StagingVerificationResult.invalid(
                    journal.operations().size(),
                    1,
                    CommitErrorClassifier.classify(error, journal.stagingRelativeDir())
            );
        }

        int checked = 0;
        int invalidCount = 0;
        CommitFailure firstFailure = null;

        for (JournalOperation op : journal.operations()) {
            if (op.type() == JournalOperation.Type.DELETE) {
                continue;
            }
            checked++;
            CommitFailure opFailure = verifySingleOpStagingOrAlreadyCommitted(normalizedRoot, op);
            if (opFailure != null) {
                invalidCount++;
                if (firstFailure == null) {
                    firstFailure = opFailure;
                }
            }
        }

        if (invalidCount > 0) {
            return StagingVerificationResult.invalid(checked, invalidCount, firstFailure);
        }
        return StagingVerificationResult.ok(checked);
    }

    private CommitFailure verifySingleOpStagingOrAlreadyCommitted(Path normalizedRoot, JournalOperation op) {
        try {
            if (op.type() == JournalOperation.Type.DELETE_MCEF_RUNTIME) {
                Path manifestPath = resolveStagingChild(normalizedRoot, op.manifestRelativePath());
                if (!Files.isRegularFile(manifestPath, LinkOption.NOFOLLOW_LINKS)) {
                    return CommitErrorClassifier.stagingMissing(
                            op.targetRelativePath(),
                            "MCEF uninstall manifest missing at " + manifestPath
                    );
                }
                try {
                    McefRuntimeCommitManifest.loadAndVerify(manifestPath, op.expectedHash());
                } catch (IOException e) {
                    return CommitErrorClassifier.stagingCorrupted(op.targetRelativePath(), op.expectedHash(), e.getMessage());
                }
                return null;
            }

            if (op.type() == JournalOperation.Type.REPLACE_MCEF_DIR) {
                Path targetDir = pathPolicy.resolveMcefRuntimeDirectory(normalizedRoot, op.targetRelativePath());
                Path stagedDir = resolveStagingChild(normalizedRoot, op.stagedRelativePath());
                Path manifestPath = resolveStagingChild(normalizedRoot, op.manifestRelativePath());
                if (!Files.isRegularFile(manifestPath, LinkOption.NOFOLLOW_LINKS)) {
                    return CommitErrorClassifier.stagingMissing(
                            op.targetRelativePath(),
                            "MCEF runtime commit manifest missing at " + manifestPath
                    );
                }
                McefRuntimeCommitManifest manifest;
                try {
                    manifest = McefRuntimeCommitManifest.loadAndVerify(manifestPath, op.expectedHash());
                } catch (IOException e) {
                    return CommitErrorClassifier.stagingCorrupted(op.targetRelativePath(), op.expectedHash(), e.getMessage());
                }
                if (Files.isDirectory(stagedDir, LinkOption.NOFOLLOW_LINKS)) {
                    for (McefRuntimeCommitManifest.FileEntry entry : manifest.entries()) {
                        Path stagedFile = pathPolicy.resolveInsideTrustedDir(stagedDir, entry.relativeSubpath());
                        if (!Files.isRegularFile(stagedFile, LinkOption.NOFOLLOW_LINKS)) {
                            return CommitErrorClassifier.stagingMissing(
                                    entry.targetRelativePath(),
                                    "Staged MCEF runtime file missing at " + stagedFile
                            );
                        }
                        String actual = HashUtil.sha256Hex(stagedFile);
                        if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                            return CommitErrorClassifier.stagingCorrupted(
                                    entry.targetRelativePath(),
                                    entry.sha256(),
                                    actual
                            );
                        }
                    }
                    if (manifest.stagedChecksumPath() != null && manifest.checksumFileSha256() != null) {
                        Path stagedCs = resolveStagingChild(normalizedRoot, manifest.stagedChecksumPath());
                        if (!Files.isRegularFile(stagedCs, LinkOption.NOFOLLOW_LINKS)) {
                            return CommitErrorClassifier.stagingMissing(
                                    manifest.checksumFile(),
                                    "Staged MCEF checksum file missing at " + stagedCs
                            );
                        }
                        String actualCs = HashUtil.sha256Hex(stagedCs);
                        if (!HashUtil.constantTimeEqualsHex(manifest.checksumFileSha256(), actualCs)) {
                            return CommitErrorClassifier.stagingCorrupted(
                                    manifest.checksumFile(),
                                    manifest.checksumFileSha256(),
                                    actualCs
                            );
                        }
                    }
                    return null;
                }
                if (Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                    for (McefRuntimeCommitManifest.FileEntry entry : manifest.entries()) {
                        Path targetFile = pathPolicy.resolveInsideTrustedDir(targetDir, entry.relativeSubpath());
                        if (!Files.isRegularFile(targetFile, LinkOption.NOFOLLOW_LINKS)) {
                            return CommitErrorClassifier.stagingMissing(
                                    entry.targetRelativePath(),
                                    "Staged MCEF directory missing at " + stagedDir + " and target file missing at " + targetFile
                            );
                        }
                        String actual = HashUtil.sha256Hex(targetFile);
                        if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                            return CommitErrorClassifier.stagingMissing(
                                    entry.targetRelativePath(),
                                    "Staged MCEF directory missing at " + stagedDir + " and target hash does not match"
                            );
                        }
                    }
                    return null;
                }
                return CommitErrorClassifier.stagingMissing(
                        op.targetRelativePath(),
                        "Staged MCEF runtime directory missing at " + stagedDir
                );
            }

            if (op.type() == JournalOperation.Type.REPLACE_DIR) {
                Path targetDir = pathPolicy.resolveManagedDirectory(normalizedRoot, op.targetRelativePath());
                Path stagedDir = resolveStagingChild(normalizedRoot, op.stagedRelativePath());
                Path manifestPath = resolveStagingChild(normalizedRoot, op.manifestRelativePath());
                if (!Files.isRegularFile(manifestPath, LinkOption.NOFOLLOW_LINKS)) {
                    return CommitErrorClassifier.stagingMissing(
                            op.targetRelativePath(),
                            "Extract directory manifest missing at " + manifestPath
                    );
                }
                ExtractDirManifest manifest;
                try {
                    manifest = ExtractDirManifest.loadAndVerify(manifestPath, op.expectedHash());
                } catch (IOException e) {
                    return CommitErrorClassifier.stagingCorrupted(op.targetRelativePath(), op.expectedHash(), e.getMessage());
                }
                String prefix = manifest.extractDir() + "/";
                if (Files.isDirectory(stagedDir, LinkOption.NOFOLLOW_LINKS)) {
                    for (ExtractDirManifest.FileEntry entry : manifest.entries()) {
                        String subRel = entry.targetRelativePath().substring(prefix.length());
                        Path stagedFile = pathPolicy.resolveInsideTrustedDir(stagedDir, subRel);
                        if (!Files.isRegularFile(stagedFile, LinkOption.NOFOLLOW_LINKS)) {
                            return CommitErrorClassifier.stagingMissing(
                                    entry.targetRelativePath(),
                                    "Staged extracted file missing at " + stagedFile
                            );
                        }
                        String actual = HashUtil.sha256Hex(stagedFile);
                        if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                            return CommitErrorClassifier.stagingCorrupted(
                                    entry.targetRelativePath(),
                                    entry.sha256(),
                                    actual
                            );
                        }
                    }
                    return null;
                }
                // Crash-resume check: all entries already committed at targetDir?
                if (Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                    for (ExtractDirManifest.FileEntry entry : manifest.entries()) {
                        String subRel = entry.targetRelativePath().substring(prefix.length());
                        Path targetFile = pathPolicy.resolveInsideTrustedDir(targetDir, subRel);
                        if (!Files.isRegularFile(targetFile, LinkOption.NOFOLLOW_LINKS)) {
                            return CommitErrorClassifier.stagingMissing(
                                    entry.targetRelativePath(),
                                    "Staged directory missing at " + stagedDir + " and target file missing at " + targetFile
                            );
                        }
                        String actual = HashUtil.sha256Hex(targetFile);
                        if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                            return CommitErrorClassifier.stagingMissing(
                                    entry.targetRelativePath(),
                                    "Staged directory missing at " + stagedDir + " and target hash does not match"
                            );
                        }
                    }
                    return null;
                }
                return CommitErrorClassifier.stagingMissing(
                        op.targetRelativePath(),
                        "Staged directory missing at " + stagedDir
                );
            }

            Path staged = resolveStagingChild(normalizedRoot, op.stagedRelativePath());
            Path target;
            if (op.type() == JournalOperation.Type.REPLACE_EXECUTABLE) {
                FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(op.targetRelativePath(), op.expectedHash());
                target = pathPolicy.resolveFfmpegBinary(normalizedRoot, op.targetRelativePath(), allowance, op.expectedHash());
            } else if (op.type() == JournalOperation.Type.UPDATE_MCEF_PROPERTIES) {
                target = pathPolicy.resolveMcefPropertiesFile(normalizedRoot);
            } else {
                target = pathPolicy.resolveManagedFile(normalizedRoot, op.targetRelativePath());
            }

            if (Files.isRegularFile(staged, LinkOption.NOFOLLOW_LINKS)) {
                String actualHash = HashUtil.hashHex(op.hashFormat(), staged);
                if (!HashUtil.constantTimeEqualsHex(op.expectedHash(), actualHash)) {
                    return CommitErrorClassifier.stagingCorrupted(op.targetRelativePath(), op.expectedHash(), actualHash);
                }
                return null;
            }
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                String actualTargetHash = HashUtil.hashHex(op.hashFormat(), target);
                if (HashUtil.constantTimeEqualsHex(op.expectedHash(), actualTargetHash)) {
                    return null;
                }
                return CommitErrorClassifier.stagingMissing(
                        op.targetRelativePath(),
                        "Staged file missing at " + staged + " and target hash does not match"
                );
            }
            return CommitErrorClassifier.stagingMissing(
                    op.targetRelativePath(),
                    "Staged file missing at " + staged
            );
        } catch (Throwable error) {
            return CommitErrorClassifier.classify(error, op.targetRelativePath());
        }
    }

    /**
     * Returns {@code true} if this transaction has already entered commit/rollback OR still has
     * non-empty backup artifacts inside {@code <staging>/rollback}. When {@code true}, callers MUST NOT
     * recursively discard the staging directory or journal even if staged artifacts are missing/corrupt.
     */
    public boolean hasCommittedOrRollbackState(Path instanceRoot, TransactionJournal journal) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(journal, "journal");
        if (journal.commitPhase() != TransactionJournal.CommitPhase.STAGED) {
            return true;
        }
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        try {
            Path rollbackDir = resolveStagingChild(normalizedRoot, journal.stagingRelativeDir() + "/rollback");
            return hasAnyEntries(rollbackDir);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /**
     * Outcome of attempting crash recovery when staging is missing/corrupted after commit had already
     * started or while {@code rollback/} backups remain on disk.
     */
    public record InterruptedRecoveryResult(
            boolean backupsRestored,
            boolean journalPreservedForRetry,
            CommitFailure failure
    ) {
    }

    /**
     * Attempts to restore any surviving backups from {@code <staging>/rollback} (and {@code backup_moves})
     * when startup recovery finds an interrupted commit whose staged files are missing or corrupted.
     *
     * <p>If any backup fails to restore, persists {@link TransactionJournal.CommitPhase#ROLLBACK_FAILED}
     * and preserves BOTH {@code .chiffon-journal.json} and {@code rollback/} intact for subsequent retry.
     * Never deletes un-restored backups.
     */
    public InterruptedRecoveryResult recoverOrPreserveInterruptedCommit(
            Path instanceRoot,
            TransactionJournal journal,
            CommitFailure stagingFailure
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(journal, "journal");
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        CommitFailure baseFailure = stagingFailure != null
                ? stagingFailure
                : CommitErrorClassifier.stagingMissing(journal.stagingRelativeDir(), "Interrupted commit has incomplete staging");

        List<String> rollbackErrors = new ArrayList<>();
        int restoredCount = 0;
        Path rollbackDir;
        try {
            rollbackDir = resolveStagingChild(normalizedRoot, journal.stagingRelativeDir() + "/rollback");
        } catch (RuntimeException e) {
            CommitFailure failure = CommitErrorClassifier.classify(e, journal.stagingRelativeDir());
            return new InterruptedRecoveryResult(false, true, failure);
        }

        try (CommitLogWriter log = CommitLogWriter.open(normalizedRoot)) {
            log.logEvent("INTERRUPTED_RECOVERY_START", "tx=" + journal.transactionId()
                    + " phase=" + journal.commitPhase()
                    + " detail=" + baseFailure.technicalDetail());

            TransactionJournal rollingBack = journal.withCommitPhase(TransactionJournal.CommitPhase.ROLLING_BACK, null);
            saveJournalQuietly(normalizedRoot, rollingBack, log);

            List<JournalOperation> ops = journal.operations();
            for (int idx = ops.size() - 1; idx >= 0; idx--) {
                JournalOperation op = ops.get(idx);
                try {
                    if (op.type() == JournalOperation.Type.REPLACE_DIR) {
                        Path backup = pathPolicy.resolveInsideTrustedDir(rollbackDir, "dir-" + idx);
                        if (Files.isDirectory(backup, LinkOption.NOFOLLOW_LINKS)) {
                            Path targetDir = pathPolicy.resolveManagedDirectory(normalizedRoot, op.targetRelativePath());
                            if (Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                                AtomicFileOps.deleteRecursivelyQuietly(targetDir);
                            }
                            AtomicFileOps.moveDirectoryAtomicallyWithFallback(backup, targetDir);
                            restoredCount++;
                            log.logEvent("INTERRUPTED_ROLLBACK", "opIndex=" + idx + " target=" + op.targetRelativePath() + " status=RESTORED");
                        }
                    } else if (op.type() == JournalOperation.Type.REPLACE_MCEF_DIR) {
                        Path backup = pathPolicy.resolveInsideTrustedDir(rollbackDir, "mcef-" + idx);
                        if (Files.isDirectory(backup, LinkOption.NOFOLLOW_LINKS)) {
                            Path targetDir = pathPolicy.resolveMcefRuntimeDirectory(normalizedRoot, op.targetRelativePath());
                            if (Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                                AtomicFileOps.deleteRecursivelyQuietly(targetDir);
                            }
                            AtomicFileOps.moveDirectoryAtomicallyWithFallback(backup, targetDir);
                            restoredCount++;
                            log.logEvent("INTERRUPTED_ROLLBACK", "opIndex=" + idx + " target=" + op.targetRelativePath() + " status=RESTORED");
                        }
                    } else if (op.type() == JournalOperation.Type.REPLACE
                            || op.type() == JournalOperation.Type.DELETE
                            || op.type() == JournalOperation.Type.REPLACE_EXECUTABLE
                            || op.type() == JournalOperation.Type.UPDATE_MCEF_PROPERTIES) {
                        Path backup = pathPolicy.resolveInsideTrustedDir(rollbackDir, Integer.toString(idx));
                        if (Files.exists(backup, LinkOption.NOFOLLOW_LINKS)) {
                            Path target;
                            if (op.type() == JournalOperation.Type.REPLACE_EXECUTABLE) {
                                FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(op.targetRelativePath(), op.expectedHash());
                                target = pathPolicy.resolveFfmpegBinary(normalizedRoot, op.targetRelativePath(), allowance, op.expectedHash());
                            } else if (op.type() == JournalOperation.Type.UPDATE_MCEF_PROPERTIES) {
                                target = pathPolicy.resolveMcefPropertiesFile(normalizedRoot);
                            } else {
                                target = pathPolicy.resolveManagedFile(normalizedRoot, op.targetRelativePath());
                            }
                            AtomicFileOps.moveAtomicallyVerifiedWithFallback(backup, target);
                            restoredCount++;
                            log.logEvent("INTERRUPTED_ROLLBACK", "opIndex=" + idx + " target=" + op.targetRelativePath() + " status=RESTORED");
                        }
                    }
                } catch (Throwable err) {
                    String errMsg = "op[" + idx + "] " + op.targetRelativePath() + ": " + err.getMessage();
                    rollbackErrors.add(errMsg);
                    log.logEvent("INTERRUPTED_ROLLBACK", "opIndex=" + idx + " target=" + op.targetRelativePath()
                            + " status=FAILED detail=" + err.getMessage());
                }
            }

            RollbackOutcome backupMoveOutcome = rollbackBackupMoves(normalizedRoot, journal.backupMoves(), log);
            rollbackErrors.addAll(backupMoveOutcome.errors());

            boolean leftoverBackups = hasAnyEntries(rollbackDir);
            if (!rollbackErrors.isEmpty() || leftoverBackups) {
                String detail = !rollbackErrors.isEmpty()
                        ? String.join("; ", rollbackErrors)
                        : "Unmapped backup artifacts remain in " + rollbackDir;
                TransactionJournal failedJournal = journal.withCommitPhase(TransactionJournal.CommitPhase.ROLLBACK_FAILED, detail);
                JournalStore.save(normalizedRoot, failedJournal);
                log.logEvent("INTERRUPTED_RECOVERY_END", "status=ROLLBACK_FAILED restored=" + restoredCount + " detail=" + detail);
                CommitFailure preservedFailure = new CommitFailure(
                        baseFailure.category(),
                        baseFailure.offendingPath(),
                        baseFailure.messageZhCn() + "（回滚恢复未完成，已保留 journal 与 rollback 备份供重试）",
                        baseFailure.messageEnUs() + " (rollback recovery incomplete; journal and rollback backups preserved for retry)",
                        baseFailure.technicalDetail() + " | rollback_failed=" + detail
                );
                return new InterruptedRecoveryResult(false, true, preservedFailure);
            }

            // All rollback backups have been cleanly restored and rollback/ is empty.
            // Quarantine the journal snapshot for audit instead of silently deleting evidence.
            deleteDirectoryIfEmptyQuietly(rollbackDir);
            quarantineInterruptedJournal(normalizedRoot, journal, log);
            log.logEvent("INTERRUPTED_RECOVERY_END", "status=RESTORED_AND_QUARANTINED restored=" + restoredCount);
            CommitFailure recoveredFailure = new CommitFailure(
                    baseFailure.category(),
                    baseFailure.offendingPath(),
                    baseFailure.messageZhCn() + "（已从 rollback 备份恢复原有文件并隔离留档）",
                    baseFailure.messageEnUs() + " (restored previous files from rollback backup and quarantined journal)",
                    baseFailure.technicalDetail()
            );
            return new InterruptedRecoveryResult(true, false, recoveredFailure);
        }
    }

    private void quarantineInterruptedJournal(Path normalizedRoot, TransactionJournal journal, CommitLogWriter log) {
        try {
            String safeTxId = journal.transactionId().replaceAll("[^A-Za-z0-9._-]", "_");
            Path quarantineDir = pathPolicy.resolveInsideTrustedDir(
                    normalizedRoot,
                    BackupMove.BACKUP_ROOT_DIR + "/interrupted-" + safeTxId
            );
            Files.createDirectories(quarantineDir);
            Path journalSrc = JournalStore.journalFilePath(normalizedRoot);
            if (Files.isRegularFile(journalSrc, LinkOption.NOFOLLOW_LINKS)) {
                Files.copy(journalSrc, quarantineDir.resolve(JournalStore.JOURNAL_FILENAME), StandardCopyOption.REPLACE_EXISTING);
            }
            JournalStore.delete(normalizedRoot);
            log.logEvent("INTERRUPTED_QUARANTINE", "dir=" + quarantineDir);
        } catch (IOException e) {
            try {
                log.logEvent("INTERRUPTED_QUARANTINE", "status=WARN detail=" + e.getMessage());
            } catch (IOException ignored) {
            }
        }
    }

    private static boolean hasAnyEntries(Path dir) {
        if (dir == null || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try (var stream = Files.list(dir)) {
            return stream.findAny().isPresent();
        } catch (IOException e) {
            // Fail-closed: if we cannot list rollback/, assume backups may exist.
            return true;
        }
    }

    /**
     * Loads {@code .chiffon-journal.json} from {@code instanceRoot} and commits it.
     */
    public CommitResult commitFromJournalFile(Path instanceRoot, ProgressTracker progress) throws IOException {
        Optional<TransactionJournal> loaded = JournalStore.load(instanceRoot);
        if (loaded.isEmpty()) {
            throw new IOException("No pending .chiffon-journal.json found in " + instanceRoot);
        }
        return commit(instanceRoot, loaded.get(), progress);
    }

    public CommitResult commit(Path instanceRoot, TransactionJournal journal, ProgressTracker progress) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(journal, "journal");

        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        RuntimePlatform platform = RuntimePlatform.fromManifestKey(journal.platform());
        List<JournalOperation> ops = journal.operations();
        int total = ops.size();

        // Increment attempt count in journal before executing so crash diagnostics know how many times commit ran
        TransactionJournal[] activeJournalRef = { journal.withIncrementedAttempts() };
        JournalStore.save(normalizedRoot, activeJournalRef[0]);

        if (progress != null) {
            progress.resetTransferCounters(total, -1L);
            progress.setPhase(SyncPhase.COMMITTING, "Committing update " + activeJournalRef[0].targetVersion());
        }

        Map<String, ManagedFileRecord> newManagedFiles = new LinkedHashMap<>(activeJournalRef[0].retainedManagedFiles());
        Optional<InstalledFfmpegRecord> newFfmpeg = activeJournalRef[0].retainedFfmpeg();
        Optional<InstalledMcefRuntimeRecord> newMcefRuntime = activeJournalRef[0].retainedMcefRuntime();

        int committedCount = 0;
        List<BackupMove> executedBackupMoves = new ArrayList<>();
        List<ExecutedOp> executedOps = new ArrayList<>();

        try (CommitLogWriter log = CommitLogWriter.open(normalizedRoot)) {
            log.logTransactionStart(activeJournalRef[0]);

            Path stagingDir;
            Path rollbackDir;
            try {
                stagingDir = resolveStagingChild(normalizedRoot, activeJournalRef[0].stagingRelativeDir());
                rollbackDir = resolveStagingChild(normalizedRoot, activeJournalRef[0].stagingRelativeDir() + "/rollback");
            } catch (Throwable error) {
                CommitFailure failure = CommitErrorClassifier.classify(error, activeJournalRef[0].stagingRelativeDir());
                log.logEvent("STAGING_CHECK", "staging=" + activeJournalRef[0].stagingRelativeDir()
                        + " status=FAILED detail=" + failure.category() + ": " + failure.technicalDetail());
                log.logTransactionEnd(activeJournalRef[0], "FAILED", failure.messageZhCn());
                return CommitResult.failure(0, total, failure);
            }

            // Pre-commit staging integrity gate: verify ALL staged artifacts exist and match their hashes
            // BEFORE moving any backup or mutating any live target file (prevents partial-commit rollbacks).
            StagingVerificationResult preCheck = verifyStagingIntegrity(normalizedRoot, activeJournalRef[0]);
            if (!preCheck.valid()) {
                CommitFailure failure = preCheck.firstFailure();
                log.logEvent("PRE_COMMIT_VERIFY", "checked=" + preCheck.totalChecked()
                        + " invalid=" + preCheck.invalidCount()
                        + " path=" + failure.offendingPath()
                        + " status=FAILED detail=" + failure.category() + ": " + failure.technicalDetail());
                log.logTransactionEnd(activeJournalRef[0], "FAILED", failure.messageZhCn());
                return CommitResult.failure(0, total, failure);
            }
            log.logEvent("PRE_COMMIT_VERIFY", "checked=" + preCheck.totalChecked() + " status=OK");

            // Persist COMMITTING phase before touching any live file or moving any backup so a crash
            // cannot be mistaken for an untouched pre-commit staging directory.
            if (activeJournalRef[0].commitPhase() != TransactionJournal.CommitPhase.COMMITTING) {
                activeJournalRef[0] = activeJournalRef[0].withCommitPhase(TransactionJournal.CommitPhase.COMMITTING, null);
                JournalStore.save(normalizedRoot, activeJournalRef[0]);
            }

            // Stage 11: Execute pre-commit legacy mod isolation backup_moves BEFORE committing new files.
            // If any backup move or subsequent operation fails, all executed backup_moves are rolled back to mods/.
            List<BackupMove> backupMoves = activeJournalRef[0].backupMoves();
            for (int b = 0; b < backupMoves.size(); b++) {
                BackupMove move = backupMoves.get(b);
                try {
                    Path sourcePath = pathPolicy.resolveManagedFile(normalizedRoot, move.sourceRelativePath());
                    Path targetPath = resolveBackupTarget(normalizedRoot, move.targetRelativePath());
                    if (Files.exists(sourcePath, LinkOption.NOFOLLOW_LINKS)) {
                        AtomicFileOps.moveAtomicallyVerifiedWithFallback(sourcePath, targetPath);
                        executedBackupMoves.add(move);
                        log.logEvent("BACKUP_MOVE", "[" + (b + 1) + "/" + backupMoves.size() + "] source="
                                + move.sourceRelativePath() + " target=" + move.targetRelativePath() + " status=MOVED");
                    } else if (Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                        executedBackupMoves.add(move);
                        log.logEvent("BACKUP_MOVE", "[" + (b + 1) + "/" + backupMoves.size() + "] source="
                                + move.sourceRelativePath() + " target=" + move.targetRelativePath() + " status=ALREADY_MOVED");
                    } else {
                        log.logEvent("BACKUP_MOVE", "[" + (b + 1) + "/" + backupMoves.size() + "] source="
                                + move.sourceRelativePath() + " target=" + move.targetRelativePath() + " status=SOURCE_MISSING_SKIPPED");
                    }
                } catch (Throwable error) {
                    CommitFailure failure = CommitErrorClassifier.classify(error, move.sourceRelativePath());
                    log.logEvent("BACKUP_MOVE", "[" + (b + 1) + "/" + backupMoves.size() + "] source="
                            + move.sourceRelativePath() + " status=FAILED detail=" + failure.category() + ": " + failure.technicalDetail());
                    CommitFailure finalFailure = rollbackAndPersistState(
                            normalizedRoot, activeJournalRef, executedOps, executedBackupMoves, rollbackDir, failure, log
                    );
                    log.logTransactionEnd(activeJournalRef[0], "FAILED", finalFailure.messageZhCn());
                    return CommitResult.failure(committedCount, total, finalFailure);
                }
            }

            for (int i = 0; i < total; i++) {
                JournalOperation op = ops.get(i);
                if (progress != null) {
                    progress.onItemStarted(op.targetRelativePath(), "Committing " + op.targetRelativePath());
                }

                try {
                    operationHook.beforeOperation(i, op);

                    switch (op.type()) {
                        case REPLACE -> {
                            ManagedFileRecord rec = commitReplace(normalizedRoot, rollbackDir, op, executedOps, log, i, total);
                            newManagedFiles.put(op.targetRelativePath(), rec);
                        }
                        case REPLACE_EXECUTABLE -> {
                            InstalledFfmpegRecord ffRec = commitReplaceExecutable(
                                    normalizedRoot,
                                    rollbackDir,
                                    platform,
                                    op,
                                    executedOps,
                                    log,
                                    i,
                                    total
                            );
                            newFfmpeg = Optional.of(ffRec);
                        }
                        case REPLACE_DIR -> commitReplaceDir(
                                normalizedRoot,
                                rollbackDir,
                                activeJournalRef,
                                op,
                                executedOps,
                                newManagedFiles,
                                log,
                                i,
                                total
                        );
                        case DELETE -> {
                            commitDelete(normalizedRoot, rollbackDir, op, executedOps, log, i, total);
                            newManagedFiles.remove(op.targetRelativePath());
                        }
                        case REPLACE_MCEF_DIR -> {
                            InstalledMcefRuntimeRecord mcefRec = commitReplaceMcefDir(
                                    normalizedRoot,
                                    rollbackDir,
                                    platform,
                                    op,
                                    executedOps,
                                    log,
                                    i,
                                    total
                            );
                            newMcefRuntime = Optional.of(mcefRec);
                        }
                        case DELETE_MCEF_RUNTIME -> {
                            commitDeleteMcefRuntime(normalizedRoot, rollbackDir, op, executedOps, log, i, total);
                            newMcefRuntime = Optional.empty();
                        }
                        case UPDATE_MCEF_PROPERTIES -> commitUpdateMcefProperties(
                                normalizedRoot,
                                rollbackDir,
                                op,
                                executedOps,
                                log,
                                i,
                                total
                        );
                    }

                    committedCount++;
                    if (progress != null) {
                        progress.onItemCompleted(op.targetRelativePath());
                    }
                } catch (CommitAbortException abort) {
                    CommitFailure failure = abort.failure();
                    log.logOperation(i, total, op, "FAILED", failure.category() + ": " + failure.technicalDetail());
                    CommitFailure finalFailure = rollbackAndPersistState(
                            normalizedRoot, activeJournalRef, executedOps, executedBackupMoves, rollbackDir, failure, log
                    );
                    log.logTransactionEnd(activeJournalRef[0], "FAILED", finalFailure.messageZhCn());
                    return CommitResult.failure(committedCount, total, finalFailure);
                } catch (Throwable error) {
                    CommitFailure failure = CommitErrorClassifier.classify(error, op.targetRelativePath());
                    log.logOperation(i, total, op, "FAILED", failure.category() + ": " + failure.technicalDetail());
                    CommitFailure finalFailure = rollbackAndPersistState(
                            normalizedRoot, activeJournalRef, executedOps, executedBackupMoves, rollbackDir, failure, log
                    );
                    log.logTransactionEnd(activeJournalRef[0], "FAILED", finalFailure.messageZhCn());
                    return CommitResult.failure(committedCount, total, finalFailure);
                }
            }

            // FR-5.5: Only after ALL operations succeed do we update .chiffon-state.json and remove journal.
            // Track repeated same-version replacement cycles so mod-rewritten configs cannot cause infinite restart loops.
            LocalState updatedState;
            try {
                LocalState previousState = StateStore.load(normalizedRoot).state();
                Optional<SameVersionLoopRecord> nextSameVersionLoop = computeNextSameVersionLoop(
                        previousState,
                        activeJournalRef[0].targetVersion(),
                        ops,
                        Instant.now()
                );

                String nextSourceId = activeJournalRef[0].sourceId() != null ? activeJournalRef[0].sourceId() : previousState.sourceId();
                String preservedAgreement = Objects.equals(nextSourceId, previousState.sourceId())
                        ? previousState.acceptedAgreementSha256()
                        : null;
                updatedState = new LocalState(
                        LocalState.CURRENT_SCHEMA_VERSION,
                        activeJournalRef[0].targetVersion(),
                        activeJournalRef[0].platform(),
                        activeJournalRef[0].indexHash(),
                        activeJournalRef[0].keyId(),
                        newManagedFiles,
                        newFfmpeg,
                        Optional.empty(), // Clear restart_attempts on successful commit
                        nextSameVersionLoop,
                        nextSourceId,
                        preservedAgreement,
                        newMcefRuntime
                );
                StateStore.save(normalizedRoot, updatedState);
            } catch (Throwable error) {
                CommitFailure failure = CommitErrorClassifier.classify(error, StateStore.STATE_FILENAME);
                log.logEvent("STATE_SAVE", "status=FAILED detail=" + failure.category() + ": " + failure.technicalDetail());
                CommitFailure finalFailure = rollbackAndPersistState(
                        normalizedRoot, activeJournalRef, executedOps, executedBackupMoves, rollbackDir, failure, log
                );
                log.logTransactionEnd(activeJournalRef[0], "FAILED", finalFailure.messageZhCn());
                return CommitResult.failure(committedCount, total, finalFailure);
            }

            JournalStore.delete(normalizedRoot);

            AtomicFileOps.deleteRecursivelyQuietly(rollbackDir);
            AtomicFileOps.deleteRecursivelyQuietly(stagingDir);

            log.logTransactionEnd(activeJournalRef[0], "SUCCEEDED", "committed=" + committedCount + "/" + total);
            return CommitResult.success(committedCount, total, updatedState);
        }
    }

    private ManagedFileRecord commitReplace(
            Path instanceRoot,
            Path rollbackDir,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        Path target = pathPolicy.resolveManagedFile(instanceRoot, op.targetRelativePath());
        Path staged = resolveStagingChild(instanceRoot, op.stagedRelativePath());

        if (Files.exists(staged, LinkOption.NOFOLLOW_LINKS)) {
            verifyStagedHash(staged, op);
            Path rollbackBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, Integer.toString(idx));
            boolean existedBefore = Files.exists(target, LinkOption.NOFOLLOW_LINKS);
            ExecutedOp record;
            if (existedBefore) {
                ensureUnlockedOnWindows(target);
                AtomicFileOps.moveAtomicallyVerifiedWithFallback(target, rollbackBackup);
                record = new ExecutedOp(idx, op, target, staged, rollbackBackup, true, false, false);
                executedOps.add(record);
            } else if (Files.exists(rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                record = new ExecutedOp(idx, op, target, staged, rollbackBackup, true, false, false);
                executedOps.add(record);
            } else {
                record = new ExecutedOp(idx, op, target, staged, null, false, false, false);
            }

            AtomicFileOps.moveAtomicallyWithFallback(staged, target);
            record.stagedMovedToTarget = true;
            if (!record.existedBefore) {
                executedOps.add(record);
            }
            log.logOperation(idx, total, op, "COMMITTED", null);
        } else {
            // Crash-resume check (FR-5.4, A38): was this item already moved before a previous hard crash?
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                String actualTargetHash = HashUtil.hashHex(op.hashFormat(), target);
                if (HashUtil.constantTimeEqualsHex(op.expectedHash(), actualTargetHash)) {
                    log.logOperation(idx, total, op, "ALREADY_COMMITTED", "Target already matches expected hash");
                } else {
                    throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                            op.targetRelativePath(),
                            "Staged file missing at " + staged + " and target hash does not match"
                    ));
                }
            } else {
                throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                        op.targetRelativePath(),
                        "Staged file missing at " + staged
                ));
            }
        }

        BasicFileAttributes attrs = Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return ManagedFileRecord.fromAttributes(attrs, op.hashFormat(), op.expectedHash());
    }

    private InstalledFfmpegRecord commitReplaceExecutable(
            Path instanceRoot,
            Path rollbackDir,
            RuntimePlatform platform,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(op.targetRelativePath(), op.expectedHash());
        Path target = pathPolicy.resolveFfmpegBinary(instanceRoot, op.targetRelativePath(), allowance, op.expectedHash());
        Path staged = resolveStagingChild(instanceRoot, op.stagedRelativePath());

        if (Files.exists(staged, LinkOption.NOFOLLOW_LINKS)) {
            verifyStagedHash(staged, op);
            Path rollbackBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, Integer.toString(idx));
            boolean existedBefore = Files.exists(target, LinkOption.NOFOLLOW_LINKS);
            ExecutedOp record;
            if (existedBefore) {
                ensureUnlockedOnWindows(target);
                AtomicFileOps.moveAtomicallyVerifiedWithFallback(target, rollbackBackup);
                record = new ExecutedOp(idx, op, target, staged, rollbackBackup, true, false, platform.isPosix());
                executedOps.add(record);
            } else if (Files.exists(rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                record = new ExecutedOp(idx, op, target, staged, rollbackBackup, true, false, platform.isPosix());
                executedOps.add(record);
            } else {
                record = new ExecutedOp(idx, op, target, staged, null, false, false, platform.isPosix());
            }

            AtomicFileOps.moveAtomicallyWithFallback(staged, target);
            record.stagedMovedToTarget = true;
            if (!record.existedBefore) {
                executedOps.add(record);
            }
            if (platform.isPosix()) {
                AtomicFileOps.setPosixExecutable755(target);
            }
            log.logOperation(idx, total, op, "COMMITTED_EXECUTABLE", "ffmpeg=" + op.ffmpegVersion());
        } else {
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                String actualTargetHash = HashUtil.sha256Hex(target);
                if (HashUtil.constantTimeEqualsHex(op.expectedHash(), actualTargetHash)) {
                    if (platform.isPosix()) {
                        AtomicFileOps.setPosixExecutable755(target);
                    }
                    log.logOperation(idx, total, op, "ALREADY_COMMITTED_EXECUTABLE", "ffmpeg=" + op.ffmpegVersion());
                } else {
                    throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                            op.targetRelativePath(),
                            "Staged FFmpeg missing at " + staged + " and target hash does not match"
                    ));
                }
            } else {
                throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                        op.targetRelativePath(),
                        "Staged FFmpeg missing at " + staged
                ));
            }
        }

        BasicFileAttributes attrs = Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return InstalledFfmpegRecord.fromAttributes(
                platform.manifestKey(),
                op.ffmpegVersion(),
                op.targetRelativePath(),
                attrs,
                op.expectedHash()
        );
    }

    private void commitDelete(
            Path instanceRoot,
            Path rollbackDir,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        Path target = pathPolicy.resolveManagedFile(instanceRoot, op.targetRelativePath());
        if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            log.logOperation(idx, total, op, "ALREADY_DELETED", null);
            return;
        }
        // Double-check local hash right before deleting so user modifications are never lost (FR-9.5)
        String actualHash = HashUtil.hashHex(op.hashFormat(), target);
        if (!HashUtil.constantTimeEqualsHex(op.expectedHash(), actualHash)) {
            log.logOperation(idx, total, op, "SKIPPED_USER_MODIFIED", "Local hash changed since plan");
            return;
        }
        // Move to <stagingDir>/rollback/<idx> instead of hard-deleting immediately so mid-commit failure can restore losslessly (P0-1)
        ensureUnlockedOnWindows(target);
        Path rollbackBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, Integer.toString(idx));
        AtomicFileOps.moveAtomicallyVerifiedWithFallback(target, rollbackBackup);
        executedOps.add(new ExecutedOp(idx, op, target, null, rollbackBackup, true, false, false));
        log.logOperation(idx, total, op, "DELETED", null);
    }

    private void commitReplaceDir(
            Path instanceRoot,
            Path rollbackDir,
            TransactionJournal[] activeJournalRef,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            Map<String, ManagedFileRecord> newManagedFiles,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        Path targetDir = pathPolicy.resolveManagedDirectory(instanceRoot, op.targetRelativePath());
        Path stagedDir = resolveStagingChild(instanceRoot, op.stagedRelativePath());
        Path manifestPath = resolveStagingChild(instanceRoot, op.manifestRelativePath());
        ExtractDirManifest manifest = ExtractDirManifest.loadAndVerify(manifestPath, op.expectedHash());
        String dirPrefix = manifest.extractDir() + "/";
        Path rollbackBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, "dir-" + idx);
        Set<String> newPaths = new HashSet<>(manifest.entries().size());
        for (ExtractDirManifest.FileEntry entry : manifest.entries()) {
            newPaths.add(entry.targetRelativePath());
        }

        if (Files.isDirectory(stagedDir, LinkOption.NOFOLLOW_LINKS)) {
            boolean existedBefore = Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS);
            ExecutedOp record;
            if (existedBefore) {
                AtomicFileOps.moveDirectoryAtomicallyWithFallback(targetDir, rollbackBackup);
                record = new ExecutedOp(idx, op, targetDir, stagedDir, rollbackBackup, true, false, false);
                executedOps.add(record);
            } else if (Files.exists(rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                record = new ExecutedOp(idx, op, targetDir, stagedDir, rollbackBackup, true, false, false);
                executedOps.add(record);
            } else {
                record = new ExecutedOp(idx, op, targetDir, stagedDir, null, false, false, false);
            }

            // Phase 1: move staged directory into place.
            AtomicFileOps.moveDirectoryAtomicallyWithFallback(stagedDir, targetDir);
            record.stagedMovedToTarget = true;
            if (!record.existedBefore) {
                executedOps.add(record);
            }

            // Phase 2: idempotently preserve untracked/user-modified files from rollback backup
            // and persist completion in .chiffon-journal.json BEFORE any backup cleanup can occur (FR-9.5 / FR-9.6).
            if (record.existedBefore && record.rollbackBackup != null
                    && Files.isDirectory(record.rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                int preservedUserFiles = preserveUntrackedOrModifiedFilesFromBackup(
                        record.rollbackBackup,
                        targetDir,
                        dirPrefix,
                        newPaths,
                        manifest
                );
                if (preservedUserFiles > 0) {
                    record.userFilesMerged = true;
                }
                activeJournalRef[0] = activeJournalRef[0].withMergedDirOp(idx);
                JournalStore.save(instanceRoot, activeJournalRef[0]);
            }
            log.logOperation(idx, total, op, "COMMITTED_DIR", "files=" + manifest.entries().size());
        } else if (Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
            // Crash-resume check: verify all manifest entries are actually present with expected hashes.
            for (ExtractDirManifest.FileEntry entry : manifest.entries()) {
                String subRel = entry.targetRelativePath().substring(dirPrefix.length());
                Path targetFile = pathPolicy.resolveInsideTrustedDir(targetDir, subRel);
                if (!Files.isRegularFile(targetFile, LinkOption.NOFOLLOW_LINKS)) {
                    throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                            entry.targetRelativePath(),
                            "Staged directory missing at " + stagedDir + " and target file missing at " + targetFile
                    ));
                }
                String actual = HashUtil.sha256Hex(targetFile);
                if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                    throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                            entry.targetRelativePath(),
                            "Staged directory missing at " + stagedDir + " and target hash does not match"
                    ));
                }
            }

            // Phase 2 recovery: NEVER skip user-file merge merely because release files match in targetDir.
            // If rollbackBackup still exists and Phase 2 merge was not yet durably persisted, run it idempotently now.
            if (Files.isDirectory(rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                ExecutedOp resumedRecord = new ExecutedOp(idx, op, targetDir, stagedDir, rollbackBackup, true, true, false);
                resumedRecord.userFilesMerged = activeJournalRef[0].mergedDirOpIndices().contains(idx);
                executedOps.add(resumedRecord);
                if (!activeJournalRef[0].mergedDirOpIndices().contains(idx)) {
                    int preservedUserFiles = preserveUntrackedOrModifiedFilesFromBackup(
                            rollbackBackup,
                            targetDir,
                            dirPrefix,
                            newPaths,
                            manifest
                    );
                    if (preservedUserFiles > 0) {
                        resumedRecord.userFilesMerged = true;
                    }
                    activeJournalRef[0] = activeJournalRef[0].withMergedDirOp(idx);
                    JournalStore.save(instanceRoot, activeJournalRef[0]);
                    log.logOperation(idx, total, op, "RESUMED_DIR_USER_FILES_MERGED",
                            "files=" + manifest.entries().size() + " preserved=" + preservedUserFiles);
                } else {
                    log.logOperation(idx, total, op, "ALREADY_COMMITTED_DIR", "files=" + manifest.entries().size());
                }
            } else {
                log.logOperation(idx, total, op, "ALREADY_COMMITTED_DIR", "files=" + manifest.entries().size());
            }
        } else {
            throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                    op.targetRelativePath(),
                    "Staged directory missing at " + stagedDir
            ));
        }

        // Remove stale entries under dirPrefix and record freshly committed extracted files
        newManagedFiles.keySet().removeIf(k -> k.startsWith(dirPrefix));
        for (ExtractDirManifest.FileEntry entry : manifest.entries()) {
            String subRel = entry.targetRelativePath().substring(dirPrefix.length());
            Path committedFile = pathPolicy.resolveInsideTrustedDir(targetDir, subRel);
            BasicFileAttributes attrs = Files.readAttributes(committedFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            newManagedFiles.put(
                    entry.targetRelativePath(),
                    ManagedFileRecord.fromAttributes(attrs, dev.chiffonupdater.core.crypto.HashAlgorithm.SHA256, entry.sha256())
            );
        }
    }

    private InstalledMcefRuntimeRecord commitReplaceMcefDir(
            Path instanceRoot,
            Path rollbackDir,
            RuntimePlatform platform,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        Path targetDir = pathPolicy.resolveMcefRuntimeDirectory(instanceRoot, op.targetRelativePath());
        Path stagedDir = resolveStagingChild(instanceRoot, op.stagedRelativePath());
        Path manifestPath = resolveStagingChild(instanceRoot, op.manifestRelativePath());
        McefRuntimeCommitManifest manifest = McefRuntimeCommitManifest.loadAndVerify(manifestPath, op.expectedHash());

        McefRuntimeAllowance allowance = new McefRuntimeAllowance(
                manifest.targetDir(),
                Optional.ofNullable(manifest.checksumFile()),
                manifest.archiveSha256(),
                manifest.requiredFiles()
        );

        Path checksumTarget = manifest.checksumFile() != null
                ? pathPolicy.resolveMcefRuntimeFile(instanceRoot, manifest.checksumFile(), allowance)
                : null;
        Path stagedChecksum = manifest.stagedChecksumPath() != null
                ? resolveStagingChild(instanceRoot, manifest.stagedChecksumPath())
                : null;

        if (Files.isDirectory(stagedDir, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                ensureDirectoryFilesUnlockedOnWindows(targetDir);
            }
            if (checksumTarget != null && Files.exists(checksumTarget, LinkOption.NOFOLLOW_LINKS)) {
                ensureUnlockedOnWindows(checksumTarget);
            }

            Path rollbackDirBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, "mcef-dir-" + idx);
            boolean existedBefore = Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS);
            ExecutedOp record;
            if (existedBefore) {
                AtomicFileOps.moveDirectoryAtomicallyWithFallback(targetDir, rollbackDirBackup);
                record = new ExecutedOp(idx, op, targetDir, stagedDir, rollbackDirBackup, true, false, false);
                executedOps.add(record);
            } else if (Files.exists(rollbackDirBackup, LinkOption.NOFOLLOW_LINKS)) {
                record = new ExecutedOp(idx, op, targetDir, stagedDir, rollbackDirBackup, true, false, false);
                executedOps.add(record);
            } else {
                record = new ExecutedOp(idx, op, targetDir, stagedDir, null, false, false, false);
            }

            AtomicFileOps.moveDirectoryAtomicallyWithFallback(stagedDir, targetDir);
            record.stagedMovedToTarget = true;
            if (!record.existedBefore) {
                executedOps.add(record);
            }

            if (platform.isPosix()) {
                for (McefRuntimeCommitManifest.FileEntry entry : manifest.entries()) {
                    if (entry.posixExecutable()) {
                        Path liveFile = pathPolicy.resolveInsideTrustedDir(targetDir, entry.relativeSubpath());
                        if (Files.isRegularFile(liveFile, LinkOption.NOFOLLOW_LINKS)) {
                            AtomicFileOps.setPosixExecutable755(liveFile);
                        }
                    }
                }
            }

            // Write checksum_file LAST, strictly after all runtime files are committed in place
            if (checksumTarget != null && stagedChecksum != null && Files.isRegularFile(stagedChecksum, LinkOption.NOFOLLOW_LINKS)) {
                if (manifest.checksumFileSha256() != null) {
                    String actualCs = HashUtil.sha256Hex(stagedChecksum);
                    if (!HashUtil.constantTimeEqualsHex(manifest.checksumFileSha256(), actualCs)) {
                        throw new CommitAbortException(CommitErrorClassifier.stagingCorrupted(
                                manifest.checksumFile(),
                                manifest.checksumFileSha256(),
                                actualCs
                        ));
                    }
                }
                record.secondaryTarget = checksumTarget;
                record.secondaryStaged = stagedChecksum;
                Path rollbackCsBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, "mcef-cs-" + idx);
                if (Files.exists(checksumTarget, LinkOption.NOFOLLOW_LINKS)) {
                    AtomicFileOps.moveAtomicallyVerifiedWithFallback(checksumTarget, rollbackCsBackup);
                    record.secondaryRollbackBackup = rollbackCsBackup;
                    record.secondaryExistedBefore = true;
                }
                AtomicFileOps.moveAtomicallyWithFallback(stagedChecksum, checksumTarget);
                record.secondaryMovedToTarget = true;
            }
            log.logOperation(idx, total, op, "COMMITTED_MCEF_DIR", "version=" + manifest.version()
                    + " files=" + manifest.entries().size());
        } else if (Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
            if (checksumTarget != null && stagedChecksum != null && Files.isRegularFile(stagedChecksum, LinkOption.NOFOLLOW_LINKS)) {
                AtomicFileOps.moveAtomicallyWithFallback(stagedChecksum, checksumTarget);
            }
            log.logOperation(idx, total, op, "ALREADY_COMMITTED_MCEF_DIR", "version=" + manifest.version());
        } else {
            throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                    op.targetRelativePath(),
                    "Staged MCEF runtime directory missing at " + stagedDir
            ));
        }

        return manifest.toInstalledRecord();
    }

    private void commitDeleteMcefRuntime(
            Path instanceRoot,
            Path rollbackDir,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        Path manifestPath = resolveStagingChild(instanceRoot, op.manifestRelativePath());
        McefRuntimeCommitManifest manifest = McefRuntimeCommitManifest.loadAndVerify(manifestPath, op.expectedHash());
        Path targetDir = pathPolicy.resolveMcefRuntimeDirectory(instanceRoot, manifest.targetDir());
        McefRuntimeAllowance allowance = manifest.requiredFiles().isEmpty()
                ? null
                : new McefRuntimeAllowance(
                manifest.targetDir(),
                Optional.ofNullable(manifest.checksumFile()),
                manifest.archiveSha256(),
                manifest.requiredFiles()
        );

        Path rollbackDeleteRoot = pathPolicy.resolveInsideTrustedDir(rollbackDir, "mcef-del-" + idx);
        ExecutedOp record = new ExecutedOp(idx, op, targetDir, null, rollbackDeleteRoot, true, false, false);
        List<MovedBackupPair> movedPairs = new ArrayList<>();
        record.deletedFilePairs = movedPairs;
        executedOps.add(record);

        List<String> filesToDelete = new ArrayList<>(manifest.managedFilesToDelete());
        if (manifest.checksumFile() != null && !filesToDelete.contains(manifest.checksumFile())) {
            filesToDelete.add(manifest.checksumFile());
        }

        int fileSeq = 0;
        for (String relPath : filesToDelete) {
            Path liveFile = allowance != null
                    ? pathPolicy.resolveMcefRuntimeFile(instanceRoot, relPath, allowance)
                    : pathPolicy.resolveInsideTrustedDir(instanceRoot, pathPolicy.validateMcefLibraryPath(relPath));
            if (!Files.exists(liveFile, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isRegularFile(liveFile, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            ensureUnlockedOnWindows(liveFile);
            Path backupFile = pathPolicy.resolveInsideTrustedDir(rollbackDeleteRoot, "f-" + (fileSeq++));
            AtomicFileOps.moveAtomicallyVerifiedWithFallback(liveFile, backupFile);
            movedPairs.add(new MovedBackupPair(liveFile, backupFile));
        }

        // Remove empty subdirectories inside targetDir and targetDir itself ONLY if completely empty
        // (never deletes non-Chiffon user files!).
        pruneEmptyDirectoriesUnder(targetDir);
        log.logOperation(idx, total, op, "DELETED_MCEF_RUNTIME", "deleted=" + movedPairs.size());
    }

    private void commitUpdateMcefProperties(
            Path instanceRoot,
            Path rollbackDir,
            JournalOperation op,
            List<ExecutedOp> executedOps,
            CommitLogWriter log,
            int idx,
            int total
    ) throws IOException {
        Path target = pathPolicy.resolveMcefPropertiesFile(instanceRoot);
        Path staged = resolveStagingChild(instanceRoot, op.stagedRelativePath());

        if (Files.exists(staged, LinkOption.NOFOLLOW_LINKS)) {
            verifyStagedHash(staged, op);
            Path rollbackBackup = pathPolicy.resolveInsideTrustedDir(rollbackDir, Integer.toString(idx));
            boolean existedBefore = Files.exists(target, LinkOption.NOFOLLOW_LINKS);
            ExecutedOp record;
            if (existedBefore) {
                ensureUnlockedOnWindows(target);
                AtomicFileOps.moveAtomicallyVerifiedWithFallback(target, rollbackBackup);
                record = new ExecutedOp(idx, op, target, staged, rollbackBackup, true, false, false);
                executedOps.add(record);
            } else if (Files.exists(rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                record = new ExecutedOp(idx, op, target, staged, rollbackBackup, true, false, false);
                executedOps.add(record);
            } else {
                record = new ExecutedOp(idx, op, target, staged, null, false, false, false);
            }
            AtomicFileOps.moveAtomicallyWithFallback(staged, target);
            record.stagedMovedToTarget = true;
            if (!record.existedBefore) {
                executedOps.add(record);
            }
            log.logOperation(idx, total, op, "UPDATED_MCEF_PROPERTIES", null);
        } else if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            String actualTargetHash = HashUtil.hashHex(op.hashFormat(), target);
            if (HashUtil.constantTimeEqualsHex(op.expectedHash(), actualTargetHash)) {
                log.logOperation(idx, total, op, "ALREADY_UPDATED_MCEF_PROPERTIES", null);
            } else {
                throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                        op.targetRelativePath(),
                        "Staged mcef.properties missing at " + staged + " and target hash does not match"
                ));
            }
        } else {
            throw new CommitAbortException(CommitErrorClassifier.stagingMissing(
                    op.targetRelativePath(),
                    "Staged mcef.properties missing at " + staged
            ));
        }
    }

    private void ensureDirectoryFilesUnlockedOnWindows(Path dir) throws IOException {
        if (!IS_WINDOWS_HOST || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        List<Path> files = new ArrayList<>();
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (!Files.isSymbolicLink(file) && attrs.isRegularFile()) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        for (Path file : files) {
            ensureUnlockedOnWindows(file);
        }
    }

    private static void pruneEmptyDirectoriesUnder(Path dir) {
        if (dir == null || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (var stream = Files.walk(dir)) {
            List<Path> dirs = stream
                    .filter(p -> Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS))
                    .sorted(java.util.Comparator.reverseOrder())
                    .toList();
            for (Path d : dirs) {
                deleteDirectoryIfEmptyQuietly(d);
            }
        } catch (IOException ignored) {
        }
    }

    private int preserveUntrackedOrModifiedFilesFromBackup(
            Path rollbackBackupDir,
            Path liveTargetDir,
            String dirPrefix,
            Set<String> newExtractedPaths,
            ExtractDirManifest manifest
    ) throws IOException {
        final int[] copiedCount = {0};
        Files.walkFileTree(rollbackBackupDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(file) || !attrs.isRegularFile()) {
                    return FileVisitResult.CONTINUE;
                }
                Path rel = rollbackBackupDir.relativize(file);
                StringBuilder sub = new StringBuilder();
                for (int i = 0; i < rel.getNameCount(); i++) {
                    if (i > 0) {
                        sub.append('/');
                    }
                    sub.append(rel.getName(i));
                }
                String subRel = sub.toString();
                String fullManagedRel = dirPrefix + subRel;
                if (newExtractedPaths.contains(fullManagedRel)) {
                    return FileVisitResult.CONTINUE;
                }
                // If previous state was invalid (missing/corrupt), NEVER delete anything — preserve all existing files (FR-9.6).
                // If previous state was valid, preserve any file not previously managed OR modified by the user (FR-9.5).
                boolean shouldPreserve = true;
                if (manifest.stateWasValid()) {
                    ExtractDirManifest.PreviousHash prev = manifest.previousManaged().get(fullManagedRel);
                    if (prev != null) {
                        String actualHash = HashUtil.hashHex(prev.hashFormat(), file);
                        if (HashUtil.constantTimeEqualsHex(prev.hash(), actualHash)) {
                            shouldPreserve = false;
                        }
                    }
                }
                if (shouldPreserve) {
                    Path dest = pathPolicy.resolveInsideTrustedDir(liveTargetDir, subRel);
                    if (dest.getParent() != null) {
                        Files.createDirectories(dest.getParent());
                    }
                    Files.copy(file, dest, StandardCopyOption.REPLACE_EXISTING);
                    copiedCount[0]++;
                }
                return FileVisitResult.CONTINUE;
            }
        });
        return copiedCount[0];
    }

    private static final boolean IS_WINDOWS_HOST =
            System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");

    /**
     * On Windows, Java opens files with {@code FILE_SHARE_DELETE}, which allows renaming an open/locked target
     * into {@code rollback/} even when another process holds an exclusive {@link FileLock} on it.
     * Probing a non-blocking exclusive write lock with bounded exponential backoff absorbs transient locks
     * (such as Windows Defender or Search Indexer scans) before failing with {@link AccessDeniedException} (A35, P0-1, C2).
     */
    private void ensureUnlockedOnWindows(Path target) throws IOException {
        if (!IS_WINDOWS_HOST || !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        int maxAttempts = 1 + lockRetryDelaysMs.length;
        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            IOException lastLockError;
            try (FileChannel ch = FileChannel.open(target, StandardOpenOption.READ, StandardOpenOption.WRITE);
                 FileLock lock = ch.tryLock()) {
                if (lock != null) {
                    return;
                }
                lastLockError = new AccessDeniedException(target.toString(), null, "Target file is locked by another process");
            } catch (OverlappingFileLockException e) {
                lastLockError = new AccessDeniedException(target.toString(), null, "Target file is locked by another handle");
            } catch (AccessDeniedException e) {
                lastLockError = e;
            }
            if (attempt + 1 >= maxAttempts) {
                throw lastLockError;
            }
            long delayMs = lockRetryDelaysMs[attempt];
            if (delayMs > 0L) {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw lastLockError;
                }
            }
        }
    }

    private static void verifyStagedHash(Path stagedFile, JournalOperation op) throws IOException {
        String actualHash = HashUtil.hashHex(op.hashFormat(), stagedFile);
        if (!HashUtil.constantTimeEqualsHex(op.expectedHash(), actualHash)) {
            throw new CommitAbortException(
                    CommitErrorClassifier.stagingCorrupted(op.targetRelativePath(), op.expectedHash(), actualHash)
            );
        }
    }

    private static Optional<SameVersionLoopRecord> computeNextSameVersionLoop(
            LocalState previousState,
            String targetVersion,
            List<JournalOperation> ops,
            Instant now
    ) {
        if (previousState == null || !Objects.equals(targetVersion, previousState.installedVersion())) {
            return Optional.empty();
        }
        java.util.LinkedHashSet<String> uniqueReplaced = new java.util.LinkedHashSet<>();
        for (JournalOperation op : ops) {
            if (op.type() != JournalOperation.Type.DELETE
                    && op.type() != JournalOperation.Type.DELETE_MCEF_RUNTIME
                    && op.targetRelativePath() != null
                    && !op.targetRelativePath().isBlank()) {
                uniqueReplaced.add(op.targetRelativePath());
            }
        }
        if (uniqueReplaced.isEmpty()) {
            return Optional.empty();
        }
        int totalOffendingCount = uniqueReplaced.size();
        List<String> replacedPaths = new ArrayList<>(Math.min(totalOffendingCount, SameVersionLoopRecord.MAX_RECORDED_PATHS));
        for (String path : uniqueReplaced) {
            if (replacedPaths.size() >= SameVersionLoopRecord.MAX_RECORDED_PATHS) {
                break;
            }
            replacedPaths.add(path);
        }
        Optional<SameVersionLoopRecord> prevOpt = previousState.sameVersionLoop();
        if (prevOpt.isPresent()
                && targetVersion.equals(prevOpt.get().version())
                && prevOpt.get().isWithinWindow(now)) {
            SameVersionLoopRecord prev = prevOpt.get();
            return Optional.of(new SameVersionLoopRecord(
                    targetVersion,
                    prev.cycles() + 1,
                    prev.firstAt(),
                    now,
                    replacedPaths,
                    totalOffendingCount
            ));
        }
        return Optional.of(new SameVersionLoopRecord(
                targetVersion,
                1,
                now,
                now,
                replacedPaths,
                totalOffendingCount
        ));
    }

    private record RollbackOutcome(boolean succeeded, List<String> errors) {
    }

    private CommitFailure rollbackAndPersistState(
            Path instanceRoot,
            TransactionJournal[] activeJournalRef,
            List<ExecutedOp> executedOps,
            List<BackupMove> executedBackupMoves,
            Path rollbackDir,
            CommitFailure failure,
            CommitLogWriter log
    ) {
        activeJournalRef[0] = activeJournalRef[0].withCommitPhase(TransactionJournal.CommitPhase.ROLLING_BACK, null);
        saveJournalQuietly(instanceRoot, activeJournalRef[0], log);

        RollbackOutcome opsOutcome = rollbackExecutedOps(executedOps, rollbackDir, activeJournalRef[0], log);
        RollbackOutcome backupOutcome = rollbackBackupMoves(instanceRoot, executedBackupMoves, log);

        List<String> allErrors = new ArrayList<>();
        allErrors.addAll(opsOutcome.errors());
        allErrors.addAll(backupOutcome.errors());
        if (!allErrors.isEmpty() || hasAnyEntries(rollbackDir)) {
            String detail = !allErrors.isEmpty()
                    ? String.join("; ", allErrors)
                    : "Rollback backup artifacts still remain in " + rollbackDir;
            activeJournalRef[0] = activeJournalRef[0].withCommitPhase(TransactionJournal.CommitPhase.ROLLBACK_FAILED, detail);
            saveJournalQuietly(instanceRoot, activeJournalRef[0], log);
            try {
                log.logEvent("ROLLBACK_FAILED_STATE", "tx=" + activeJournalRef[0].transactionId()
                        + " detail=" + detail);
            } catch (IOException ignored) {
            }
            return new CommitFailure(
                    failure.category(),
                    failure.offendingPath(),
                    failure.messageZhCn() + "（回滚失败，已保留 journal 与 rollback 备份供重试）",
                    failure.messageEnUs() + " (rollback failed; journal and rollback backups preserved for retry)",
                    failure.technicalDetail() + " | rollback_failed=" + detail,
                    failure.offendingPaths(),
                    failure.totalOffendingCount()
            );
        }

        deleteDirectoryIfEmptyQuietly(rollbackDir);
        // Clean rollback completed and no rollback backups remain; reset phase to STAGED so clean retry works.
        activeJournalRef[0] = activeJournalRef[0].withCommitPhase(TransactionJournal.CommitPhase.STAGED, null);
        saveJournalQuietly(instanceRoot, activeJournalRef[0], log);
        return failure;
    }

    private static void saveJournalQuietly(Path instanceRoot, TransactionJournal journal, CommitLogWriter log) {
        try {
            JournalStore.save(instanceRoot, journal);
        } catch (IOException e) {
            try {
                log.logEvent("JOURNAL_SAVE_WARN", "phase=" + journal.commitPhase() + " detail=" + e.getMessage());
            } catch (IOException ignored) {
            }
        }
    }

    private RollbackOutcome rollbackExecutedOps(
            List<ExecutedOp> executedOps,
            Path rollbackDir,
            TransactionJournal activeJournal,
            CommitLogWriter log
    ) {
        List<String> errors = new ArrayList<>();
        if (executedOps != null && !executedOps.isEmpty()) {
            for (int r = executedOps.size() - 1; r >= 0; r--) {
                ExecutedOp exec = executedOps.get(r);
                try {
                    if (exec.op.type() == JournalOperation.Type.DELETE_MCEF_RUNTIME) {
                        if (exec.deletedFilePairs != null) {
                            for (int p = exec.deletedFilePairs.size() - 1; p >= 0; p--) {
                                MovedBackupPair pair = exec.deletedFilePairs.get(p);
                                if (Files.exists(pair.backupFile(), LinkOption.NOFOLLOW_LINKS)) {
                                    AtomicFileOps.moveAtomicallyVerifiedWithFallback(pair.backupFile(), pair.liveFile());
                                }
                            }
                        }
                        log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                + " type=" + exec.op.type()
                                + " target=" + exec.op.targetRelativePath()
                                + " status=RESTORED");
                        continue;
                    }

                    if (exec.op.type() == JournalOperation.Type.REPLACE_DIR
                            || exec.op.type() == JournalOperation.Type.REPLACE_MCEF_DIR) {
                        if (exec.secondaryMovedToTarget && exec.secondaryTarget != null
                                && Files.exists(exec.secondaryTarget, LinkOption.NOFOLLOW_LINKS)) {
                            boolean csRestoredToStage = false;
                            if (exec.secondaryStaged != null && !Files.exists(exec.secondaryStaged, LinkOption.NOFOLLOW_LINKS)) {
                                try {
                                    AtomicFileOps.moveAtomicallyWithFallback(exec.secondaryTarget, exec.secondaryStaged);
                                    csRestoredToStage = true;
                                } catch (Throwable ignored) {
                                }
                            }
                            if (!csRestoredToStage) {
                                Files.deleteIfExists(exec.secondaryTarget);
                            }
                        }
                        if (exec.secondaryExistedBefore && exec.secondaryRollbackBackup != null
                                && Files.exists(exec.secondaryRollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                            AtomicFileOps.moveAtomicallyVerifiedWithFallback(exec.secondaryRollbackBackup, exec.secondaryTarget);
                        }
                        boolean mergedUserFiles = exec.userFilesMerged
                                || (activeJournal != null && activeJournal.mergedDirOpIndices().contains(exec.opIndex));
                        if (exec.stagedMovedToTarget && Files.exists(exec.target, LinkOption.NOFOLLOW_LINKS)) {
                            boolean restoredToStaging = false;
                            if (!mergedUserFiles && exec.staged != null && !Files.exists(exec.staged, LinkOption.NOFOLLOW_LINKS)) {
                                try {
                                    AtomicFileOps.moveDirectoryAtomicallyWithFallback(exec.target, exec.staged);
                                    restoredToStaging = true;
                                } catch (Throwable stageRestoreErr) {
                                    log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                            + " target=" + exec.op.targetRelativePath()
                                            + " status=STAGE_RESTORE_WARN detail=" + stageRestoreErr.getMessage());
                                }
                            }
                            if (!restoredToStaging) {
                                AtomicFileOps.deleteRecursivelyQuietly(exec.target);
                            }
                        }
                        if (exec.existedBefore
                                && exec.rollbackBackup != null
                                && Files.exists(exec.rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                            AtomicFileOps.moveDirectoryAtomicallyWithFallback(exec.rollbackBackup, exec.target);
                            log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                    + " type=" + exec.op.type()
                                    + " target=" + exec.op.targetRelativePath()
                                    + " status=RESTORED");
                        } else if (!exec.existedBefore) {
                            log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                    + " type=" + exec.op.type()
                                    + " target=" + exec.op.targetRelativePath()
                                    + " status=DELETED_NEW");
                        }
                        continue;
                    }

                    if (exec.stagedMovedToTarget) {
                        if (Files.exists(exec.target, LinkOption.NOFOLLOW_LINKS)) {
                            boolean restoredToStaging = false;
                            if (exec.staged != null && !Files.exists(exec.staged, LinkOption.NOFOLLOW_LINKS)) {
                                // P0-2: NEVER write dirty/modified target contents back into staging!
                                // Verify exec.target still matches the expected staged hash before moving it back.
                                boolean hashStillMatches = false;
                                try {
                                    String currentTargetHash = HashUtil.hashHex(exec.op.hashFormat(), exec.target);
                                    hashStillMatches = HashUtil.constantTimeEqualsHex(exec.op.expectedHash(), currentTargetHash);
                                } catch (Throwable hashErr) {
                                    log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                            + " target=" + exec.op.targetRelativePath()
                                            + " status=STAGE_HASH_CHECK_WARN detail=" + hashErr.getMessage());
                                }
                                if (hashStillMatches) {
                                    try {
                                        AtomicFileOps.moveAtomicallyWithFallback(exec.target, exec.staged);
                                        restoredToStaging = true;
                                    } catch (Throwable stageRestoreErr) {
                                        log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                                + " target=" + exec.op.targetRelativePath()
                                                + " status=STAGE_RESTORE_WARN detail=" + stageRestoreErr.getMessage());
                                    }
                                } else {
                                    log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                            + " target=" + exec.op.targetRelativePath()
                                            + " status=STAGE_RESTORE_SKIPPED_HASH_MISMATCH"
                                            + " detail=Refused to write modified target back into staging");
                                }
                            }
                            if (!restoredToStaging) {
                                Files.deleteIfExists(exec.target);
                            }
                        }
                    }

                    if (exec.existedBefore
                            && exec.rollbackBackup != null
                            && Files.exists(exec.rollbackBackup, LinkOption.NOFOLLOW_LINKS)) {
                        AtomicFileOps.moveAtomicallyVerifiedWithFallback(exec.rollbackBackup, exec.target);
                        if (exec.restorePosixExecutable) {
                            AtomicFileOps.setPosixExecutable755(exec.target);
                        }
                        log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                + " type=" + exec.op.type()
                                + " target=" + exec.op.targetRelativePath()
                                + " status=RESTORED");
                    } else if (!exec.existedBefore) {
                        log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                + " type=" + exec.op.type()
                                + " target=" + exec.op.targetRelativePath()
                                + " status=DELETED_NEW");
                    }
                } catch (Throwable rollbackErr) {
                    errors.add("op[" + exec.opIndex + "] " + exec.op.targetRelativePath() + ": " + rollbackErr.getMessage());
                    try {
                        log.logEvent("OP_ROLLBACK", "opIndex=" + exec.opIndex
                                + " type=" + exec.op.type()
                                + " target=" + exec.op.targetRelativePath()
                                + " status=FAILED detail=" + rollbackErr.getMessage());
                    } catch (IOException ignored) {
                    }
                }
            }
        }
        return new RollbackOutcome(errors.isEmpty(), errors);
    }

    private RollbackOutcome rollbackBackupMoves(
            Path instanceRoot,
            List<BackupMove> executedBackupMoves,
            CommitLogWriter log
    ) {
        List<String> errors = new ArrayList<>();
        if (executedBackupMoves == null || executedBackupMoves.isEmpty()) {
            return new RollbackOutcome(true, errors);
        }
        java.util.Set<Path> touchedBackupDirs = new java.util.LinkedHashSet<>();
        for (int i = executedBackupMoves.size() - 1; i >= 0; i--) {
            BackupMove move = executedBackupMoves.get(i);
            try {
                Path sourcePath = pathPolicy.resolveManagedFile(instanceRoot, move.sourceRelativePath());
                Path targetPath = resolveBackupTarget(instanceRoot, move.targetRelativePath());
                if (targetPath.getParent() != null) {
                    touchedBackupDirs.add(targetPath.getParent());
                }
                if (Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)
                        && !Files.exists(sourcePath, LinkOption.NOFOLLOW_LINKS)) {
                    AtomicFileOps.moveAtomicallyVerifiedWithFallback(targetPath, sourcePath);
                    log.logEvent("BACKUP_ROLLBACK", "restored=" + move.sourceRelativePath()
                            + " from=" + move.targetRelativePath() + " status=RESTORED");
                }
            } catch (Throwable rollbackErr) {
                errors.add("backup_move " + move.sourceRelativePath() + ": " + rollbackErr.getMessage());
                try {
                    log.logEvent("BACKUP_ROLLBACK", "target=" + move.sourceRelativePath()
                            + " status=FAILED detail=" + rollbackErr.getMessage());
                } catch (IOException ignored) {
                }
            }
        }
        // Remove empty timestamp directory (and empty backup root if nothing else remains)
        for (Path dir : touchedBackupDirs) {
            deleteDirectoryIfEmptyQuietly(dir);
        }
        deleteDirectoryIfEmptyQuietly(instanceRoot.resolve(BackupMove.BACKUP_ROOT_DIR));
        return new RollbackOutcome(errors.isEmpty(), errors);
    }

    private static void deleteDirectoryIfEmptyQuietly(Path dir) {
        if (dir == null || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (var stream = Files.list(dir)) {
            if (stream.findAny().isEmpty()) {
                Files.deleteIfExists(dir);
            }
        } catch (IOException ignored) {
        }
    }

    private Path resolveBackupTarget(Path instanceRoot, String targetRelativePath) {
        String validated = BackupMove.validateBackupTargetPath(targetRelativePath);
        Path backupRoot = pathPolicy.resolveInsideTrustedDir(instanceRoot, BackupMove.BACKUP_ROOT_DIR);
        Path resolved = pathPolicy.resolveInsideTrustedDir(instanceRoot, validated);
        if (!resolved.startsWith(backupRoot)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    targetRelativePath,
                    "Backup target escapes " + BackupMove.BACKUP_ROOT_DIR + ": " + resolved
            );
        }
        return resolved;
    }

    private Path resolveStagingChild(Path instanceRoot, String relativeStagingPath) {
        if (relativeStagingPath == null || relativeStagingPath.isBlank()) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EMPTY_PATH,
                    relativeStagingPath,
                    "Staging path must not be blank"
            );
        }
        String normalizedRaw = relativeStagingPath.replace('\\', '/');
        if (normalizedRaw.startsWith("/") || (normalizedRaw.length() >= 2 && normalizedRaw.charAt(1) == ':')) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ABSOLUTE_PATH,
                    relativeStagingPath,
                    "Absolute path is not allowed for staging path: " + relativeStagingPath
            );
        }
        Path stagingRoot = pathPolicy.resolveInsideTrustedDir(instanceRoot, TransactionStager.STAGING_ROOT_DIR);
        Path resolved = pathPolicy.resolveInsideTrustedDir(instanceRoot, normalizedRaw);
        if (!resolved.startsWith(stagingRoot)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    relativeStagingPath,
                    "Staging path escapes .chiffon-staging: " + relativeStagingPath
            );
        }
        return resolved;
    }

    private record MovedBackupPair(Path liveFile, Path backupFile) {
    }

    private static final class ExecutedOp {
        final int opIndex;
        final JournalOperation op;
        final Path target;
        final Path staged;
        final Path rollbackBackup;
        final boolean existedBefore;
        boolean stagedMovedToTarget;
        boolean userFilesMerged;
        final boolean restorePosixExecutable;
        Path secondaryTarget;
        Path secondaryStaged;
        Path secondaryRollbackBackup;
        boolean secondaryExistedBefore;
        boolean secondaryMovedToTarget;
        List<MovedBackupPair> deletedFilePairs;

        ExecutedOp(
                int opIndex,
                JournalOperation op,
                Path target,
                Path staged,
                Path rollbackBackup,
                boolean existedBefore,
                boolean stagedMovedToTarget,
                boolean restorePosixExecutable
        ) {
            this.opIndex = opIndex;
            this.op = op;
            this.target = target;
            this.staged = staged;
            this.rollbackBackup = rollbackBackup;
            this.existedBefore = existedBefore;
            this.stagedMovedToTarget = stagedMovedToTarget;
            this.restorePosixExecutable = restorePosixExecutable;
        }
    }

    private static final class CommitAbortException extends RuntimeException {
        private final CommitFailure failure;

        CommitAbortException(CommitFailure failure) {
            super(failure.messageEnUs());
            this.failure = failure;
        }

        CommitFailure failure() {
            return failure;
        }
    }
}
