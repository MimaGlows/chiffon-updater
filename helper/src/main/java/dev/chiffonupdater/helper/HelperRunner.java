package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.CommitFailure;
import dev.chiffonupdater.core.tx.CommitLogWriter;
import dev.chiffonupdater.core.tx.CommitResult;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.RestartLoopGuard;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.tx.TransactionStager;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;

/**
 * Core orchestration workflow for the standalone commit helper process
 * (FR-5.3~5.11, FR-7.7, FR-7.9~7.12, A34, A35, A36, A38).
 */
public final class HelperRunner {
    @FunctionalInterface
    public interface RelaunchLauncher {
        Long launch(RelaunchCommand command) throws IOException;

        RelaunchLauncher DEFAULT = cmd -> cmd.launch().pid();
    }

    private final TransactionCommitter committer;
    private final ProcessExitWaiter exitWaiter;
    private final RelaunchLauncher relaunchLauncher;
    private final Clock clock;
    private final HelperProgressUi progressUi;

    public HelperRunner() {
        this(new TransactionCommitter(), new ProcessExitWaiter(), RelaunchLauncher.DEFAULT, Clock.systemUTC(), HelperProgressUi.NO_OP);
    }

    public HelperRunner(
            TransactionCommitter committer,
            ProcessExitWaiter exitWaiter,
            RelaunchLauncher relaunchLauncher,
            Clock clock
    ) {
        this(committer, exitWaiter, relaunchLauncher, clock, HelperProgressUi.NO_OP);
    }

    public HelperRunner(
            TransactionCommitter committer,
            ProcessExitWaiter exitWaiter,
            RelaunchLauncher relaunchLauncher,
            Clock clock,
            HelperProgressUi progressUi
    ) {
        this.committer = Objects.requireNonNull(committer, "committer");
        this.exitWaiter = Objects.requireNonNull(exitWaiter, "exitWaiter");
        this.relaunchLauncher = Objects.requireNonNull(relaunchLauncher, "relaunchLauncher");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.progressUi = progressUi != null ? progressUi : HelperProgressUi.NO_OP;
    }

    public static final String LOCK_FILENAME = "update.lock";

    public HelperExecutionResult execute(HelperArgs args) {
        Objects.requireNonNull(args, "args");
        Path instanceRoot = args.instanceRoot();

        appendLogQuietly(instanceRoot, "HELPER_START",
                "pid=" + (args.pid() != null ? args.pid() : "none")
                        + " journal=" + args.journalPath()
                        + " relaunch=" + (args.relaunchCommandFile() != null ? args.relaunchCommandFile() : "none"));

        // C1: Acquire single-instance exclusive FileLock on <instance>/.chiffon-staging/update.lock
        // BEFORE reading/deleting the relaunch command file so a contended duplicate helper never
        // deletes the active helper's relaunch arguments, and explicitly release update.lock BEFORE
        // spawning the relaunched JVM so Windows EarlyCommitLockGuard never collides with our lock.
        Path stagingRoot = instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR);
        Path lockFile = stagingRoot.resolve(LOCK_FILENAME);
        FileChannel lockChannel = null;
        FileLock instanceLock = null;
        LockedExecution lockedExecution = null;
        try {
            Files.createDirectories(stagingRoot);
            lockChannel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            try {
                instanceLock = lockChannel.tryLock();
            } catch (OverlappingFileLockException e) {
                instanceLock = null;
            }
            if (instanceLock == null) {
                String msg = "Another helper instance already holds commit lock " + lockFile + "; exiting cleanly";
                appendLogQuietly(instanceRoot, "HELPER_LOCK_CONTENDED", msg);
                return new HelperExecutionResult(
                        HelperExecutionResult.EXIT_ALREADY_LOCKED,
                        HelperExecutionResult.Status.ALREADY_LOCKED,
                        null, null, null, false, false, null, null, msg
                );
            }

            // Pre-read --relaunch file into memory ONLY after holding the commit lock, and delete on disk
            // immediately so command arguments never linger on failure (F-06).
            RelaunchCommand preloadedRelaunch = null;
            String relaunchLoadError = null;
            if (args.relaunchCommandFile() != null) {
                try {
                    preloadedRelaunch = RelaunchCommand.readFromFile(args.relaunchCommandFile());
                } catch (IOException e) {
                    relaunchLoadError = e.getMessage();
                } finally {
                    AtomicFileOps.deleteQuietly(args.relaunchCommandFile());
                }
            }

            lockedExecution = executeWithLockHeld(args, instanceRoot, stagingRoot, preloadedRelaunch, relaunchLoadError);
        } catch (IOException e) {
            String msg = "Failed to acquire helper commit lock " + lockFile + ": " + e.getMessage();
            appendLogQuietly(instanceRoot, "HELPER_LOCK_ERROR", msg);
            return new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_ERROR,
                    HelperExecutionResult.Status.FATAL_ERROR,
                    null, null, null, false, false, null, null, msg
            );
        } finally {
            if (instanceLock != null) {
                try {
                    instanceLock.release();
                } catch (IOException ignored) {
                }
            }
            if (lockChannel != null) {
                try {
                    lockChannel.close();
                } catch (IOException ignored) {
                }
            }
            progressUi.close();
            // Deliberately do NOT delete update.lock (0-byte persistent lockfile avoids POSIX unlink-lockfile race).
        }

        // Launch the game AFTER update.lock has been explicitly released and closed!
        HelperExecutionResult baseResult = lockedExecution.result();
        if (!lockedExecution.shouldRelaunch()) {
            return baseResult;
        }
        RelaunchOutcome relaunch = maybeRelaunch(
                instanceRoot,
                args,
                lockedExecution.preloadedRelaunch(),
                lockedExecution.relaunchLoadError()
        );
        return new HelperExecutionResult(
                baseResult.exitCode(),
                baseResult.status(),
                baseResult.targetVersion(),
                baseResult.commitResult(),
                baseResult.restartDecision(),
                relaunch.attempted(),
                relaunch.succeeded(),
                relaunch.pid(),
                relaunch.error(),
                baseResult.message()
        );
    }

    private LockedExecution executeWithLockHeld(
            HelperArgs args,
            Path instanceRoot,
            Path stagingRoot,
            RelaunchCommand preloadedRelaunch,
            String relaunchLoadError
    ) {

        // 1. Validate and load journal
        Path expectedJournalPath = JournalStore.journalFilePath(instanceRoot);
        if (!args.journalPath().equals(expectedJournalPath)) {
            String msg = "Journal path must point to " + JournalStore.JOURNAL_FILENAME + ": " + args.journalPath();
            appendLogQuietly(instanceRoot, "HELPER_JOURNAL_ERROR", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_ERROR,
                    HelperExecutionResult.Status.JOURNAL_ERROR,
                    null, null, null, false, false, null, null, msg
            ));
        }

        if (!Files.exists(args.journalPath())) {
            String msg = "Pending journal does not exist: " + args.journalPath();
            appendLogQuietly(instanceRoot, "HELPER_JOURNAL_MISSING", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_MISSING,
                    HelperExecutionResult.Status.JOURNAL_MISSING,
                    null, null, null, false, false, null, null, msg
            ));
        }

        TransactionJournal journal;
        try {
            Optional<TransactionJournal> loaded = JournalStore.load(instanceRoot);
            if (loaded.isEmpty()) {
                String msg = "Pending journal disappeared before load: " + args.journalPath();
                appendLogQuietly(instanceRoot, "HELPER_JOURNAL_MISSING", msg);
                return LockedExecution.noRelaunch(new HelperExecutionResult(
                        HelperExecutionResult.EXIT_JOURNAL_MISSING,
                        HelperExecutionResult.Status.JOURNAL_MISSING,
                        null, null, null, false, false, null, null, msg
                ));
            }
            journal = loaded.get();
        } catch (IOException e) {
            String msg = "Failed to parse transaction journal: " + e.getMessage();
            appendLogQuietly(instanceRoot, "HELPER_JOURNAL_ERROR", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_ERROR,
                    HelperExecutionResult.Status.JOURNAL_ERROR,
                    null, null, null, false, false, null, null, msg
            ));
        }

        // 2. Check existing restart loop guard state BEFORE committing or relaunching (FR-5.8~5.11, A36)
        LocalState currentState = StateStore.load(instanceRoot).state();
        RestartLoopGuard.RestartDecision existingDecision = RestartLoopGuard.evaluate(currentState, journal.targetVersion());
        if (existingDecision.circuitBroken()) {
            String offending = existingDecision.lastFailure() != null
                    ? existingDecision.lastFailure().offendingPath()
                    : "<unknown>";
            String msg = "Circuit breaker already active for " + journal.targetVersion()
                    + " (attempts=" + existingDecision.attempts() + "/" + existingDecision.maxAttempts()
                    + ", path=" + offending + "); skipping commit and relaunch";
            appendLogQuietly(instanceRoot, "HELPER_CIRCUIT_BROKEN_SKIPPED", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_CIRCUIT_BROKEN,
                    HelperExecutionResult.Status.CIRCUIT_BROKEN,
                    journal.targetVersion(),
                    null,
                    existingDecision,
                    false, false, null, null,
                    msg
            ));
        }

        // 3. Wait for target game process (--pid) to fully exit (FR-7.9, FR-7.11, A34)
        progressUi.onWaitingForGameExit(journal.targetVersion());
        ProcessExitWaiter.WaitOutcome waitOutcome;
        try {
            waitOutcome = exitWaiter.waitForExit(
                    args.pid(),
                    args.waitTimeoutMs(),
                    args.pollIntervalMs(),
                    args.postExitGraceMs()
            );
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            String msg = "Interrupted while waiting for PID " + args.pid() + " to exit";
            appendLogQuietly(instanceRoot, "PID_WAIT_INTERRUPTED", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_PID_WAIT_TIMEOUT,
                    HelperExecutionResult.Status.PID_WAIT_TIMEOUT,
                    journal.targetVersion(),
                    null, existingDecision, false, false, null, null, msg
            ));
        }

        if (waitOutcome.status() == ProcessExitWaiter.Status.SELF_PID_ERROR) {
            appendLogQuietly(instanceRoot, "HELPER_PID_INVALID", waitOutcome.detail());
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_USAGE_ERROR,
                    HelperExecutionResult.Status.USAGE_ERROR,
                    journal.targetVersion(),
                    null, existingDecision, false, false, null, null, waitOutcome.detail()
            ));
        }
        if (waitOutcome.status() == ProcessExitWaiter.Status.TIMED_OUT) {
            appendLogQuietly(instanceRoot, "PID_WAIT_TIMEOUT",
                    waitOutcome.detail() + "; preserving journal for next startup recovery");
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_PID_WAIT_TIMEOUT,
                    HelperExecutionResult.Status.PID_WAIT_TIMEOUT,
                    journal.targetVersion(),
                    null, existingDecision, false, false, null, null, waitOutcome.detail()
            ));
        }
        appendLogQuietly(instanceRoot, "PID_WAIT_EXIT",
                "status=" + waitOutcome.status() + " elapsedMs=" + waitOutcome.elapsedMs() + " detail=" + waitOutcome.detail());

        // 4. Execute atomic commit via core TransactionCommitter (FR-5.4~5.7, A34, A35, A38)
        progressUi.onVerifyingStaging(journal.targetVersion(), journal.operations().size());
        ProgressTracker commitProgress = new ProgressTracker();
        commitProgress.subscribe(snap -> {
            if (snap.totalItems() > 0) {
                progressUi.onCommitProgress(
                        journal.targetVersion(),
                        snap.completedItems(),
                        snap.totalItems(),
                        snap.currentItemPath()
                );
            }
        });
        CommitResult commitResult;
        try {
            commitResult = committer.commit(instanceRoot, journal, commitProgress);
        } catch (IllegalArgumentException | SecurityPolicyException e) {
            String msg = "Invalid transaction journal data during commit: " + e.getMessage();
            appendLogQuietly(instanceRoot, "HELPER_JOURNAL_ERROR", msg);
            progressUi.onCommitFinished(journal.targetVersion(), false, false, msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_ERROR,
                    HelperExecutionResult.Status.JOURNAL_ERROR,
                    journal.targetVersion(),
                    null, existingDecision, false, false, null, null, msg
            ));
        } catch (IOException e) {
            String msg = "Fatal I/O error during commit: " + e.getMessage();
            appendLogQuietly(instanceRoot, "HELPER_FATAL_ERROR", msg);
            progressUi.onCommitFinished(journal.targetVersion(), false, false, msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_ERROR,
                    HelperExecutionResult.Status.FATAL_ERROR,
                    journal.targetVersion(),
                    null, existingDecision, false, false, null, null, msg
            ));
        }

        // 5. Branch on commit outcome
        if (commitResult.succeeded()) {
            appendLogQuietly(instanceRoot, "HELPER_COMMIT_SUCCEEDED",
                    "targetVersion=" + journal.targetVersion()
                            + " committed=" + commitResult.committedOperations() + "/" + commitResult.totalOperations());

            // Clean up staged artifacts inside .chiffon-staging/ while preserving update.lock
            // (never unlink the lockfile while holding it; also skips helper's own locked JAR on Windows).
            deleteStagingContentsExceptLockQuietly(stagingRoot);

            boolean willRelaunch = args.relaunchCommandFile() != null && preloadedRelaunch != null && relaunchLoadError == null;
            progressUi.onCommitFinished(journal.targetVersion(), true, willRelaunch, "OK");

            HelperExecutionResult base = new HelperExecutionResult(
                    HelperExecutionResult.EXIT_OK,
                    HelperExecutionResult.Status.SUCCEEDED,
                    journal.targetVersion(),
                    commitResult,
                    new RestartLoopGuard.RestartDecision(
                            false,
                            journal.targetVersion(),
                            0,
                            RestartLoopGuard.MAX_CONSECUTIVE_ATTEMPTS,
                            null
                    ),
                    false, false, null, null,
                    "Committed " + journal.targetVersion()
            );
            return new LockedExecution(base, args.relaunchCommandFile() != null, preloadedRelaunch, relaunchLoadError);
        }

        // Commit failed: record restart attempt count in .chiffon-state.json while preserving journal & staging
        CommitFailure failure = commitResult.failure();
        RestartLoopGuard.RestartDecision decision;
        try {
            decision = RestartLoopGuard.recordFailure(
                    instanceRoot,
                    journal.targetVersion(),
                    failure,
                    clock.instant()
            );
        } catch (IOException e) {
            String msg = "Commit failed (" + failure.messageEnUs() + ") and failed to persist restart_attempts: " + e.getMessage();
            appendLogQuietly(instanceRoot, "HELPER_STATE_SAVE_ERROR", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_JOURNAL_ERROR,
                    HelperExecutionResult.Status.FATAL_ERROR,
                    journal.targetVersion(),
                    commitResult, null, false, false, null, null, msg
            ));
        }

        appendLogQuietly(instanceRoot, "HELPER_COMMIT_FAILED",
                "targetVersion=" + journal.targetVersion()
                        + " category=" + failure.category()
                        + " path=" + failure.offendingPath()
                        + " attempts=" + decision.attempts() + "/" + decision.maxAttempts()
                        + " circuitBroken=" + decision.circuitBroken()
                        + " reason=" + failure.messageZhCn());

        progressUi.onCommitFinished(journal.targetVersion(), false, false, failure.messageZhCn());

        if (decision.circuitBroken()) {
            // FR-5.9, A36: Circuit breaker tripped -> DO NOT relaunch!
            String msg = "Circuit breaker tripped after " + decision.attempts()
                    + " consecutive failed attempts for " + journal.targetVersion()
                    + "; offendingPath=" + failure.offendingPath()
                    + "; reason=" + failure.messageZhCn();
            appendLogQuietly(instanceRoot, "HELPER_CIRCUIT_BROKEN", msg);
            return LockedExecution.noRelaunch(new HelperExecutionResult(
                    HelperExecutionResult.EXIT_CIRCUIT_BROKEN,
                    HelperExecutionResult.Status.CIRCUIT_BROKEN,
                    journal.targetVersion(),
                    commitResult,
                    decision,
                    false, false, null, null,
                    msg
            ));
        }

        // Retryable failure (attempts < 2): preserve journal & staging, relaunch game AFTER releasing update.lock
        HelperExecutionResult base = new HelperExecutionResult(
                HelperExecutionResult.EXIT_COMMIT_FAILED_RETRYABLE,
                HelperExecutionResult.Status.COMMIT_FAILED_RETRYABLE,
                journal.targetVersion(),
                commitResult,
                decision,
                false, false, null, null,
                failure.messageZhCn()
        );
        return new LockedExecution(base, args.relaunchCommandFile() != null, preloadedRelaunch, relaunchLoadError);
    }

    private RelaunchOutcome maybeRelaunch(
            Path instanceRoot,
            HelperArgs args,
            RelaunchCommand preloaded,
            String preloadError
    ) {
        if (args.relaunchCommandFile() == null) {
            return new RelaunchOutcome(false, false, null, null);
        }
        if (preloadError != null || preloaded == null) {
            String err = preloadError != null ? preloadError : "Relaunch command was not loaded";
            appendLogQuietly(instanceRoot, "HELPER_RELAUNCH_FAILED",
                    "commandFile=" + args.relaunchCommandFile() + " error=" + err);
            return new RelaunchOutcome(true, false, null, err);
        }
        try {
            Long newPid = relaunchLauncher.launch(preloaded);
            appendLogQuietly(instanceRoot, "HELPER_RELAUNCH_STARTED",
                    "pid=" + newPid + " executable=" + preloaded.command().get(0));
            return new RelaunchOutcome(true, true, newPid, null);
        } catch (IOException | RuntimeException e) {
            String err = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            appendLogQuietly(instanceRoot, "HELPER_RELAUNCH_FAILED",
                    "executable=" + preloaded.command().get(0) + " error=" + err);
            return new RelaunchOutcome(true, false, null, err);
        }
    }

    private static void appendLogQuietly(Path instanceRoot, String event, String detail) {
        try (CommitLogWriter log = CommitLogWriter.open(instanceRoot)) {
            log.logEvent(event, detail);
        } catch (IOException ignored) {
            // Never crash helper solely because audit log could not be appended
        }
    }

    private static void deleteStagingContentsExceptLockQuietly(Path stagingRoot) {
        if (stagingRoot == null || !Files.isDirectory(stagingRoot)) {
            return;
        }
        try (var stream = Files.list(stagingRoot)) {
            stream.forEach(child -> {
                if (LOCK_FILENAME.equals(child.getFileName().toString())) {
                    return;
                }
                AtomicFileOps.deleteRecursivelyQuietly(child);
            });
        } catch (IOException ignored) {
        }
    }

    private record LockedExecution(
            HelperExecutionResult result,
            boolean shouldRelaunch,
            RelaunchCommand preloadedRelaunch,
            String relaunchLoadError
    ) {
        static LockedExecution noRelaunch(HelperExecutionResult result) {
            return new LockedExecution(result, false, null, null);
        }
    }

    private record RelaunchOutcome(boolean attempted, boolean succeeded, Long pid, String error) {
    }
}
