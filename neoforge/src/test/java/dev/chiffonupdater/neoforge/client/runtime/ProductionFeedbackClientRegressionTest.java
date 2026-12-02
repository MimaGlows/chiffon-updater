package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.tx.CommitErrorClassifier;
import dev.chiffonupdater.core.tx.CommitFailure;
import dev.chiffonupdater.core.tx.RestartLoopGuard;
import dev.chiffonupdater.core.tx.SyncResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.AccessDeniedException;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for client-side production feedback items P1 #4 (EarlyCommitLockGuard)
 * and P3 #10 (ErrorReport title / field mapping by CommitFailureCategory).
 */
class ProductionFeedbackClientRegressionTest {

    @Test
    void p1_4_earlyCommitLockGuardProceedsWhenUnlockedAndExitsCleanlyWhenLocked(@TempDir Path tempDir) {
        AtomicInteger exitCalled = new AtomicInteger(-1);
        AtomicReference<String> notice = new AtomicReference<>();

        EarlyCommitLockGuard.Outcome unlocked = EarlyCommitLockGuard.guardClientStartup(
                tempDir,
                root -> false,
                notice::set,
                exitCalled::set
        );
        assertEquals(EarlyCommitLockGuard.Outcome.PROCEED_NO_LOCK, unlocked);
        assertEquals(-1, exitCalled.get());
        assertNull(notice.get());

        EarlyCommitLockGuard.Outcome locked = EarlyCommitLockGuard.guardClientStartup(
                tempDir,
                root -> true,
                notice::set,
                exitCalled::set
        );
        assertEquals(EarlyCommitLockGuard.Outcome.BLOCKED_COMMIT_IN_PROGRESS, locked);
        assertEquals(0, exitCalled.get());
        assertNotNull(notice.get());
        assertTrue(notice.get().contains("update.lock"));
    }

    @Test
    void p3_10_errorReportMapsTitleAndFieldNameAccuratelyByFailureCategory(@TempDir Path tempDir) {
        // 1. STAGING_CORRUPTED -> must NOT say "文件被占用" or put path under LockedFile
        CommitFailure corrupted = CommitErrorClassifier.stagingCorrupted(
                "config/drippyloadingscreen/early_window_reference.properties",
                "aaaa",
                "bbbb"
        );
        SyncResult corruptedRes = new SyncResult(
                SyncResult.Status.CIRCUIT_BROKEN,
                "5.3.0",
                null,
                LocalState.empty(),
                tempDir.resolve(".chiffon-journal.json"),
                corrupted,
                new RestartLoopGuard.RestartDecision(true, "5.3.0", 2, 2, corrupted),
                true
        );
        UpdaterDiagnosticFormatter.ErrorReport corruptedReport =
                UpdaterDiagnosticFormatter.fromSyncResult(corruptedRes, tempDir, "FP123");
        assertEquals("chiffon_updater.error.staging_corrupted_breaker.title", corruptedReport.titleKey());
        assertNull(corruptedReport.lockedFilePath());
        assertFalse(corruptedReport.technicalDetails().containsKey("LockedFile"));
        assertEquals("config/drippyloadingscreen/early_window_reference.properties",
                corruptedReport.technicalDetails().get("FailedFile"));

        // 2. STAGING_FILE_MISSING -> distinct incomplete title + FailedFile
        CommitFailure missing = CommitErrorClassifier.stagingMissing(
                "tacz/gunpack/cs_glock_moonrise_n.png",
                "Staged file missing"
        );
        SyncResult missingRes = new SyncResult(
                SyncResult.Status.COMMIT_FAILED_RETRYABLE,
                "5.3.0",
                null,
                LocalState.empty(),
                tempDir.resolve(".chiffon-journal.json"),
                missing,
                new RestartLoopGuard.RestartDecision(false, "5.3.0", 1, 2, missing),
                false
        );
        UpdaterDiagnosticFormatter.ErrorReport missingReport =
                UpdaterDiagnosticFormatter.fromSyncResult(missingRes, tempDir, "FP123");
        assertEquals("chiffon_updater.error.staging_missing.title", missingReport.titleKey());
        assertNull(missingReport.lockedFilePath());
        assertEquals("tacz/gunpack/cs_glock_moonrise_n.png", missingReport.technicalDetails().get("FailedFile"));

        // 3. FILE_LOCKED_OR_ACCESS_DENIED -> keeps circuit_breaker title + LockedFile
        CommitFailure locked = CommitErrorClassifier.classify(new AccessDeniedException("mods/foo.jar"), "mods/foo.jar");
        SyncResult lockedRes = new SyncResult(
                SyncResult.Status.CIRCUIT_BROKEN,
                "5.3.0",
                null,
                LocalState.empty(),
                tempDir.resolve(".chiffon-journal.json"),
                locked,
                new RestartLoopGuard.RestartDecision(true, "5.3.0", 2, 2, locked),
                true
        );
        UpdaterDiagnosticFormatter.ErrorReport lockedReport =
                UpdaterDiagnosticFormatter.fromSyncResult(lockedRes, tempDir, "FP123");
        assertEquals("chiffon_updater.error.circuit_breaker.title", lockedReport.titleKey());
        assertEquals("mods/foo.jar", lockedReport.lockedFilePath());
        assertEquals("mods/foo.jar", lockedReport.technicalDetails().get("LockedFile"));
    }
}
