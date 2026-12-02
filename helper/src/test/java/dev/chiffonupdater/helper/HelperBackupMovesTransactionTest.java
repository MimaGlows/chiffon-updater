package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.BackupMove;
import dev.chiffonupdater.core.tx.CommitLogWriter;
import dev.chiffonupdater.core.tx.JournalOperation;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.tx.TransactionStager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Stage 11 helper tests verifying transactional {@code backup_moves}:
 * <ol>
 *   <li>Moves legacy unmanaged JARs into {@code mods-backup-pre-chiffon/<timestamp>/} before committing new files,
 *       leaving player data ({@code saves/}, {@code options.txt}, self JAR) untouched.</li>
 *   <li>Rolls back ALL already-moved legacy JARs back to {@code mods/} when a mid-commit failure occurs,
 *       keeping full end-to-end transactional consistency.</li>
 * </ol>
 */
class HelperBackupMovesTransactionTest {

    @Test
    void backupMovesRelocatesLegacyModsBeforeCommitAndPreservesPlayerData(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance-ok");
        Files.createDirectories(instanceRoot.resolve("mods"));
        Files.createDirectories(instanceRoot.resolve("saves/world1"));

        byte[] legacy1Bytes = "LEGACY-OLD-MOD-1-DATA".getBytes(StandardCharsets.UTF_8);
        byte[] legacy2Bytes = "LEGACY-OLD-MOD-2-DATA".getBytes(StandardCharsets.UTF_8);
        byte[] selfJarBytes = "CHIFFON-UPDATER-SELF".getBytes(StandardCharsets.UTF_8);
        byte[] newModBytes = "NEW-MOD-V54-CONTENT".getBytes(StandardCharsets.UTF_8);

        Path legacy1 = instanceRoot.resolve("mods/legacy-old-1.jar");
        Path legacy2 = instanceRoot.resolve("mods/legacy-old-2.jar");
        Path selfJar = instanceRoot.resolve("mods/chiffon-updater.jar");
        Path worldFile = instanceRoot.resolve("saves/world1/level.dat");
        Files.write(legacy1, legacy1Bytes);
        Files.write(legacy2, legacy2Bytes);
        Files.write(selfJar, selfJarBytes);
        Files.writeString(worldFile, "precious-save-data", StandardCharsets.UTF_8);

        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/5.4.0";
        String stagedNewRel = stagingRelDir + "/files/mods/new-mod.jar";
        Path stagedNew = instanceRoot.resolve(stagedNewRel);
        Files.createDirectories(stagedNew.getParent());
        Files.write(stagedNew, newModBytes);

        String ts = "20261201-170000";
        List<BackupMove> backupMoves = List.of(
                new BackupMove("mods/legacy-old-1.jar", "mods-backup-pre-chiffon/" + ts + "/legacy-old-1.jar"),
                new BackupMove("mods/legacy-old-2.jar", "mods-backup-pre-chiffon/" + ts + "/legacy-old-2.jar")
        );
        List<JournalOperation> ops = List.of(
                new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        "mods/new-mod.jar",
                        stagedNewRel,
                        HashAlgorithm.SHA256,
                        HashUtil.sha256Hex(newModBytes),
                        newModBytes.length,
                        null
                )
        );

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "5.4.0",
                PlatformDetector.detectCurrent().manifestKey(),
                "a".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRelDir,
                ops,
                Map.of(),
                Optional.empty(),
                null,
                backupMoves
        );
        JournalStore.save(instanceRoot, journal);

        HelperArgs args = new HelperArgs(JournalStore.journalFilePath(instanceRoot), null, null, 5_000L, 50L, 0L);
        HelperExecutionResult result = new HelperRunner().execute(args);

        assertEquals(HelperExecutionResult.EXIT_OK, result.exitCode());
        assertEquals(HelperExecutionResult.Status.SUCCEEDED, result.status());

        // Legacy JARs safely moved to mods-backup-pre-chiffon/<timestamp>/ (exact byte identity, NOT deleted)
        assertFalse(Files.exists(legacy1));
        assertFalse(Files.exists(legacy2));
        assertArrayEquals(legacy1Bytes, Files.readAllBytes(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts + "/legacy-old-1.jar")));
        assertArrayEquals(legacy2Bytes, Files.readAllBytes(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts + "/legacy-old-2.jar")));

        // New mod committed, self JAR & player saves completely untouched
        assertArrayEquals(newModBytes, Files.readAllBytes(instanceRoot.resolve("mods/new-mod.jar")));
        assertArrayEquals(selfJarBytes, Files.readAllBytes(selfJar));
        assertEquals("precious-save-data", Files.readString(worldFile, StandardCharsets.UTF_8));
        assertEquals(Optional.of("5.4.0"), StateStore.readInstalledVersion(instanceRoot));
        assertFalse(JournalStore.exists(instanceRoot));

        String commitLog = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(commitLog.contains("BACKUP_MOVE"));
        assertTrue(commitLog.contains("mods-backup-pre-chiffon/" + ts + "/legacy-old-1.jar"));
    }

    @Test
    void midCommitFailureRollsBackMovedLegacyJarsToModsDirectory(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance-rollback");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] legacy1Bytes = "OLD-MOD-ALPHA".getBytes(StandardCharsets.UTF_8);
        byte[] legacy2Bytes = "OLD-MOD-BETA".getBytes(StandardCharsets.UTF_8);
        byte[] newMod1Bytes = "NEW-MOD-1".getBytes(StandardCharsets.UTF_8);
        byte[] newMod2Bytes = "NEW-MOD-2".getBytes(StandardCharsets.UTF_8);

        Path legacy1 = instanceRoot.resolve("mods/old-alpha.jar");
        Path legacy2 = instanceRoot.resolve("mods/old-beta.jar");
        Files.write(legacy1, legacy1Bytes);
        Files.write(legacy2, legacy2Bytes);

        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/5.4.0";
        String staged1Rel = stagingRelDir + "/files/mods/new-1.jar";
        String staged2Rel = stagingRelDir + "/files/mods/new-2.jar";
        Files.createDirectories(instanceRoot.resolve(staged1Rel).getParent());
        Files.write(instanceRoot.resolve(staged1Rel), newMod1Bytes);
        Files.write(instanceRoot.resolve(staged2Rel), newMod2Bytes);

        String ts = "20261201-170500";
        List<BackupMove> backupMoves = List.of(
                new BackupMove("mods/old-alpha.jar", "mods-backup-pre-chiffon/" + ts + "/old-alpha.jar"),
                new BackupMove("mods/old-beta.jar", "mods-backup-pre-chiffon/" + ts + "/old-beta.jar")
        );
        List<JournalOperation> ops = List.of(
                new JournalOperation(JournalOperation.Type.REPLACE, "mods/new-1.jar", staged1Rel,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(newMod1Bytes), newMod1Bytes.length, null),
                new JournalOperation(JournalOperation.Type.REPLACE, "mods/new-2.jar", staged2Rel,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(newMod2Bytes), newMod2Bytes.length, null)
        );

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "5.4.0",
                PlatformDetector.detectCurrent().manifestKey(),
                "b".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRelDir,
                ops,
                Map.of(),
                Optional.empty(),
                null,
                backupMoves
        );
        JournalStore.save(instanceRoot, journal);

        // Simulate failure during the 2nd REPLACE op (AFTER both backup_moves have already executed!)
        TransactionCommitter failingCommitter = new TransactionCommitter(
                new PathSafetyPolicy(),
                (idx, op) -> {
                    if (idx == 1) {
                        throw new IOException("Simulated disk error while committing mods/new-2.jar");
                    }
                }
        );
        HelperRunner runner = new HelperRunner(
                failingCommitter,
                new ProcessExitWaiter(),
                HelperRunner.RelaunchLauncher.DEFAULT,
                Clock.fixed(Instant.parse("2026-12-01T09:05:00Z"), ZoneOffset.UTC)
        );

        HelperArgs args = new HelperArgs(JournalStore.journalFilePath(instanceRoot), null, null, 5_000L, 50L, 0L);
        HelperExecutionResult failed = runner.execute(args);

        assertEquals(HelperExecutionResult.EXIT_COMMIT_FAILED_RETRYABLE, failed.exitCode());
        assertEquals(HelperExecutionResult.Status.COMMIT_FAILED_RETRYABLE, failed.status());

        // CRITICAL: Both legacy JARs MUST be rolled back to mods/ with original bytes intact,
        // AND the already-moved mods/new-1.jar MUST be rolled back (deleted from mods/ and restored to staging, P0-1)!
        assertFalse(Files.exists(instanceRoot.resolve("mods/new-1.jar")), "mods/new-1.jar must be rolled back on op 2 failure");
        assertTrue(Files.exists(instanceRoot.resolve(staged1Rel)), "mods/new-1.jar must be restored to staging for retry");
        assertTrue(Files.exists(legacy1), "old-alpha.jar must be rolled back to mods/");
        assertTrue(Files.exists(legacy2), "old-beta.jar must be rolled back to mods/");
        assertArrayEquals(legacy1Bytes, Files.readAllBytes(legacy1));
        assertArrayEquals(legacy2Bytes, Files.readAllBytes(legacy2));

        // Backup directory should have no leftover files (and empty dir cleaned up)
        assertFalse(Files.exists(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts + "/old-alpha.jar")));
        assertFalse(Files.exists(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts + "/old-beta.jar")));
        assertFalse(Files.exists(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts)));

        // Journal preserved for retry
        assertTrue(JournalStore.exists(instanceRoot));

        String commitLog = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(commitLog.contains("BACKUP_MOVE"));
        assertTrue(commitLog.contains("BACKUP_ROLLBACK"));
        assertTrue(commitLog.contains("RESTORED"));

        // Retry with healthy committer -> succeeds cleanly from preserved journal!
        HelperExecutionResult retried = new HelperRunner().execute(args);
        assertEquals(HelperExecutionResult.EXIT_OK, retried.exitCode());
        assertFalse(Files.exists(legacy1));
        assertFalse(Files.exists(legacy2));
        assertArrayEquals(legacy1Bytes, Files.readAllBytes(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts + "/old-alpha.jar")));
        assertArrayEquals(legacy2Bytes, Files.readAllBytes(instanceRoot.resolve("mods-backup-pre-chiffon/" + ts + "/old-beta.jar")));
        assertArrayEquals(newMod1Bytes, Files.readAllBytes(instanceRoot.resolve("mods/new-1.jar")));
        assertArrayEquals(newMod2Bytes, Files.readAllBytes(instanceRoot.resolve("mods/new-2.jar")));
    }
}
