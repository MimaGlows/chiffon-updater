package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.tx.JournalOperation;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.tx.TransactionStager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.3.5 release-freeze regression tests verifying HelperRunner releases update.lock
 * BEFORE spawning the relaunched JVM and never deletes relaunch files before acquiring the lock.
 */
class HelperLockOrderRegressionTest {

    @Test
    void helperReleasesUpdateLockBeforeCallingRelaunch(@TempDir Path root) throws Exception {
        byte[] content = "updated-mod-jar".getBytes(StandardCharsets.UTF_8);
        String sha = HashUtil.sha256Hex(content);
        String stagingRel = ".chiffon-staging/1.0.1-tx-helper-lock";
        Path stagedFile = root.resolve(stagingRel + "/files/mods/test.jar");
        Files.createDirectories(stagedFile.getParent());
        Files.write(stagedFile, content);

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-helper-lock",
                "1.0.1",
                "win32-x64",
                "a".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRel,
                List.of(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        "mods/test.jar",
                        stagingRel + "/files/mods/test.jar",
                        HashAlgorithm.SHA256,
                        sha,
                        content.length,
                        null
                )),
                Map.of(),
                Optional.empty()
        );
        JournalStore.save(root, journal);

        Path relaunchFile = root.resolve(TransactionStager.STAGING_ROOT_DIR).resolve("relaunch-command-tx-helper-lock.json");
        RelaunchCommand.of(root, List.of("java", "-version")).writeToFile(relaunchFile);

        Path lockFile = root.resolve(TransactionStager.STAGING_ROOT_DIR).resolve(HelperRunner.LOCK_FILENAME);
        AtomicBoolean lockWasFreeDuringRelaunch = new AtomicBoolean(false);

        HelperRunner runner = new HelperRunner(
                new TransactionCommitter(),
                new ProcessExitWaiter(),
                cmd -> {
                    // Attempt to acquire an exclusive lock on update.lock from inside the relaunch callback:
                    // MUST succeed, proving HelperRunner released update.lock BEFORE calling maybeRelaunch().
                    try (FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.WRITE);
                         FileLock lock = ch.tryLock()) {
                        lockWasFreeDuringRelaunch.set(lock != null);
                    }
                    return 4242L;
                },
                Clock.fixed(Instant.parse("2026-12-20T00:00:00Z"), ZoneOffset.UTC)
        );

        HelperExecutionResult result = runner.execute(new HelperArgs(
                JournalStore.journalFilePath(root),
                null,
                relaunchFile,
                1000L,
                50L,
                0L,
                true
        ));

        assertEquals(HelperExecutionResult.Status.SUCCEEDED, result.status());
        assertTrue(result.relaunchSucceeded());
        assertTrue(lockWasFreeDuringRelaunch.get(),
                "update.lock MUST already be released before maybeRelaunch() spawns the new JVM");
    }

    @Test
    void contendedHelperDoesNotDeleteRelaunchCommandFileBeforeLockAcquisition(@TempDir Path root) throws Exception {
        Path stagingRoot = root.resolve(TransactionStager.STAGING_ROOT_DIR);
        Files.createDirectories(stagingRoot);
        Path lockFile = stagingRoot.resolve(HelperRunner.LOCK_FILENAME);
        Path relaunchFile = stagingRoot.resolve("relaunch-command-active-tx.json");
        RelaunchCommand.of(root, List.of("java", "-version")).writeToFile(relaunchFile);

        try (FileChannel holder = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock heldLock = holder.tryLock()) {
            assertTrue(heldLock != null);
            HelperRunner runner = new HelperRunner(
                    new TransactionCommitter(),
                    new ProcessExitWaiter(),
                    cmd -> 1L,
                    Clock.systemUTC()
            );
            HelperExecutionResult res = runner.execute(new HelperArgs(
                    JournalStore.journalFilePath(root),
                    null,
                    relaunchFile,
                    1000L,
                    50L,
                    0L,
                    true
            ));
            assertEquals(HelperExecutionResult.Status.ALREADY_LOCKED, res.status());
            assertTrue(Files.isRegularFile(relaunchFile),
                    "Contended helper exiting ALREADY_LOCKED must NOT delete the active helper's relaunch file");
        }
    }
}
