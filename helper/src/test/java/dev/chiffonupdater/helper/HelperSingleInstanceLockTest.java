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
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HelperSingleInstanceLockTest {

    @Test
    void c1_secondHelperExitsCleanlyWithAlreadyLockedWhenFirstHoldsUpdateLock(@TempDir Path instanceRoot) throws Exception {
        Path stagingRoot = instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR);
        Files.createDirectories(stagingRoot);

        // Prepare a valid pending journal so if locking were absent, helper would attempt to commit it
        Path stagedMod = stagingRoot.resolve("1.0.0/files/mods/demo.jar");
        Files.createDirectories(stagedMod.getParent());
        byte[] modBytes = "DEMO-MOD".getBytes(StandardCharsets.UTF_8);
        Files.write(stagedMod, modBytes);
        String hash = HashUtil.sha256Hex(modBytes);

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-lock-1",
                "1.0.0",
                "win32-x64",
                hash,
                "key-1",
                Instant.now(),
                0,
                ".chiffon-staging/1.0.0",
                List.of(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        "mods/demo.jar",
                        ".chiffon-staging/1.0.0/files/mods/demo.jar",
                        HashAlgorithm.SHA256,
                        hash,
                        modBytes.length,
                        null
                )),
                Map.of(),
                Optional.empty()
        );
        JournalStore.save(instanceRoot, journal);

        Path lockFile = stagingRoot.resolve(HelperRunner.LOCK_FILENAME);
        try (FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock heldLock = ch.lock()) {
            assertTrue(heldLock.isValid());

            HelperArgs args = new HelperArgs(
                    JournalStore.journalFilePath(instanceRoot),
                    null,
                    null,
                    1000L,
                    50L,
                    0L
            );
            HelperRunner runner = new HelperRunner(
                    new TransactionCommitter(),
                    new ProcessExitWaiter(),
                    cmd -> 0L,
                    Clock.systemUTC()
            );

            HelperExecutionResult result = runner.execute(args);
            assertEquals(HelperExecutionResult.Status.ALREADY_LOCKED, result.status());
            assertEquals(HelperExecutionResult.EXIT_ALREADY_LOCKED, result.exitCode());
            // Pending journal and mods/ must remain completely untouched
            assertTrue(JournalStore.exists(instanceRoot));
            assertFalse(Files.exists(instanceRoot.resolve("mods/demo.jar")));
        }
    }

    @Test
    void f06_helperDeletesRelaunchCommandFileImmediatelyEvenWhenJournalMissing(@TempDir Path instanceRoot) throws Exception {
        Path stagingRoot = instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR);
        Files.createDirectories(stagingRoot);
        Path relaunchFile = stagingRoot.resolve("relaunch-command.json");
        Files.writeString(relaunchFile, """
                {
                  "schema_version": 1,
                  "working_dir": ".",
                  "command": ["java", "-version"]
                }
                """, StandardCharsets.UTF_8);

        HelperArgs args = new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                relaunchFile,
                1000L,
                50L,
                0L
        );
        HelperRunner runner = new HelperRunner(
                new TransactionCommitter(),
                new ProcessExitWaiter(),
                cmd -> 0L,
                Clock.systemUTC()
        );

        HelperExecutionResult result = runner.execute(args);
        assertEquals(HelperExecutionResult.Status.JOURNAL_MISSING, result.status());
        assertFalse(Files.exists(relaunchFile), "relaunch-command.json must be deleted immediately after preloading");
    }
}
