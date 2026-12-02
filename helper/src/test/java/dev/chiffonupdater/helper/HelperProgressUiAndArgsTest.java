package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.tx.JournalOperation;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests helper progress UI callbacks and {@code --no-ui} argument parsing (P1 #3).
 */
class HelperProgressUiAndArgsTest {

    @Test
    void helperArgsParsesNoUiFlag(@TempDir Path tempDir) {
        Path journal = tempDir.resolve(".chiffon-journal.json");
        HelperArgs parsed = HelperArgs.parse(new String[]{"--journal", journal.toString(), "--no-ui"});
        assertTrue(parsed.noUi());
        assertEquals(journal.toAbsolutePath().normalize(), parsed.journalPath());
    }

    @Test
    void helperRunnerInvokesProgressUiLifecycleCallbacksAndClosesCleanly(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] content = "hello-mod".getBytes(StandardCharsets.UTF_8);
        String stagingRel = ".chiffon-staging/5.3.5";
        String stagedFileRel = stagingRel + "/files/mods/test.jar";
        Path stagedFile = instanceRoot.resolve(stagedFileRel);
        Files.createDirectories(stagedFile.getParent());
        Files.write(stagedFile, content);

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "5.3.5",
                RuntimePlatform.WIN32_X64.manifestKey(),
                "a".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRel,
                List.of(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        "mods/test.jar",
                        stagedFileRel,
                        HashAlgorithm.SHA256,
                        HashUtil.sha256Hex(content),
                        content.length,
                        null
                )),
                Map.of(),
                Optional.empty()
        );
        JournalStore.save(instanceRoot, journal);

        List<String> events = new ArrayList<>();
        HelperProgressUi recordingUi = new HelperProgressUi() {
            @Override
            public void onWaitingForGameExit(String targetVersion) {
                events.add("WAIT:" + targetVersion);
            }

            @Override
            public void onVerifyingStaging(String targetVersion, int totalOps) {
                events.add("VERIFY:" + targetVersion + ":" + totalOps);
            }

            @Override
            public void onCommitProgress(String targetVersion, int completed, int total, String currentPath) {
                events.add("PROGRESS:" + completed + "/" + total);
            }

            @Override
            public void onCommitFinished(String targetVersion, boolean succeeded, boolean willRelaunch, String detail) {
                events.add("DONE:" + succeeded);
            }

            @Override
            public void close() {
                events.add("CLOSE");
            }
        };

        HelperArgs args = new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                null,
                5000L,
                50L,
                0L,
                true
        );

        HelperExecutionResult result = new HelperRunner(
                new TransactionCommitter(),
                new ProcessExitWaiter(),
                HelperRunner.RelaunchLauncher.DEFAULT,
                Clock.systemUTC(),
                recordingUi
        ).execute(args);

        assertEquals(HelperExecutionResult.Status.SUCCEEDED, result.status());
        assertTrue(events.contains("WAIT:5.3.5"), "Events: " + events);
        assertTrue(events.contains("VERIFY:5.3.5:1"), "Events: " + events);
        assertTrue(events.contains("PROGRESS:1/1"), "Events: " + events);
        assertTrue(events.contains("DONE:true"), "Events: " + events);
        assertEquals("CLOSE", events.get(events.size() - 1));
    }
}
