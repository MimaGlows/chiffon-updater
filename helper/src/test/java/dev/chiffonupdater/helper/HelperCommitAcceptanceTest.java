package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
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
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Automated acceptance tests for the standalone commit helper process covering:
 * <ul>
 *   <li>A34: Wait for lock-holding child process exit -> replace locked JAR -> relaunch via command file (using built Fat JAR)</li>
 *   <li>A35: Target file held locked -> readable error naming file -> preserve journal &amp; resume next startup without re-downloading</li>
 *   <li>A36: 2 consecutive commit failures -> trip circuit breaker &amp; suppress relaunch</li>
 *   <li>A38: Mid-commit interruption -> resume from unfinished journal &amp; keep state consistent</li>
 *   <li>Edge cases: PID wait timeout, relaunch failure non-fatal to commit, CLI arg validation</li>
 * </ul>
 */
class HelperCommitAcceptanceTest {

    @Test
    void a34_waitsForChildHoldingFileHandleExitThenCommitsAndRelaunchesViaFatJar(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] v1Bytes = "MOD-ACTIVE-V1-OLD-CONTENT".getBytes(StandardCharsets.UTF_8);
        byte[] v2Bytes = "MOD-ACTIVE-V2-NEW-CONTENT-REPLACED".getBytes(StandardCharsets.UTF_8);
        byte[] newModBytes = "MOD-BRAND-NEW-V2".getBytes(StandardCharsets.UTF_8);
        byte[] removedBytes = "MOD-OBSOLETE-V1".getBytes(StandardCharsets.UTF_8);

        Path activeMod = instanceRoot.resolve("mods/active-mod.jar");
        Path removedMod = instanceRoot.resolve("mods/removed-mod.jar");
        Files.write(activeMod, v1Bytes);
        Files.write(removedMod, removedBytes);

        saveInitialState(instanceRoot, "1.0.0", Map.of(
                "mods/active-mod.jar", recordFor(activeMod, v1Bytes),
                "mods/removed-mod.jar", recordFor(removedMod, removedBytes)
        ));

        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        Path stagedActive = stageFile(instanceRoot, stagingRelDir + "/files/mods/active-mod.jar", v2Bytes);
        Path stagedNew = stageFile(instanceRoot, stagingRelDir + "/files/mods/new-mod.jar", newModBytes);

        List<JournalOperation> ops = List.of(
                replaceOp("mods/active-mod.jar", stagingRelDir + "/files/mods/active-mod.jar", v2Bytes),
                replaceOp("mods/new-mod.jar", stagingRelDir + "/files/mods/new-mod.jar", newModBytes),
                deleteOp("mods/removed-mod.jar", removedBytes)
        );
        saveJournal(instanceRoot, "2.0.0", stagingRelDir, ops, Map.of());
        assertTrue(Files.exists(stagedActive));
        assertTrue(Files.exists(stagedNew));

        // Copy built Fat JAR into .chiffon-staging/ just like NeoForge Mod will do at runtime
        Path builtHelperJar = resolveBuiltHelperJar();
        Path extractedHelperJar = instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR).resolve("chiffon-helper.jar");
        Files.createDirectories(extractedHelperJar.getParent());
        Files.copy(builtHelperJar, extractedHelperJar);

        // Place relaunch command file inside .chiffon-staging/ with Chinese + spaces to prove safe file transport
        Path markerFile = tempDir.resolve("relaunch-marker.txt");
        Path relaunchFile = instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR).resolve("relaunch.json");
        RelaunchCommand relaunchCmd = RelaunchCommand.of(instanceRoot, List.of(
                currentJavaExecutable(),
                "-cp",
                System.getProperty("java.class.path"),
                TestChildProcessHelper.class.getName(),
                "write-marker",
                markerFile.toString(),
                "Chiffon 启动成功",
                "arg with spaces"
        ));
        relaunchCmd.writeToFile(relaunchFile);

        // Spawn real child process holding a lock on mods/active-mod.jar for 500ms before exiting
        Path readyFile = tempDir.resolve("lock-ready.txt");
        Process lockHolder = spawnTestChild(
                "lock-and-exit",
                activeMod.toString(),
                readyFile.toString(),
                "500"
        );
        try {
            waitForFile(readyFile, 10_000L);
            long childPid = lockHolder.pid();

            // Execute standalone Fat JAR via `java -cp chiffon-helper.jar dev.chiffonupdater.helper.Main ...`
            Process helperProc = new ProcessBuilder(
                    currentJavaExecutable(),
                    "-cp",
                    extractedHelperJar.toString(),
                    Main.class.getName(),
                    "--journal", JournalStore.journalFilePath(instanceRoot).toString(),
                    "--pid", Long.toString(childPid),
                    "--relaunch", relaunchFile.toString(),
                    "--wait-timeout-ms", "15000",
                    "--post-exit-grace-ms", "150"
            ).redirectErrorStream(true).start();

            String helperOutput = new String(helperProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(helperProc.waitFor(20, TimeUnit.SECONDS), "Helper timed out; output=" + helperOutput);
            assertEquals(0, helperProc.exitValue(), "Helper failed; output=" + helperOutput);
            assertFalse(lockHolder.isAlive(), "Lock-holding child must have exited before helper finished");

            // Verify atomic replacement & deletion
            assertArrayEquals(v2Bytes, Files.readAllBytes(activeMod));
            assertArrayEquals(newModBytes, Files.readAllBytes(instanceRoot.resolve("mods/new-mod.jar")));
            assertFalse(Files.exists(removedMod));

            // Verify state updated, restart_attempts cleared, read-only version query works, journal & staging cleaned
            assertEquals(Optional.of("2.0.0"), StateStore.readInstalledVersion(instanceRoot));
            StateLoadResult stateLoad = StateStore.load(instanceRoot);
            assertEquals(StateLoadResult.Status.LOADED, stateLoad.status());
            assertTrue(stateLoad.state().restartAttempts().isEmpty());
            assertFalse(JournalStore.exists(instanceRoot));
            assertFalse(Files.exists(instanceRoot.resolve(stagingRelDir)));
            assertFalse(Files.exists(relaunchFile));

            // Verify relaunched process actually ran with exact UTF-8 + spaces arguments
            waitForFile(markerFile, 10_000L);
            assertEquals("Chiffon 启动成功|arg with spaces", Files.readString(markerFile, StandardCharsets.UTF_8));

            // Verify commit audit log
            String commitLog = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
            assertTrue(commitLog.contains("HELPER_START"));
            assertTrue(commitLog.contains("PID_WAIT_EXIT"));
            assertTrue(commitLog.contains("COMMITTED"));
            assertTrue(commitLog.contains("DELETED"));
            assertTrue(commitLog.contains("HELPER_COMMIT_SUCCEEDED"));
            assertTrue(commitLog.contains("HELPER_RELAUNCH_STARTED"));
        } finally {
            lockHolder.destroyForcibly();
        }
    }

    @Test
    void a35_lockedTargetFileLogsReadableErrorAndResumesNextStartupWithoutRedownload(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] v1Bytes = "BUSY-MOD-V1".getBytes(StandardCharsets.UTF_8);
        byte[] v2Bytes = "BUSY-MOD-V2-UPDATED".getBytes(StandardCharsets.UTF_8);
        Path busyMod = instanceRoot.resolve("mods/busy-mod.jar");
        Files.write(busyMod, v1Bytes);

        saveInitialState(instanceRoot, "1.0.0", Map.of("mods/busy-mod.jar", recordFor(busyMod, v1Bytes)));

        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        stageFile(instanceRoot, stagingRelDir + "/files/mods/busy-mod.jar", v2Bytes);
        saveJournal(
                instanceRoot,
                "2.0.0",
                stagingRelDir,
                List.of(replaceOp("mods/busy-mod.jar", stagingRelDir + "/files/mods/busy-mod.jar", v2Bytes)),
                Map.of()
        );

        HelperArgs args = new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                null,
                5_000L,
                50L,
                0L
        );

        boolean isWindows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        Process lockHolder = null;
        try {
            HelperRunner firstRunner;
            if (isWindows) {
                // On Windows, exercise a genuine external OS process holding an exclusive lock on busy-mod.jar
                Path readyFile = tempDir.resolve("a35-lock-ready.txt");
                lockHolder = spawnTestChild("lock-until-killed", busyMod.toString(), readyFile.toString());
                waitForFile(readyFile, 10_000L);
                firstRunner = new HelperRunner();
            } else {
                // On POSIX, rename(2) ignores advisory locks; inject deterministic AccessDeniedException
                TransactionCommitter lockedCommitter = new TransactionCommitter(
                        new PathSafetyPolicy(),
                        (idx, op) -> {
                            throw new AccessDeniedException(op.targetRelativePath());
                        }
                );
                firstRunner = new HelperRunner(lockedCommitter, new ProcessExitWaiter(), HelperRunner.RelaunchLauncher.DEFAULT, Clock.systemUTC());
            }

            // Attempt 1: fails due to locked file
            HelperExecutionResult failed = firstRunner.execute(args);
            assertEquals(HelperExecutionResult.EXIT_COMMIT_FAILED_RETRYABLE, failed.exitCode());
            assertEquals(HelperExecutionResult.Status.COMMIT_FAILED_RETRYABLE, failed.status());
            assertNotNull(failed.restartDecision());
            assertEquals(1, failed.restartDecision().attempts());
            assertFalse(failed.restartDecision().circuitBroken());

            // Verify failure log names the exact file and readable reason
            String logAfterFail = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
            assertTrue(logAfterFail.contains("FILE_LOCKED_OR_ACCESS_DENIED"), "Log missing lock category: " + logAfterFail);
            assertTrue(logAfterFail.contains("文件被占用"), "Log missing readable Chinese cause: " + logAfterFail);
            assertTrue(logAfterFail.contains("mods/busy-mod.jar"), "Log must name locked file: " + logAfterFail);

            // Verify journal & staging preserved and state version untouched with restart_attempts=1
            assertTrue(JournalStore.exists(instanceRoot));
            assertTrue(Files.exists(instanceRoot.resolve(stagingRelDir + "/files/mods/busy-mod.jar")));
            assertEquals(Optional.of("1.0.0"), StateStore.readInstalledVersion(instanceRoot));
            LocalState stateAfterFail = StateStore.load(instanceRoot).state();
            assertTrue(stateAfterFail.restartAttempts().isPresent());
            assertEquals(1, stateAfterFail.restartAttempts().get().attempts());
            assertEquals("mods/busy-mod.jar", stateAfterFail.restartAttempts().get().lastFailedPath());
        } finally {
            if (lockHolder != null) {
                lockHolder.destroyForcibly();
                lockHolder.waitFor(5, TimeUnit.SECONDS);
                Thread.sleep(150L);
            }
        }

        // Next startup / retry after lock is released: resumes directly from preserved journal + staging (ZERO re-download!)
        HelperExecutionResult recovered = new HelperRunner().execute(args);
        assertEquals(HelperExecutionResult.EXIT_OK, recovered.exitCode());
        assertEquals(HelperExecutionResult.Status.SUCCEEDED, recovered.status());
        assertArrayEquals(v2Bytes, Files.readAllBytes(busyMod));
        assertEquals(Optional.of("2.0.0"), StateStore.readInstalledVersion(instanceRoot));
        assertTrue(StateStore.load(instanceRoot).state().restartAttempts().isEmpty());
        assertFalse(JournalStore.exists(instanceRoot));
        assertFalse(Files.exists(instanceRoot.resolve(stagingRelDir)));
        assertTrue(Files.isRegularFile(instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR).resolve(HelperRunner.LOCK_FILENAME)));
    }

    @Test
    void a36_twoConsecutiveFailuresTripCircuitBreakerAndSuppressRelaunch(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] v1Bytes = "STUCK-V1".getBytes(StandardCharsets.UTF_8);
        byte[] v2Bytes = "STUCK-V2".getBytes(StandardCharsets.UTF_8);
        Path stuckMod = instanceRoot.resolve("mods/stuck-mod.jar");
        Files.write(stuckMod, v1Bytes);

        saveInitialState(instanceRoot, "1.0.0", Map.of("mods/stuck-mod.jar", recordFor(stuckMod, v1Bytes)));

        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        stageFile(instanceRoot, stagingRelDir + "/files/mods/stuck-mod.jar", v2Bytes);
        saveJournal(
                instanceRoot,
                "2.0.0",
                stagingRelDir,
                List.of(replaceOp("mods/stuck-mod.jar", stagingRelDir + "/files/mods/stuck-mod.jar", v2Bytes)),
                Map.of()
        );

        Path relaunchFile = tempDir.resolve("relaunch.json");
        RelaunchCommand.of(instanceRoot, List.of(currentJavaExecutable(), "-version")).writeToFile(relaunchFile);

        HelperArgs args = new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                relaunchFile,
                5_000L,
                50L,
                0L
        );

        TransactionCommitter alwaysLockedCommitter = new TransactionCommitter(
                new PathSafetyPolicy(),
                (idx, op) -> {
                    throw new AccessDeniedException(op.targetRelativePath());
                }
        );
        AtomicInteger relaunchCalls = new AtomicInteger(0);
        HelperRunner runner = new HelperRunner(
                alwaysLockedCommitter,
                new ProcessExitWaiter(),
                cmd -> {
                    relaunchCalls.incrementAndGet();
                    return 424242L;
                },
                Clock.fixed(Instant.parse("2026-11-30T12:00:00Z"), ZoneOffset.UTC)
        );

        // Failure #1: attempts=1, not circuit-broken yet -> relaunch is permitted
        HelperExecutionResult run1 = runner.execute(args);
        assertEquals(HelperExecutionResult.EXIT_COMMIT_FAILED_RETRYABLE, run1.exitCode());
        assertEquals(HelperExecutionResult.Status.COMMIT_FAILED_RETRYABLE, run1.status());
        assertEquals(1, run1.restartDecision().attempts());
        assertFalse(run1.restartDecision().circuitBroken());
        assertTrue(run1.relaunchAttempted());
        assertEquals(1, relaunchCalls.get());

        // Failure #2: attempts=2 -> CIRCUIT BREAKER TRIPS, MUST NOT RELAUNCH!
        HelperExecutionResult run2 = runner.execute(args);
        assertEquals(HelperExecutionResult.EXIT_CIRCUIT_BROKEN, run2.exitCode());
        assertEquals(HelperExecutionResult.Status.CIRCUIT_BROKEN, run2.status());
        assertEquals(2, run2.restartDecision().attempts());
        assertTrue(run2.restartDecision().circuitBroken());
        assertFalse(run2.relaunchAttempted(), "A36 failed: helper must NOT relaunch once circuit breaker trips");
        assertEquals(1, relaunchCalls.get(), "Relaunch counter must remain 1 after circuit break");

        // Verify state preserves restart_attempts=2 and offending path; journal & staging remain intact
        assertTrue(JournalStore.exists(instanceRoot));
        assertEquals(Optional.of("1.0.0"), StateStore.readInstalledVersion(instanceRoot));
        LocalState stateAfterTrip = StateStore.load(instanceRoot).state();
        assertTrue(stateAfterTrip.restartAttempts().isPresent());
        assertEquals(2, stateAfterTrip.restartAttempts().get().attempts());
        assertEquals("mods/stuck-mod.jar", stateAfterTrip.restartAttempts().get().lastFailedPath());

        String log = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(log.contains("HELPER_CIRCUIT_BROKEN"));
        assertTrue(log.contains("mods/stuck-mod.jar"));

        // Run #3 while already circuit-broken: immediately short-circuits without relaunch
        HelperExecutionResult run3 = runner.execute(args);
        assertEquals(HelperExecutionResult.EXIT_CIRCUIT_BROKEN, run3.exitCode());
        assertEquals(HelperExecutionResult.Status.CIRCUIT_BROKEN, run3.status());
        assertFalse(run3.relaunchAttempted());
        assertEquals(1, relaunchCalls.get());
        String logAfterRun3 = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(logAfterRun3.contains("HELPER_CIRCUIT_BROKEN_SKIPPED"));
    }

    @Test
    void a38_interruptedMidCommitResumesFromUnfinishedJournalAndKeepsStateConsistent(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));
        Files.createDirectories(instanceRoot.resolve("config"));

        // Existing retained file and player-installed mod
        byte[] keepBytes = "retain = true\n".getBytes(StandardCharsets.UTF_8);
        Path keepCfg = instanceRoot.resolve("config/keep.toml");
        Files.write(keepCfg, keepBytes);

        byte[] playerModBytes = "PLAYER-OWN-MOD".getBytes(StandardCharsets.UTF_8);
        Path playerMod = instanceRoot.resolve("mods/player-custom.jar");
        Files.write(playerMod, playerModBytes);

        // Two old managed mods to delete
        byte[] old1Bytes = "OLD-MOD-1".getBytes(StandardCharsets.UTF_8);
        byte[] old2Bytes = "OLD-MOD-2".getBytes(StandardCharsets.UTF_8);
        Path old1 = instanceRoot.resolve("mods/old-01.jar");
        Path old2 = instanceRoot.resolve("mods/old-02.jar");
        Files.write(old1, old1Bytes);
        Files.write(old2, old2Bytes);

        Map<String, ManagedFileRecord> initialManaged = new LinkedHashMap<>();
        initialManaged.put("config/keep.toml", recordFor(keepCfg, keepBytes));
        initialManaged.put("mods/old-01.jar", recordFor(old1, old1Bytes));
        initialManaged.put("mods/old-02.jar", recordFor(old2, old2Bytes));
        saveInitialState(instanceRoot, "1.0.0", initialManaged);

        // Stage 8 REPLACE operations + 2 DELETE operations = 10 total operations
        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        List<JournalOperation> ops = new ArrayList<>();
        Map<String, byte[]> expectedNewContents = new LinkedHashMap<>();
        for (int i = 1; i <= 8; i++) {
            String rel = String.format("mods/mod-%02d.jar", i);
            byte[] content = ("MOD-V2-PAYLOAD-" + i).getBytes(StandardCharsets.UTF_8);
            expectedNewContents.put(rel, content);
            String stagedRel = stagingRelDir + "/files/" + rel;
            stageFile(instanceRoot, stagedRel, content);
            ops.add(replaceOp(rel, stagedRel, content));
        }
        ops.add(deleteOp("mods/old-01.jar", old1Bytes));
        ops.add(deleteOp("mods/old-02.jar", old2Bytes));

        saveJournal(
                instanceRoot,
                "2.0.0",
                stagingRelDir,
                ops,
                Map.of("config/keep.toml", recordFor(keepCfg, keepBytes))
        );

        HelperArgs args = new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                null,
                5_000L,
                50L,
                0L
        );

        // Part 1 (P0-1): Catchable mid-commit IOException at op 4 rolls back ops 0..3 cleanly and restores staged files
        TransactionCommitter failingCommitter = new TransactionCommitter(
                new PathSafetyPolicy(),
                (idx, op) -> {
                    if (idx == 4) {
                        throw new IOException("Simulated disk error at op " + idx);
                    }
                }
        );
        HelperRunner failingRunner = new HelperRunner(
                failingCommitter,
                new ProcessExitWaiter(),
                HelperRunner.RelaunchLauncher.DEFAULT,
                Clock.systemUTC()
        );

        HelperExecutionResult failedRun = failingRunner.execute(args);
        assertEquals(HelperExecutionResult.EXIT_COMMIT_FAILED_RETRYABLE, failedRun.exitCode());
        assertEquals(4, failedRun.commitResult().committedOperations());
        assertEquals(10, failedRun.commitResult().totalOperations());

        // P0-1: All 4 newly written mods were rolled back from mods/ AND restored to staging; state STILL at 1.0.0!
        for (int i = 1; i <= 4; i++) {
            String rel = String.format("mods/mod-%02d.jar", i);
            assertFalse(Files.exists(instanceRoot.resolve(rel)), "P0-1: " + rel + " must be rolled back");
            assertArrayEquals(expectedNewContents.get(rel), Files.readAllBytes(instanceRoot.resolve(stagingRelDir + "/files/" + rel)));
        }
        assertFalse(Files.exists(instanceRoot.resolve("mods/mod-05.jar")));
        assertTrue(JournalStore.exists(instanceRoot));
        assertEquals(Optional.of("1.0.0"), StateStore.readInstalledVersion(instanceRoot));

        // Part 2 (A38): Simulate genuine hard power-loss / SIGKILL where first 4 files were already moved out of staging
        for (int i = 1; i <= 4; i++) {
            String rel = String.format("mods/mod-%02d.jar", i);
            Files.move(instanceRoot.resolve(stagingRelDir + "/files/" + rel), instanceRoot.resolve(rel));
        }

        // Run 2: clean helper resumes unfinished journal to completion recognizing ALREADY_COMMITTED targets!
        HelperExecutionResult resumed = new HelperRunner().execute(args);
        assertEquals(HelperExecutionResult.EXIT_OK, resumed.exitCode());
        assertEquals(HelperExecutionResult.Status.SUCCEEDED, resumed.status());
        assertEquals(10, resumed.commitResult().committedOperations());

        // All 8 new files landed, both old files deleted, retained & player files intact
        for (Map.Entry<String, byte[]> entry : expectedNewContents.entrySet()) {
            assertArrayEquals(entry.getValue(), Files.readAllBytes(instanceRoot.resolve(entry.getKey())));
        }
        assertFalse(Files.exists(old1));
        assertFalse(Files.exists(old2));
        assertArrayEquals(keepBytes, Files.readAllBytes(keepCfg));
        assertArrayEquals(playerModBytes, Files.readAllBytes(playerMod));

        // State is consistent at 2.0.0, restart_attempts cleared, journal & staging deleted
        assertEquals(Optional.of("2.0.0"), StateStore.readInstalledVersion(instanceRoot));
        LocalState finalState = StateStore.load(instanceRoot).state();
        assertTrue(finalState.restartAttempts().isEmpty());
        assertEquals(9, finalState.managedFiles().size()); // 8 new mods + config/keep.toml
        assertTrue(finalState.managedFiles().containsKey("config/keep.toml"));
        assertFalse(finalState.managedFiles().containsKey("mods/old-01.jar"));
        assertFalse(JournalStore.exists(instanceRoot));
        assertFalse(Files.exists(instanceRoot.resolve(stagingRelDir)));
        assertTrue(Files.isRegularFile(instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR).resolve(HelperRunner.LOCK_FILENAME)));

        String log = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(log.contains("OP_ROLLBACK"), "Rollback log should record P0-1 op rollback: " + log);
        assertTrue(log.contains("ALREADY_COMMITTED"), "Resume log should recognize already-moved targets: " + log);
    }

    @Test
    void pidWaitTimeoutLogsAndPreservesJournalWithoutModifyingFilesOrRelaunching(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] v1Bytes = "TIMEOUT-V1".getBytes(StandardCharsets.UTF_8);
        byte[] v2Bytes = "TIMEOUT-V2".getBytes(StandardCharsets.UTF_8);
        Path targetMod = instanceRoot.resolve("mods/timeout-mod.jar");
        Files.write(targetMod, v1Bytes);
        saveInitialState(instanceRoot, "1.0.0", Map.of("mods/timeout-mod.jar", recordFor(targetMod, v1Bytes)));

        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        stageFile(instanceRoot, stagingRelDir + "/files/mods/timeout-mod.jar", v2Bytes);
        saveJournal(
                instanceRoot,
                "2.0.0",
                stagingRelDir,
                List.of(replaceOp("mods/timeout-mod.jar", stagingRelDir + "/files/mods/timeout-mod.jar", v2Bytes)),
                Map.of()
        );

        Path readyFile = tempDir.resolve("timeout-ready.txt");
        Process stubbornChild = spawnTestChild("sleep-until-killed", readyFile.toString());
        try {
            waitForFile(readyFile, 10_000L);

            AtomicInteger relaunchCalls = new AtomicInteger(0);
            Path relaunchFile = tempDir.resolve("relaunch.json");
            RelaunchCommand.of(instanceRoot, List.of(currentJavaExecutable(), "-version")).writeToFile(relaunchFile);

            HelperArgs args = new HelperArgs(
                    JournalStore.journalFilePath(instanceRoot),
                    stubbornChild.pid(),
                    relaunchFile,
                    250L,
                    50L,
                    0L
            );
            HelperRunner runner = new HelperRunner(
                    new TransactionCommitter(),
                    new ProcessExitWaiter(),
                    cmd -> {
                        relaunchCalls.incrementAndGet();
                        return 1L;
                    },
                    Clock.systemUTC()
            );

            HelperExecutionResult result = runner.execute(args);
            assertEquals(HelperExecutionResult.EXIT_PID_WAIT_TIMEOUT, result.exitCode());
            assertEquals(HelperExecutionResult.Status.PID_WAIT_TIMEOUT, result.status());
            assertFalse(result.relaunchAttempted());
            assertEquals(0, relaunchCalls.get());
            assertTrue(stubbornChild.isAlive(), "Helper must never kill the waiting game process on timeout");

            assertTrue(JournalStore.exists(instanceRoot));
            assertEquals(Optional.of("1.0.0"), StateStore.readInstalledVersion(instanceRoot));
            String log = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
            assertTrue(log.contains("PID_WAIT_TIMEOUT"));
        } finally {
            stubbornChild.toHandle().descendants().forEach(ProcessHandle::destroyForcibly);
            stubbornChild.destroyForcibly();
            boolean terminated = stubbornChild.waitFor(5, TimeUnit.SECONDS);
            assertTrue(terminated, "Failed to terminate stubbornChild pid=" + stubbornChild.pid());
        }

        // Verify target file remained untouched (read after child releases its exclusive Windows lock)
        assertArrayEquals(v1Bytes, Files.readAllBytes(targetMod));
    }

    @Test
    void relaunchFailureLogsErrorWithoutAffectingCompletedCommit(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] v2Bytes = "RELAUNCH-FAIL-V2".getBytes(StandardCharsets.UTF_8);
        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        stageFile(instanceRoot, stagingRelDir + "/files/mods/ok.jar", v2Bytes);
        saveJournal(
                instanceRoot,
                "2.0.0",
                stagingRelDir,
                List.of(replaceOp("mods/ok.jar", stagingRelDir + "/files/mods/ok.jar", v2Bytes)),
                Map.of()
        );

        Path relaunchFile = tempDir.resolve("bad-relaunch.json");
        RelaunchCommand.of(instanceRoot, List.of(tempDir.resolve("non-existent-binary-xyz").toString()))
                .writeToFile(relaunchFile);

        HelperArgs args = new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                relaunchFile,
                5_000L,
                50L,
                0L
        );

        HelperExecutionResult result = new HelperRunner().execute(args);
        assertEquals(HelperExecutionResult.EXIT_OK, result.exitCode());
        assertEquals(HelperExecutionResult.Status.SUCCEEDED, result.status());
        assertTrue(result.relaunchAttempted());
        assertFalse(result.relaunchSucceeded());
        assertNotNull(result.relaunchError());

        // File commit & state transition are completely intact despite relaunch failure
        assertArrayEquals(v2Bytes, Files.readAllBytes(instanceRoot.resolve("mods/ok.jar")));
        assertEquals(Optional.of("2.0.0"), StateStore.readInstalledVersion(instanceRoot));
        assertFalse(JournalStore.exists(instanceRoot));
        assertFalse(Files.exists(instanceRoot.resolve(stagingRelDir)));
        assertTrue(Files.isRegularFile(instanceRoot.resolve(TransactionStager.STAGING_ROOT_DIR).resolve(HelperRunner.LOCK_FILENAME)));

        String log = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(log.contains("HELPER_COMMIT_SUCCEEDED"));
        assertTrue(log.contains("HELPER_RELAUNCH_FAILED"));
    }

    @Test
    void mainReturnsUsageErrorOnInvalidArguments() {
        assertEquals(HelperExecutionResult.EXIT_USAGE_ERROR, Main.run(new String[0]));
        assertEquals(HelperExecutionResult.EXIT_USAGE_ERROR, Main.run(new String[]{"--unknown"}));
        assertEquals(HelperExecutionResult.EXIT_USAGE_ERROR, Main.run(new String[]{"--journal", "x", "--pid", "not-a-num"}));
    }

    // ---- Test fixture helpers ----

    private static Path resolveBuiltHelperJar() {
        String prop = System.getProperty("chiffon.helper.jar");
        if (prop != null && !prop.isBlank()) {
            Path p = Path.of(prop);
            assertTrue(Files.isRegularFile(p), "Built chiffon-helper.jar not found at " + p);
            return p;
        }
        Path fallback = Path.of("build/libs/chiffon-helper.jar").toAbsolutePath().normalize();
        assertTrue(Files.isRegularFile(fallback), "Built chiffon-helper.jar not found at " + fallback);
        return fallback;
    }

    private static String currentJavaExecutable() {
        Path bin = Path.of(System.getProperty("java.home"), "bin");
        Path winJava = bin.resolve("java.exe");
        if (Files.isRegularFile(winJava)) {
            return winJava.toString();
        }
        return bin.resolve("java").toString();
    }

    private static Process spawnTestChild(String... args) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add(currentJavaExecutable());
        cmd.add("-cp");
        cmd.add(System.getProperty("java.class.path"));
        cmd.add(TestChildProcessHelper.class.getName());
        cmd.addAll(List.of(args));
        return new ProcessBuilder(cmd).redirectErrorStream(true).start();
    }

    private static void waitForFile(Path file, long timeoutMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (!Files.exists(file)) {
            if (System.nanoTime() >= deadline) {
                throw new AssertionError("Timed out waiting for file to appear: " + file);
            }
            Thread.sleep(25L);
        }
    }

    private static Path stageFile(Path instanceRoot, String relativePosixPath, byte[] bytes) throws IOException {
        Path dest = instanceRoot;
        for (String seg : relativePosixPath.split("/")) {
            dest = dest.resolve(seg);
        }
        Files.createDirectories(dest.getParent());
        Files.write(dest, bytes);
        return dest;
    }

    private static ManagedFileRecord recordFor(Path file, byte[] bytes) throws IOException {
        BasicFileAttributes attrs = Files.readAttributes(file, BasicFileAttributes.class);
        return ManagedFileRecord.fromAttributes(attrs, HashAlgorithm.SHA256, HashUtil.sha256Hex(bytes));
    }

    private static JournalOperation replaceOp(String targetRel, String stagedRel, byte[] bytes) {
        return new JournalOperation(
                JournalOperation.Type.REPLACE,
                targetRel,
                stagedRel,
                HashAlgorithm.SHA256,
                HashUtil.sha256Hex(bytes),
                bytes.length,
                null
        );
    }

    private static JournalOperation deleteOp(String targetRel, byte[] expectedCurrentBytes) {
        return new JournalOperation(
                JournalOperation.Type.DELETE,
                targetRel,
                null,
                HashAlgorithm.SHA256,
                HashUtil.sha256Hex(expectedCurrentBytes),
                0L,
                null
        );
    }

    private static void saveInitialState(
            Path instanceRoot,
            String version,
            Map<String, ManagedFileRecord> managedFiles
    ) throws IOException {
        RuntimePlatform platform = PlatformDetector.detectCurrent();
        LocalState state = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                version,
                platform.manifestKey(),
                "0".repeat(64),
                "maintainer-test-key",
                managedFiles,
                Optional.empty(),
                Optional.empty()
        );
        StateStore.save(instanceRoot, state);
    }

    private static void saveJournal(
            Path instanceRoot,
            String targetVersion,
            String stagingRelDir,
            List<JournalOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles
    ) throws IOException {
        RuntimePlatform platform = PlatformDetector.detectCurrent();
        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                targetVersion,
                platform.manifestKey(),
                "1".repeat(64),
                "maintainer-test-key",
                Instant.now(),
                0,
                stagingRelDir,
                operations,
                retainedManagedFiles,
                Optional.empty()
        );
        JournalStore.save(instanceRoot, journal);
    }

    @Test
    void helperCommitsMcefRuntimeInstallAndTransactionalRemovalCleanly(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance-mcef");
        Files.createDirectories(instanceRoot.resolve("mods"));
        RuntimePlatform platform = PlatformDetector.detectCurrent();
        String targetDir = dev.chiffonupdater.core.mcef.McefPlatformSpec.defaultTargetDir(platform);
        String checksumFile = dev.chiffonupdater.core.mcef.McefPlatformSpec.defaultChecksumFile(platform);

        // 1. Stage MCEF install journal (REPLACE_MCEF_DIR + UPDATE_MCEF_PROPERTIES)
        String stagingRel = TransactionStager.STAGING_ROOT_DIR + "/5.4.0";
        byte[] dllBytes = "HELPER-MCEF-DLL-BYTES".getBytes(StandardCharsets.UTF_8);
        String dllSha = HashUtil.sha256Hex(dllBytes);
        byte[] csBytes = "HELPER-CHECKSUM-OK\n".getBytes(StandardCharsets.UTF_8);
        String csSha = HashUtil.sha256Hex(csBytes);
        byte[] propsBytes = dev.chiffonupdater.core.mcef.McefPropertiesEditor.renderManagedInstallBytes(null, Optional.empty());
        String propsSha = HashUtil.sha256Hex(propsBytes);

        stageFile(instanceRoot, stagingRel + "/mcef/runtime/d3dcompiler_47.dll", dllBytes);
        stageFile(instanceRoot, stagingRel + "/mcef/checksum.sha256", csBytes);
        stageFile(instanceRoot, stagingRel + "/mcef/mcef.properties", propsBytes);

        var installManifest = new dev.chiffonupdater.core.tx.McefRuntimeCommitManifest(
                dev.chiffonupdater.core.tx.McefRuntimeCommitManifest.Action.INSTALL,
                "2.1.6",
                platform.manifestKey(),
                "web_background",
                targetDir,
                checksumFile,
                stagingRel + "/mcef/checksum.sha256",
                csSha,
                dllSha,
                Map.of("d3dcompiler_47.dll", dllSha),
                List.of(new dev.chiffonupdater.core.tx.McefRuntimeCommitManifest.FileEntry(
                        "d3dcompiler_47.dll",
                        targetDir + "/d3dcompiler_47.dll",
                        dllSha,
                        dllBytes.length,
                        false
                )),
                List.of(),
                true,
                null
        );
        byte[] installManifestBytes = installManifest.toJsonBytes();
        stageFile(instanceRoot, stagingRel + "/mcef/commit-manifest.json", installManifestBytes);

        List<JournalOperation> installOps = List.of(
                new JournalOperation(
                        JournalOperation.Type.REPLACE_MCEF_DIR,
                        targetDir,
                        stagingRel + "/mcef/runtime",
                        HashAlgorithm.SHA256,
                        HashUtil.sha256Hex(installManifestBytes),
                        dllBytes.length,
                        null,
                        stagingRel + "/mcef/commit-manifest.json"
                ),
                new JournalOperation(
                        JournalOperation.Type.UPDATE_MCEF_PROPERTIES,
                        dev.chiffonupdater.core.mcef.McefPlatformSpec.MCEF_PROPERTIES_PATH,
                        stagingRel + "/mcef/mcef.properties",
                        HashAlgorithm.SHA256,
                        propsSha,
                        propsBytes.length,
                        null
                )
        );
        saveJournal(instanceRoot, "5.4.0", stagingRel, installOps, Map.of());

        HelperRunner runner = new HelperRunner(
                new TransactionCommitter(),
                new ProcessExitWaiter(),
                cmd -> 0L,
                Clock.fixed(Instant.parse("2026-12-02T12:00:00Z"), ZoneOffset.UTC),
                HelperProgressUi.NO_OP
        );
        HelperExecutionResult installRes = runner.execute(new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                null,
                5_000L,
                50L,
                0L,
                true
        ));
        assertEquals(HelperExecutionResult.Status.SUCCEEDED, installRes.status());
        assertArrayEquals(dllBytes, Files.readAllBytes(instanceRoot.resolve(targetDir + "/d3dcompiler_47.dll")));
        assertArrayEquals(csBytes, Files.readAllBytes(instanceRoot.resolve(checksumFile)));
        assertTrue(dev.chiffonupdater.core.mcef.McefPropertiesEditor.readIfExists(
                instanceRoot.resolve(dev.chiffonupdater.core.mcef.McefPlatformSpec.MCEF_PROPERTIES_PATH)
        ).orElseThrow().isSkipDownloadTrue());
        assertTrue(StateStore.load(instanceRoot).state().mcefRuntime().isPresent());

        // 2. Stage MCEF removal journal (DELETE_MCEF_RUNTIME + reset mcef.properties)
        String stagingRel2 = TransactionStager.STAGING_ROOT_DIR + "/5.4.1";
        var removeManifest = new dev.chiffonupdater.core.tx.McefRuntimeCommitManifest(
                dev.chiffonupdater.core.tx.McefRuntimeCommitManifest.Action.REMOVE,
                "2.1.6",
                platform.manifestKey(),
                "web_background",
                targetDir,
                checksumFile,
                null,
                null,
                dllSha,
                Map.of("d3dcompiler_47.dll", dllSha),
                List.of(),
                List.of(targetDir + "/d3dcompiler_47.dll"),
                true,
                null
        );
        byte[] removeManifestBytes = removeManifest.toJsonBytes();
        stageFile(instanceRoot, stagingRel2 + "/mcef/remove-manifest.json", removeManifestBytes);

        byte[] resetPropsBytes = dev.chiffonupdater.core.mcef.McefPropertiesEditor.renderResetSkipDownloadBytes(
                instanceRoot.resolve(dev.chiffonupdater.core.mcef.McefPlatformSpec.MCEF_PROPERTIES_PATH),
                Optional.empty()
        ).orElseThrow();
        stageFile(instanceRoot, stagingRel2 + "/mcef/mcef-reset.properties", resetPropsBytes);

        List<JournalOperation> removeOps = List.of(
                new JournalOperation(
                        JournalOperation.Type.DELETE_MCEF_RUNTIME,
                        targetDir,
                        null,
                        HashAlgorithm.SHA256,
                        HashUtil.sha256Hex(removeManifestBytes),
                        0L,
                        null,
                        stagingRel2 + "/mcef/remove-manifest.json"
                ),
                new JournalOperation(
                        JournalOperation.Type.UPDATE_MCEF_PROPERTIES,
                        dev.chiffonupdater.core.mcef.McefPlatformSpec.MCEF_PROPERTIES_PATH,
                        stagingRel2 + "/mcef/mcef-reset.properties",
                        HashAlgorithm.SHA256,
                        HashUtil.sha256Hex(resetPropsBytes),
                        resetPropsBytes.length,
                        null
                )
        );
        saveJournal(instanceRoot, "5.4.1", stagingRel2, removeOps, Map.of());

        HelperExecutionResult removeRes = runner.execute(new HelperArgs(
                JournalStore.journalFilePath(instanceRoot),
                null,
                null,
                5_000L,
                50L,
                0L,
                true
        ));
        assertEquals(HelperExecutionResult.Status.SUCCEEDED, removeRes.status());
        assertFalse(Files.exists(instanceRoot.resolve(targetDir + "/d3dcompiler_47.dll")));
        assertFalse(Files.exists(instanceRoot.resolve(checksumFile)));
        assertFalse(dev.chiffonupdater.core.mcef.McefPropertiesEditor.readIfExists(
                instanceRoot.resolve(dev.chiffonupdater.core.mcef.McefPlatformSpec.MCEF_PROPERTIES_PATH)
        ).orElseThrow().isSkipDownloadTrue());
        assertTrue(StateStore.load(instanceRoot).state().mcefRuntime().isEmpty());
    }
}
