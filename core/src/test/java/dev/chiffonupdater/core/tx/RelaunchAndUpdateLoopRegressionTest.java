package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.SameVersionLoopRecord;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RelaunchAndUpdateLoopRegressionTest {

    @Test
    void parseWindowsCommandLinePreservesSpacesAndQuotes() {
        String cmdLine = "\"C:\\Program Files\\Eclipse Adoptium\\jdk-21\\bin\\javaw.exe\" "
                + "-Xmx4G -Djavax.net.ssl.trustStore=\"C:\\Users\\player\\My Trust\\trust.jks\" "
                + "cpw.mods.bootstraplauncher.BootstrapLauncher "
                + "--version \"Chiffon LAN E2E Test Pack\" "
                + "--gameDir \"C:\\Users\\player\\Downloads\\.minecraft\\versions\\Chiffon LAN E2E Test Pack\" "
                + "--demo "
                + "--assetsDir \"C:\\Program Files\\Minecraft Assets\"";

        List<String> argv = CommandLineParser.parseWindowsCommandLine(cmdLine);

        assertEquals("C:\\Program Files\\Eclipse Adoptium\\jdk-21\\bin\\javaw.exe", argv.get(0));
        assertEquals("-Xmx4G", argv.get(1));
        assertEquals("-Djavax.net.ssl.trustStore=C:\\Users\\player\\My Trust\\trust.jks", argv.get(2));
        assertEquals("cpw.mods.bootstraplauncher.BootstrapLauncher", argv.get(3));
        assertEquals("--version", argv.get(4));
        assertEquals("Chiffon LAN E2E Test Pack", argv.get(5));
        assertEquals("--gameDir", argv.get(6));
        assertEquals("C:\\Users\\player\\Downloads\\.minecraft\\versions\\Chiffon LAN E2E Test Pack", argv.get(7));
        assertEquals("--demo", argv.get(8));
        assertEquals("--assetsDir", argv.get(9));
        assertEquals("C:\\Program Files\\Minecraft Assets", argv.get(10));
    }

    @Test
    void flagAwareFallbackPreservesSpacesInMinecraftOptions() {
        String sunJavaCmd = "cpw.mods.bootstraplauncher.BootstrapLauncher "
                + "--username PlayerOne "
                + "--version Chiffon LAN E2E Test Pack "
                + "--gameDir C:\\Users\\player\\Downloads\\.minecraft\\versions\\Chiffon LAN E2E Test Pack "
                + "--demo "
                + "--assetsDir C:\\Users\\player\\My Assets";

        List<String> tokens = CommandLineParser.splitSunJavaCommandFlagAware(sunJavaCmd);

        assertEquals(List.of(
                "cpw.mods.bootstraplauncher.BootstrapLauncher",
                "--username", "PlayerOne",
                "--version", "Chiffon LAN E2E Test Pack",
                "--gameDir", "C:\\Users\\player\\Downloads\\.minecraft\\versions\\Chiffon LAN E2E Test Pack",
                "--demo",
                "--assetsDir", "C:\\Users\\player\\My Assets"
        ), tokens);
    }

    @Test
    void windowsProcessCommandLineQueryWorksOnWindows() {
        if (!PlatformDetector.detectCurrent().isWindows()) {
            return;
        }
        Optional<String> cmdLine = CommandLineParser.queryWindowsProcessCommandLine(ProcessHandle.current().pid());
        assertTrue(cmdLine.isPresent(), "Expected non-empty Win32_Process.CommandLine for current JVM");
        List<String> argv = CommandLineParser.parseWindowsCommandLine(cmdLine.get());
        assertFalse(argv.isEmpty());
        assertTrue(argv.get(0).toLowerCase().contains("java"), "Expected java executable in argv[0], got: " + argv.get(0));
    }

    @Test
    void sameVersionCommitIncrementsLoopCounterAndNewVersionOrManualRetryClearsIt(@TempDir Path instanceRoot) throws Exception {
        TransactionCommitter committer = new TransactionCommitter();
        String relPath = "config/fancymenu/options.txt";
        byte[] serverBytes = "S:custom_window_title = 'v1.0';\n".getBytes(StandardCharsets.UTF_8);
        String expectedHash = HashUtil.sha256Hex(serverBytes);

        // First install (null -> 1.0.0): should NOT count as a same-version loop
        CommitResult initial = commitSingleFile(committer, instanceRoot, "1.0.0", relPath, serverBytes, expectedHash);
        assertTrue(initial.succeeded());
        assertTrue(initial.updatedState().sameVersionLoop().isEmpty());

        // Simulate FancyMenu rewriting options.txt, then updater re-committing 1.0.0 -> cycle 1
        Files.writeString(instanceRoot.resolve(relPath), "REWRITTEN_BY_FANCYMENU_1", StandardCharsets.UTF_8);
        CommitResult cycle1 = commitSingleFile(committer, instanceRoot, "1.0.0", relPath, serverBytes, expectedHash);
        assertTrue(cycle1.succeeded());
        assertTrue(cycle1.updatedState().sameVersionLoop().isPresent());
        SameVersionLoopRecord rec1 = cycle1.updatedState().sameVersionLoop().get();
        assertEquals(1, rec1.cycles());
        assertEquals(List.of(relPath), rec1.offendingPaths());
        assertFalse(rec1.isTrippedFor("1.0.0", Instant.now()));

        // Simulate FancyMenu rewriting options.txt again, updater re-committing 1.0.0 -> cycle 2 (tripped!)
        Files.writeString(instanceRoot.resolve(relPath), "REWRITTEN_BY_FANCYMENU_2", StandardCharsets.UTF_8);
        CommitResult cycle2 = commitSingleFile(committer, instanceRoot, "1.0.0", relPath, serverBytes, expectedHash);
        assertTrue(cycle2.succeeded());
        SameVersionLoopRecord rec2 = cycle2.updatedState().sameVersionLoop().orElseThrow();
        assertEquals(2, rec2.cycles());
        assertTrue(rec2.isTrippedFor("1.0.0", Instant.now()));

        // Persisted in .chiffon-state.json across restarts
        LocalState reloaded = StateStore.load(instanceRoot).state();
        assertTrue(reloaded.sameVersionLoop().isPresent());
        assertTrue(reloaded.sameVersionLoop().get().isTrippedFor("1.0.0", Instant.now()));

        // Manual retry clears the loop breaker
        RestartLoopGuard.resetOnManualRetry(instanceRoot);
        assertTrue(StateStore.load(instanceRoot).state().sameVersionLoop().isEmpty());

        // Trigger cycle 1 again, then verify upgrading to a NEW version (1.1.0) clears same_version_loop
        commitSingleFile(committer, instanceRoot, "1.0.0", relPath, serverBytes, expectedHash);
        assertTrue(StateStore.load(instanceRoot).state().sameVersionLoop().isPresent());
        CommitResult upgraded = commitSingleFile(committer, instanceRoot, "1.1.0", relPath, serverBytes, expectedHash);
        assertTrue(upgraded.succeeded());
        assertTrue(upgraded.updatedState().sameVersionLoop().isEmpty());
    }

    @Test
    void applyModeInfersHotReloadForResourceAndShaderPacksAndRestartForModsAndConfig() {
        assertEquals(ApplyMode.RELOAD_RESOURCES, ApplyMode.inferFromPath("resourcepacks/glass.zip"));
        assertEquals(ApplyMode.RELOAD_RESOURCES, ApplyMode.inferFromPath("shaderpacks/Bliss.zip"));
        assertEquals(ApplyMode.RESTART, ApplyMode.inferFromPath("mods/demo.jar"));
        assertEquals(ApplyMode.RESTART, ApplyMode.inferFromPath("config/fancymenu/options.txt"));
        assertEquals(ApplyMode.RESTART, ApplyMode.inferFromPath("defaultconfigs/foo.toml"));

        OptionalGroupSpec rpGroup = new OptionalGroupSpec("rp", "RP", List.of("resourcepacks/"), List.of(), List.of());
        assertEquals(ApplyMode.RELOAD_RESOURCES, rpGroup.applyMode());

        OptionalGroupSpec mixedGroup = new OptionalGroupSpec("mix", "Mix", List.of("resourcepacks/", "mods/"), List.of(), List.of());
        assertEquals(ApplyMode.RESTART, mixedGroup.applyMode());

        assertEquals(ApplyMode.IMMEDIATE, ApplyMode.parse("immediate"));
        assertEquals(ApplyMode.RELOAD_RESOURCES, ApplyMode.parse("reload_resources"));
        assertEquals(ApplyMode.RESTART, ApplyMode.parse("restart"));

        SyncResult hotResult = new SyncResult(
                SyncResult.Status.COMMITTED_IN_PROCESS,
                "1.1.0",
                null,
                LocalState.empty(),
                null,
                null,
                null,
                false,
                ApplyMode.RELOAD_RESOURCES
        );
        assertFalse(hotResult.requiresRestart());

        SyncResult restartResult = new SyncResult(
                SyncResult.Status.COMMITTED_IN_PROCESS,
                "1.1.0",
                null,
                LocalState.empty(),
                null,
                null,
                null,
                false,
                ApplyMode.RESTART
        );
        assertTrue(restartResult.requiresRestart());
    }

    private static CommitResult commitSingleFile(
            TransactionCommitter committer,
            Path instanceRoot,
            String version,
            String relPath,
            byte[] content,
            String sha256
    ) throws Exception {
        String stagingDirRel = TransactionStager.STAGING_ROOT_DIR + "/" + version;
        String stagedRel = stagingDirRel + "/file-0.bin";
        Path stagedPath = instanceRoot.resolve(stagedRel);
        Files.createDirectories(stagedPath.getParent());
        Files.write(stagedPath, content);

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-" + version + "-" + System.nanoTime(),
                version,
                RuntimePlatform.WIN32_X64.manifestKey(),
                "idx-" + version,
                "k1",
                Instant.now(),
                0,
                stagingDirRel,
                List.of(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        relPath,
                        stagedRel,
                        HashAlgorithm.SHA256,
                        sha256,
                        content.length,
                        null
                )),
                Map.of(),
                Optional.empty()
        );
        return committer.commit(instanceRoot, journal, null);
    }
}
