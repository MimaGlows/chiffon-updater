package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.mcef.McefPropertiesEditor;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.CommitFailure;
import dev.chiffonupdater.core.tx.CommitFailureCategory;
import dev.chiffonupdater.core.tx.OperationType;
import dev.chiffonupdater.core.tx.RestartLoopGuard;
import dev.chiffonupdater.core.tx.SyncPlan;
import dev.chiffonupdater.core.tx.SyncPlanner;
import dev.chiffonupdater.core.tx.SyncResult;
import dev.chiffonupdater.neoforge.client.runtime.McefStartupPreflight;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterDiagnosticFormatter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for v0.1.2 NeoForge fixes:
 * <ul>
 *   <li>[K1/K2] Chiffon-managed MCEF preflight recovery (corrupt cache + fresh bootstrap first launch),
 *       session idempotency, {@code skip-download=true} preservation, and {@link SyncPlanner} re-install planning</li>
 *   <li>[K7] {@code same_version_loop} diagnostics showing up to 15 exact rewritten file paths,
 *       total count, overflow note, and {@code preserve} guidance in UI details and clipboard text</li>
 *   <li>i18n 100% key parity between {@code zh_cn.json} and {@code en_us.json}</li>
 * </ul>
 */
class V012NeoForgeFixesTest {

    @AfterEach
    void resetPreflightSession() {
        McefStartupPreflight.resetSessionStateForTesting();
    }

    @Test
    void managedRecoveryCleansCorruptCacheKeepsSkipDownloadTrueAndIsIdempotent(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("managed-corrupt");
        // Configure Chiffon source (bundled config present)
        Path chiffonCfg = instanceRoot.resolve("config/chiffon-updater.json");
        Files.createDirectories(chiffonCfg.getParent());
        Files.writeString(chiffonCfg, "{\"config_version\":1}\n", StandardCharsets.UTF_8);

        // Corrupt MCEF cache: d3dcompiler_47.dll missing while .sha256 marker still exists
        Path mcefDir = instanceRoot.resolve("mods/mcef-libraries/windows_amd64");
        Files.createDirectories(mcefDir);
        Files.writeString(mcefDir.resolve("libcef.dll"), "LIBCEF", StandardCharsets.UTF_8);
        Path marker = instanceRoot.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256");
        Files.writeString(marker, "OLD-SHA256", StandardCharsets.UTF_8);

        Path propsFile = instanceRoot.resolve("config/mcef/mcef.properties");
        Files.createDirectories(propsFile.getParent());
        Files.writeString(
                propsFile,
                "# Managed by Chiffon Updater\n" + McefPropertiesEditor.CHIFFON_MANAGED_MARKER + "\nskip-download=true\nuse-cache=true\n",
                StandardCharsets.UTF_8
        );

        McefStartupPreflight.PreflightReport first = McefStartupPreflight.ensureExecuted(
                instanceRoot,
                () -> true,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.MANAGED_RECOVERY_SUPPRESSED, first.outcome());
        assertTrue(first.managedRecoveryActive());
        assertTrue(McefStartupPreflight.isManagedRecoveryActive());
        assertFalse(Files.exists(mcefDir), "Corrupt platform directory must be cleaned");
        assertFalse(Files.exists(marker), "Stale .sha256 marker must be cleaned");
        assertTrue(McefPropertiesEditor.readIfExists(propsFile).orElseThrow().isSkipDownloadTrue(),
                "Managed recovery must keep skip-download=true so MCEF does not fall back to cinemamod.com");

        // Second call (e.g. from ChiffonUpdaterMod.<init>) must be idempotent and return cached report
        McefStartupPreflight.PreflightReport second = McefStartupPreflight.ensureExecuted(
                instanceRoot,
                () -> false,
                () -> RuntimePlatform.LINUX_X64,
                new PathSafetyPolicy()
        );
        assertEquals(first, second);

        // Clear temporary recovery must NOT reset files with CHIFFON_MANAGED_MARKER
        assertFalse(McefPropertiesEditor.clearTemporaryRecoverySkipDownloadAtomically(instanceRoot, new PathSafetyPolicy()));
        assertTrue(McefPropertiesEditor.readIfExists(propsFile).orElseThrow().isSkipDownloadTrue());
    }

    @Test
    void managedFreshFirstLaunchSuppressesInitAndSyncPlannerInstallsMcefRuntime(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("fresh-bootstrap");
        Path chiffonCfg = instanceRoot.resolve("config/chiffon-updater.json");
        Files.createDirectories(chiffonCfg.getParent());
        Files.writeString(chiffonCfg, "{\"config_version\":1}\n", StandardCharsets.UTF_8);

        McefStartupPreflight.PreflightReport report = McefStartupPreflight.ensureExecuted(
                instanceRoot,
                () -> true,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.MANAGED_RECOVERY_SUPPRESSED, report.outcome());
        assertTrue(McefStartupPreflight.isManagedRecoveryActive());

        Path propsFile = instanceRoot.resolve("config/mcef/mcef.properties");
        var loadedProps = McefPropertiesEditor.readIfExists(propsFile).orElseThrow();
        assertTrue(loadedProps.isSkipDownloadTrue());
        assertTrue(loadedProps.hasRecoveryMarker());

        // On Chiffon update screen, SyncPlanner detects missing managed mcef_runtime and plans INSTALL_MCEF_RUNTIME
        McefRuntimeArtifact artifact = new McefRuntimeArtifact(
                "2.1.6",
                URI.create("https://cdn.example.com/mcef/windows_amd64.tar.gz"),
                "a".repeat(64),
                OptionalLong.of(1024L),
                OptionalLong.of(4096L),
                "mods/mcef-libraries/windows_amd64",
                Optional.of("mods/mcef-libraries/windows_amd64.tar.gz.sha256"),
                Optional.empty(),
                Map.of("d3dcompiler_47.dll", "b".repeat(64)),
                Optional.empty(),
                Optional.empty(),
                true
        );
        StateLoadResult stateLoad = StateStore.load(instanceRoot);
        SyncPlanner planner = new SyncPlanner(new PathSafetyPolicy(), new LocalIntegrityChecker());
        SyncPlan plan = planner.plan(
                instanceRoot,
                "1.0.0",
                RuntimePlatform.WIN32_X64,
                "c".repeat(64),
                "key-1",
                List.of(),
                Optional.empty(),
                stateLoad,
                false,
                Optional.of(artifact)
        );
        assertTrue(plan.operations().stream().anyMatch(op -> op.type() == OperationType.INSTALL_MCEF_RUNTIME),
                "SyncPlanner must plan INSTALL_MCEF_RUNTIME after managed recovery preflight");

        // If a pack turned out NOT to manage mcef_runtime, temporary recovery flag can be cleanly cleared
        assertTrue(McefPropertiesEditor.clearTemporaryRecoverySkipDownloadAtomically(instanceRoot, new PathSafetyPolicy()));
        assertFalse(McefPropertiesEditor.readIfExists(propsFile).orElseThrow().isSkipDownloadTrue());
    }

    @Test
    void sameVersionLoopDiagnosticsListSpecificRewrittenPathsAndPreserveHint(@TempDir Path tempDir) {
        List<String> fifteen = new ArrayList<>();
        for (int i = 1; i <= 15; i++) {
            fifteen.add("config/mod-" + i + "/settings.toml");
        }
        CommitFailure failure = new CommitFailure(
                CommitFailureCategory.SAME_VERSION_UPDATE_LOOP,
                String.join(", ", fifteen) + " ... (+3 more, total 18)",
                "更新后文件被游戏改写",
                "Managed files rewritten on startup",
                "version=1.2.0, cycles=2, totalRewritten=18",
                fifteen,
                18
        );
        RestartLoopGuard.RestartDecision decision = new RestartLoopGuard.RestartDecision(true, "1.2.0", 2, 2, failure);
        SyncResult syncResult = new SyncResult(
                SyncResult.Status.CIRCUIT_BROKEN,
                "1.2.0",
                null,
                LocalState.empty(),
                null,
                failure,
                decision,
                false
        );

        UpdaterDiagnosticFormatter.ErrorReport report = UpdaterDiagnosticFormatter.fromSyncResult(
                syncResult,
                tempDir,
                "abcd1234ef567890"
        );
        assertEquals("SAME_VERSION_UPDATE_LOOP", report.errorCode());
        assertEquals("18", report.technicalDetails().get("RewrittenCount"));
        assertEquals("config/mod-1/settings.toml", report.technicalDetails().get("RewrittenFile[1]"));
        assertEquals("config/mod-15/settings.toml", report.technicalDetails().get("RewrittenFile[15]"));
        assertTrue(report.technicalDetails().get("RewrittenFilesOmitted").contains("+3 more"));
        assertTrue(report.technicalDetails().get("PreserveHint").contains("preserve"));

        String clipboard = report.toClipboardText("Loop Stopped", "Summary");
        assertTrue(clipboard.contains("RewrittenFile[1]: config/mod-1/settings.toml"));
        assertTrue(clipboard.contains("RewrittenFile[15]: config/mod-15/settings.toml"));
        assertTrue(clipboard.contains("total 18"));
        assertTrue(clipboard.contains("preserve"));
    }

    @Test
    void zhCnAndEnUsLanguageFilesHaveExact100PercentKeyParity() throws Exception {
        Path zhPath = Path.of("src/main/resources/assets/chiffon_updater/lang/zh_cn.json");
        Path enPath = Path.of("src/main/resources/assets/chiffon_updater/lang/en_us.json");
        JsonValue.JsonObject zhObj = StrictJsonParser.parseObject(Files.readAllBytes(zhPath));
        JsonValue.JsonObject enObj = StrictJsonParser.parseObject(Files.readAllBytes(enPath));
        assertEquals(zhObj.members().keySet(), enObj.members().keySet(),
                "zh_cn.json and en_us.json must have 100% identical i18n keys");
    }
}
