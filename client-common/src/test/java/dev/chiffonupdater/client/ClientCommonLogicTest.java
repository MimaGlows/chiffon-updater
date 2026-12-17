package dev.chiffonupdater.client;

import dev.chiffonupdater.client.runtime.DedicatedServerSleepGuard;
import dev.chiffonupdater.client.runtime.ManifestHttpFetcher;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.client.runtime.UpdaterDiagnosticFormatter;
import dev.chiffonupdater.client.ui.BottomBarLayoutHelper;
import dev.chiffonupdater.client.ui.LoadingHeaderLayoutHelper;
import dev.chiffonupdater.client.ui.UiFlowHelpers;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.config.SourceOverrideConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.security.HostPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure-Java unit tests for shared client UI layout helpers, SSRF manifest fetch guards,
 * setup wizard file-drop verification, startup disposition, and dedicated server safe-sleep.
 */
class ClientCommonLogicTest {

    @Test
    void bottomLeftBrandVersionFormatAndNarrow427x240AntiOverlap() {
        assertEquals("Chiffon Updater Ver 0.1.1", BottomBarLayoutHelper.formatBrandVersion("0.1.1"));
        assertEquals("\u00A9 2026 MimaGlows", BottomBarLayoutHelper.COPYRIGHT_TEXT);

        java.util.function.ToIntFunction<String> measure = s -> s.length() * 6;
        java.util.function.BiFunction<String, Integer, String> trim = (s, maxW) -> {
            int maxChars = Math.max(0, maxW / 6);
            if (s.length() <= maxChars) return s;
            if (maxChars <= 3) return s.substring(0, maxChars);
            return s.substring(0, maxChars - 3) + "...";
        };

        var wide = BottomBarLayoutHelper.resolveWithCopyright("0.1.1", 604, measure, trim);
        assertEquals("Chiffon Updater Ver 0.1.1", wide.leftText());
        assertEquals("\u00A9 2026 MimaGlows", wide.rightText());
        assertTrue(measure.applyAsInt(wide.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(wide.rightText()) <= 604);

        var narrow427 = BottomBarLayoutHelper.resolveWithCopyright("0.1.1", 403, measure, trim);
        assertEquals("Chiffon Updater Ver 0.1.1", narrow427.leftText());
        assertEquals("\u00A9 2026 MimaGlows", narrow427.rightText());
        assertTrue(measure.applyAsInt(narrow427.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(narrow427.rightText()) <= 403);

        var ultraNarrow = BottomBarLayoutHelper.resolveWithCopyright("0.1.1", 180, measure, trim);
        assertEquals("\u00A9 2026 MimaGlows", ultraNarrow.rightText());
        assertTrue(measure.applyAsInt(ultraNarrow.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(ultraNarrow.rightText()) <= 180);
    }

    @Test
    void topLeftHeaderFourLineLayoutRespects427x240And640x360BoundsAndTruncation() {
        java.util.function.ToIntFunction<String> measure = s -> s.length() * 6;
        java.util.function.BiFunction<String, Integer, String> trim = (s, maxW) -> {
            int maxChars = Math.max(0, maxW / 6);
            if (s.length() <= maxChars) return s;
            if (maxChars <= 3) return s.substring(0, maxChars);
            return s.substring(0, maxChars - 3) + "...";
        };

        var layout427 = LoadingHeaderLayoutHelper.resolve(
                10, 26, 212, 240 - 64,
                "5.3.2 -> 5.3.3",
                "+414 新增 / ~1 更新 / -0 移除",
                "预计大小 128.4 MB",
                "已验签 · 2cc4f6dc28be78d0",
                measure, trim
        );
        assertEquals(4, layout427.lines().size());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.VERSION_STATUS, layout427.lines().get(0).role());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.CHANGE_COUNTS, layout427.lines().get(1).role());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.ESTIMATED_SIZE, layout427.lines().get(2).role());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.VERIFIED_SIGNATURE, layout427.lines().get(3).role());
        assertTrue(layout427.clearanceAboveButtonPx() >= LoadingHeaderLayoutHelper.MIN_BUTTON_GAP_PX);
        for (var line : layout427.lines()) {
            assertTrue(measure.applyAsInt(line.text()) <= 212);
        }

        var layout640 = LoadingHeaderLayoutHelper.resolve(
                16, 28, 323, 360 - 64,
                "首次安装 5.3.3",
                "+414 新增 / ~1 更新 / -0 移除",
                "预计大小 128.4 MB",
                "已验签 · 2cc4f6dc28be78d0",
                measure, trim
        );
        assertEquals(4, layout640.lines().size());
        assertTrue(layout640.clearanceAboveButtonPx() >= 180);

        var tight = LoadingHeaderLayoutHelper.resolve(
                10, 24, 100, 176,
                "VeryLongVersionString-1234567890 -> 9999999999",
                "", "", "Verified · 2cc4f6dc28be78d0",
                measure, trim
        );
        assertEquals(2, tight.lines().size());
        assertTrue(tight.lines().get(0).text().endsWith("..."));
        assertTrue(measure.applyAsInt(tight.lines().get(0).text()) <= 100);
        assertTrue(measure.applyAsInt(tight.lines().get(1).text()) <= 100);
    }

    @Test
    void p1_2_manifestHttpFetcherBlocksLoopbackViaSsrfGuard() {
        ManifestHttpFetcher fetcher = new ManifestHttpFetcher(new HostPolicy(List.of("localhost")));
        ManifestHttpFetcher.ManifestFetchException ex = assertThrows(
                ManifestHttpFetcher.ManifestFetchException.class,
                () -> fetcher.fetchBytes(URI.create("https://localhost/pack/release.json"), true, 1024)
        );
        assertTrue(ex.getMessage().contains("Blocked loopback") || ex.getMessage().contains("host policy"));
    }

    @Test
    void p1_6c_setupWizardFileDropValidatesStandardConfigSignedBootstrapAndRejectsInvalid(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());

        Path stdCfg = tempDir.resolve("chiffon-updater.json");
        Files.writeString(stdCfg, """
                {
                  "config_version": 1,
                  "pack_name": "DropPack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [{ "key_id": "k1", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(pubB64), StandardCharsets.UTF_8);
        var stdRes = UiFlowHelpers.inspectDroppedFiles(List.of(stdCfg), "");
        assertTrue(stdRes.isSuccess(), "Expected standard config drop to succeed: " + stdRes.errorKey());
        assertEquals("DropPack", stdRes.pendingImport().config().packName());

        BootstrapManifest bm = new BootstrapManifest(
                1, "BootPack", Optional.of("k1"), URI.create("https://cdn.example.com/pack/release.json"),
                List.of(), List.of("cdn.example.com"), VerifyConfig.DISABLED
        );
        byte[] bmBytes = JsonWriter.writePrettyBytes(bm.toJsonObject());
        Path bootDir = tempDir.resolve("boot");
        Files.createDirectories(bootDir);
        Path bootJson = bootDir.resolve("chiffon.json");
        Path bootSig = bootDir.resolve("chiffon.json.sig");
        Path bootPub = bootDir.resolve("k1.pub");
        Files.write(bootJson, bmBytes);
        Files.writeString(bootSig, Ed25519Signer.signBase64(bmBytes, keyA.getPrivate()) + "\n", StandardCharsets.UTF_8);
        Files.writeString(bootPub, pubB64 + "\n", StandardCharsets.UTF_8);

        var bootRes = UiFlowHelpers.inspectDroppedFiles(List.of(bootJson), "");
        assertTrue(bootRes.isSuccess(), "Expected signed chiffon.json drop to succeed: " + bootRes.errorKey());
        assertEquals("BootPack", bootRes.pendingImport().config().packName());
        assertEquals(Ed25519Keys.shortFingerprint(keyA.getPublic()), bootRes.pendingImport().keyAFingerprint16());

        Files.writeString(bootSig, Ed25519Signer.signBase64("tampered".getBytes(StandardCharsets.UTF_8), keyA.getPrivate()), StandardCharsets.UTF_8);
        var badSigRes = UiFlowHelpers.inspectDroppedFiles(List.of(bootJson), "");
        assertFalse(badSigRes.isSuccess());
        assertEquals("chiffon_updater.wizard.error.invalid_signature", badSigRes.errorKey());

        Files.delete(bootSig);
        var missingSigRes = UiFlowHelpers.inspectDroppedFiles(List.of(bootJson), "");
        assertFalse(missingSigRes.isSuccess());
        assertEquals("chiffon_updater.wizard.error.drop_missing_sig", missingSigRes.errorKey());

        Path txtFile = tempDir.resolve("notes.txt");
        Files.writeString(txtFile, "hello", StandardCharsets.UTF_8);
        var badExtRes = UiFlowHelpers.inspectDroppedFiles(List.of(txtFile), "");
        assertFalse(badExtRes.isSuccess());
        assertEquals("chiffon_updater.wizard.error.drop_not_json", badExtRes.errorKey());
    }

    @Test
    void p1_6b_and_p2_3_errorScreenEscapeAndOptionalGroupUnknownSizeFormatting() {
        var configErr = new UpdaterDiagnosticFormatter.ErrorReport(
                "CONFIG_INVALID", "t", "s", "", Map.of(), List.of(), "", "", false, null
        );
        var netErr = new UpdaterDiagnosticFormatter.ErrorReport(
                "MANIFEST_FETCH_FAILED", "t", "s", "", Map.of(), List.of(), "", "", false, null
        );
        var sigErr = new UpdaterDiagnosticFormatter.ErrorReport(
                "SIGNATURE_INVALID", "t", "s", "", Map.of(), List.of(), "", "", false, null
        );
        assertTrue(UiFlowHelpers.shouldShowReconfigureSourceButton(configErr, false));
        assertTrue(UiFlowHelpers.shouldShowReconfigureSourceButton(netErr, false));
        assertFalse(UiFlowHelpers.shouldShowReconfigureSourceButton(configErr, true));
        assertFalse(UiFlowHelpers.shouldShowReconfigureSourceButton(sigErr, false));

        OptionalGroupSpec unknownGroup = new OptionalGroupSpec(
                "g1", Map.of("zh_cn", "测试组"), Map.of(), false, 2, -1L, ApplyMode.RELOAD_RESOURCES
        );
        assertEquals(" (大小未知, 2)", UiFlowHelpers.formatOptionalGroupSizeSuffix(unknownGroup, null, "大小未知"));

        OptionalGroupSpec knownGroup = new OptionalGroupSpec(
                "g2", Map.of("en_us", "Known"), Map.of(), false, 3, 2048L, ApplyMode.RELOAD_RESOURCES
        );
        assertTrue(UiFlowHelpers.formatOptionalGroupSizeSuffix(knownGroup, null, "Size unknown").contains("3"));
        assertFalse(UiFlowHelpers.formatOptionalGroupSizeSuffix(knownGroup, null, "Size unknown").contains("Size unknown"));
    }

    @Test
    void startupDispositionRespectsConfigDismissFlagAndSourceOverride() {
        UserPreferences defaults = UserPreferences.defaults();
        assertEquals(
                UpdateSessionController.StartupDisposition.SHOW_SETUP_WIZARD,
                UpdateSessionController.decideStartupDisposition(false, defaults)
        );
        assertEquals(
                UpdateSessionController.StartupDisposition.SKIP_UNCONFIGURED,
                UpdateSessionController.decideStartupDisposition(false, defaults.withDismissSetupWizard(true))
        );
        SourceOverrideConfig enabledOverride = new SourceOverrideConfig(
                true, "https://custom.example.com/release.json", List.of(), List.of(), "", "", false, ""
        );
        assertEquals(
                UpdateSessionController.StartupDisposition.RUN_UPDATER,
                UpdateSessionController.decideStartupDisposition(false, defaults.withSourceOverride(enabledOverride))
        );
        assertEquals(
                UpdateSessionController.StartupDisposition.RUN_UPDATER,
                UpdateSessionController.decideStartupDisposition(true, defaults.withDismissSetupWizard(true))
        );
    }

    @Test
    void dedicatedServerSleepGuardSleepsSafelyWithoutConfig(@TempDir Path tempDir) {
        List<String> logs = new ArrayList<>();
        assertFalse(DedicatedServerSleepGuard.checkConfigAndSleepSafely(tempDir, logs::add));
        assertEquals(1, logs.size());
        assertTrue(logs.get(0).contains("config/chiffon-updater.json"));
        assertTrue(logs.get(0).contains("sync-server"));
    }
}
