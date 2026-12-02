package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.config.SourceOverrideConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.neoforge.client.runtime.ManifestHttpFetcher;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterDiagnosticFormatter;
import dev.chiffonupdater.neoforge.client.ui.BottomBarLayoutHelper;
import dev.chiffonupdater.neoforge.client.ui.UiFlowHelpers;
import dev.chiffonupdater.neoforge.client.ui.bg.McefBackgroundRenderer;
import dev.chiffonupdater.neoforge.server.ChiffonDedicatedServerEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import dev.chiffonupdater.core.json.StrictJsonParser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure-Java unit tests for NeoForge client UI layout helpers, MCEF-absent safe fallback, and i18n symmetry.
 */
class ClientUiLogicTest {

    @Test
    void bottomLeftBrandVersionFormatAndNarrow427x240AntiOverlap() {
        assertEquals("Chiffon Updater Ver.0.1.0", BottomBarLayoutHelper.formatBrandVersion("0.1.0"));

        // Approximate Minecraft 1x glyph width = 6px per char
        java.util.function.ToIntFunction<String> measure = s -> s.length() * 6;
        java.util.function.BiFunction<String, Integer, String> trim = (s, maxW) -> {
            int maxChars = Math.max(0, maxW / 6);
            if (s.length() <= maxChars) return s;
            if (maxChars <= 3) return s.substring(0, maxChars);
            return s.substring(0, maxChars - 3) + "...";
        };

        String fullFp = "1cdb50dc279911c0";

        // Wide screen (barW=500): both left brand version and full 16-char fingerprint fit cleanly
        var wide = BottomBarLayoutHelper.resolve(
                "0.1.0", fullFp, fp -> "Signature verified: " + fp, 500, measure, trim
        );
        assertEquals("Chiffon Updater Ver.0.1.0", wide.leftText());
        assertEquals("Signature verified: 1cdb50dc279911c0", wide.rightText());
        assertTrue(measure.applyAsInt(wide.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(wide.rightText()) <= 500);

        // Narrow 427x240 screen (mx=12 -> barW=403, tighter case barW=340):
        // prefers shortening right fingerprint to 8 chars first to preserve full "Chiffon Updater Ver.0.1.0"
        var narrow = BottomBarLayoutHelper.resolve(
                "0.1.0", fullFp, fp -> "Signature verified: " + fp, 340, measure, trim
        );
        assertEquals("Chiffon Updater Ver.0.1.0", narrow.leftText());
        assertEquals("Signature verified: 1cdb50dc", narrow.rightText());
        assertTrue(measure.applyAsInt(narrow.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(narrow.rightText()) <= 340);

        // Ultra-narrow (barW=240): trims left text so left and right NEVER overlap
        var ultraNarrow = BottomBarLayoutHelper.resolve(
                "0.1.0", fullFp, fp -> "Signature verified: " + fp, 240, measure, trim
        );
        assertTrue(ultraNarrow.rightText().contains("1cdb50dc"));
        assertTrue(measure.applyAsInt(ultraNarrow.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(ultraNarrow.rightText()) <= 240);
    }

    @Test
    void mcefAbsentEnvironmentFallsBackSafelyWithoutNoClassDefFoundError() {
        assertFalse(McefBackgroundRenderer.isMcefRuntimeInitialized());
        McefBackgroundRenderer renderer = new McefBackgroundRenderer("https://example.com/bg.html", true, 30, null);
        assertFalse(renderer.tryStart(854, 480));
        assertTrue(renderer.isFailed());
        renderer.close(); // Safe no-op; never calls MCEF.shutdown()
    }

    public static final class FakeNoArgCloseBrowser {
        final AtomicBoolean closed = new AtomicBoolean(false);

        public void close() {
            closed.set(true);
        }
    }

    public static final class FakeForceBooleanCloseBrowser {
        final AtomicBoolean closed = new AtomicBoolean(false);
        final AtomicBoolean forceArg = new AtomicBoolean(false);

        public void close(boolean force) {
            closed.set(true);
            forceArg.set(force);
        }
    }

    @Test
    void p1_3_mcefCloseSupportsBothNoArgCloseAndCloseBooleanFallback() {
        FakeNoArgCloseBrowser noArgBrowser = new FakeNoArgCloseBrowser();
        assertTrue(McefBackgroundRenderer.closeBrowserInstance(noArgBrowser));
        assertTrue(noArgBrowser.closed.get());

        FakeForceBooleanCloseBrowser jcefBrowser = new FakeForceBooleanCloseBrowser();
        assertTrue(McefBackgroundRenderer.closeBrowserInstance(jcefBrowser));
        assertTrue(jcefBrowser.closed.get());
        assertTrue(jcefBrowser.forceArg.get(), "close(boolean) fallback must pass force=true");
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
    void langFilesAreSymmetricNonEmptyAndHaveZeroDeadKeys() throws Exception {
        var zh = StrictJsonParser.parseObject(
                ClientUiLogicTest.class.getResourceAsStream("/assets/chiffon_updater/lang/zh_cn.json").readAllBytes()
        );
        var en = StrictJsonParser.parseObject(
                ClientUiLogicTest.class.getResourceAsStream("/assets/chiffon_updater/lang/en_us.json").readAllBytes()
        );
        Set<String> zhKeys = zh.members().keySet();
        Set<String> enKeys = en.members().keySet();
        assertEquals(zhKeys, enKeys, "zh_cn.json and en_us.json keys must match 100%");

        // P3-2: Dead key chiffon_updater.button.apply_sync must be removed
        assertFalse(zhKeys.contains("chiffon_updater.button.apply_sync"), "Unused dead key apply_sync must be removed");

        // P2-5: Display name in optional_groups.gate.subtitle must match neoforge.mods.toml ("Chiffon Updater")
        String zhGateSub = ((JsonValue.JsonString) zh.get("chiffon_updater.optional_groups.gate.subtitle")).value();
        String enGateSub = ((JsonValue.JsonString) en.get("chiffon_updater.optional_groups.gate.subtitle")).value();
        assertTrue(zhGateSub.contains("Chiffon Updater") && !zhGateSub.contains("chiffon_updater"), zhGateSub);
        assertTrue(enGateSub.contains("Chiffon Updater") && !enGateSub.contains("chiffon_updater"), enGateSub);

        // Scan neoforge/src/main/java to verify zero orphan dead keys and zero missing keys
        Path javaSrcRoot = Path.of("src/main/java").toAbsolutePath().normalize();
        assertTrue(Files.isDirectory(javaSrcRoot), "Expected neoforge src/main/java at " + javaSrcRoot);
        Pattern keyPattern = Pattern.compile("chiffon_updater\\.[a-z0-9_.]+");
        Set<String> referencedInCode = new HashSet<>();
        try (var stream = Files.walk(javaSrcRoot)) {
            for (Path p : stream.filter(Files::isRegularFile).filter(f -> f.toString().endsWith(".java")).toList()) {
                String src = Files.readString(p, StandardCharsets.UTF_8);
                Matcher m = keyPattern.matcher(src);
                while (m.find()) {
                    referencedInCode.add(m.group());
                }
            }
        }
        Set<String> missingInLang = new HashSet<>(referencedInCode);
        missingInLang.removeAll(zhKeys);
        assertTrue(missingInLang.isEmpty(), "Keys referenced in Java but missing in lang JSON: " + missingInLang);

        Set<String> unusedDeadKeys = new HashSet<>(zhKeys);
        unusedDeadKeys.removeAll(referencedInCode);
        assertTrue(unusedDeadKeys.isEmpty(), "Orphan dead keys in lang JSON not referenced anywhere in code: " + unusedDeadKeys);
    }

    @Test
    void p1_6c_setupWizardFileDropValidatesStandardConfigSignedBootstrapAndRejectsInvalid(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());

        // 1. Standard chiffon-updater.json drop -> accepted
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

        // 2. Signed chiffon.json + sibling .sig + sibling .pub -> verified & accepted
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

        // 3. Tampered .sig -> rejected with invalid_signature
        Files.writeString(bootSig, Ed25519Signer.signBase64("tampered".getBytes(StandardCharsets.UTF_8), keyA.getPrivate()), StandardCharsets.UTF_8);
        var badSigRes = UiFlowHelpers.inspectDroppedFiles(List.of(bootJson), "");
        assertFalse(badSigRes.isSuccess());
        assertEquals("chiffon_updater.wizard.error.invalid_signature", badSigRes.errorKey());

        // 4. Missing .sig -> rejected with drop_missing_sig
        Files.delete(bootSig);
        var missingSigRes = UiFlowHelpers.inspectDroppedFiles(List.of(bootJson), "");
        assertFalse(missingSigRes.isSuccess());
        assertEquals("chiffon_updater.wizard.error.drop_missing_sig", missingSigRes.errorKey());

        // 5. Non-JSON file -> rejected with drop_not_json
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
    void dedicatedServerEntrySleepsSafelyWithoutConfigOrClientClasses(@TempDir Path tempDir) {
        java.util.List<String> logs = new java.util.ArrayList<>();
        assertFalse(ChiffonDedicatedServerEntry.checkConfigAndSleepSafely(tempDir, logs::add));
        assertEquals(1, logs.size());
        assertTrue(logs.get(0).contains("config/chiffon-updater.json"));
        assertTrue(logs.get(0).contains("sync-server"));
    }
}
