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
import dev.chiffonupdater.core.markdown.AnnouncementDocument;
import dev.chiffonupdater.core.markdown.MarkdownAnnouncementParser;
import dev.chiffonupdater.core.markdown.MarkdownBlock;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.neoforge.client.runtime.ManifestHttpFetcher;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterDiagnosticFormatter;
import dev.chiffonupdater.neoforge.client.ui.BottomBarLayoutHelper;
import dev.chiffonupdater.neoforge.client.ui.LoadingHeaderLayoutHelper;
import dev.chiffonupdater.neoforge.client.ui.MarkdownTextRenderer;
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
        assertEquals("Chiffon Updater Ver 0.1.1", BottomBarLayoutHelper.formatBrandVersion("0.1.1"));
        assertEquals("\u00A9 2026 MimaGlows", BottomBarLayoutHelper.COPYRIGHT_TEXT);

        // Approximate Minecraft 1x glyph width = 6px per char
        java.util.function.ToIntFunction<String> measure = s -> s.length() * 6;
        java.util.function.BiFunction<String, Integer, String> trim = (s, maxW) -> {
            int maxChars = Math.max(0, maxW / 6);
            if (s.length() <= maxChars) return s;
            if (maxChars <= 3) return s.substring(0, maxChars);
            return s.substring(0, maxChars - 3) + "...";
        };

        // Wide screen (barW=604 at 640x360) and narrow screen (barW=403 at 427x240):
        // left "Chiffon Updater Ver 0.1.1" and right "© 2026 MimaGlows" both fit cleanly without overlap
        var wide = BottomBarLayoutHelper.resolveWithCopyright("0.1.1", 604, measure, trim);
        assertEquals("Chiffon Updater Ver 0.1.1", wide.leftText());
        assertEquals("\u00A9 2026 MimaGlows", wide.rightText());
        assertTrue(measure.applyAsInt(wide.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(wide.rightText()) <= 604);

        var narrow427 = BottomBarLayoutHelper.resolveWithCopyright("0.1.1", 403, measure, trim);
        assertEquals("Chiffon Updater Ver 0.1.1", narrow427.leftText());
        assertEquals("\u00A9 2026 MimaGlows", narrow427.rightText());
        assertTrue(measure.applyAsInt(narrow427.leftText()) + BottomBarLayoutHelper.MIN_GAP_PX + measure.applyAsInt(narrow427.rightText()) <= 403);

        // Ultra-narrow (barW=180): trims left text with ellipsis so left and right NEVER overlap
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

        // 427x240: my=10, titleHeight=26 (logo max), leftMaxW=212, downloadSettingsButton topY = 240 - 64 = 176
        var layout427 = LoadingHeaderLayoutHelper.resolve(
                10,
                26,
                212,
                240 - 64,
                "5.3.2 -> 5.3.3",
                "+414 新增 / ~1 更新 / -0 移除",
                "预计大小 128.4 MB",
                "已验签 · 2cc4f6dc28be78d0",
                measure,
                trim
        );
        assertEquals(4, layout427.lines().size());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.VERSION_STATUS, layout427.lines().get(0).role());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.CHANGE_COUNTS, layout427.lines().get(1).role());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.ESTIMATED_SIZE, layout427.lines().get(2).role());
        assertEquals(LoadingHeaderLayoutHelper.LineRole.VERIFIED_SIGNATURE, layout427.lines().get(3).role());
        assertTrue(layout427.clearanceAboveButtonPx() >= LoadingHeaderLayoutHelper.MIN_BUTTON_GAP_PX,
                "427x240 must keep clearance above Download Settings button, got " + layout427.clearanceAboveButtonPx());
        for (var line : layout427.lines()) {
            assertTrue(measure.applyAsInt(line.text()) <= 212, "Line exceeds leftMaxW=212: " + line.text());
        }

        // 640x360: my=16, titleHeight=28 (icon), leftMaxW=323, downloadSettingsButton topY = 360 - 64 = 296
        var layout640 = LoadingHeaderLayoutHelper.resolve(
                16,
                28,
                323,
                360 - 64,
                "首次安装 5.3.3",
                "+414 新增 / ~1 更新 / -0 移除",
                "预计大小 128.4 MB",
                "已验签 · 2cc4f6dc28be78d0",
                measure,
                trim
        );
        assertEquals(4, layout640.lines().size());
        assertTrue(layout640.clearanceAboveButtonPx() >= 180);

        // Long text truncation prevents invading right announcement card
        var tight = LoadingHeaderLayoutHelper.resolve(
                10,
                24,
                100,
                176,
                "VeryLongVersionString-1234567890 -> 9999999999",
                "",
                "",
                "Verified · 2cc4f6dc28be78d0",
                measure,
                trim
        );
        assertEquals(2, tight.lines().size());
        assertTrue(tight.lines().get(0).text().endsWith("..."));
        assertTrue(measure.applyAsInt(tight.lines().get(0).text()) <= 100);
        assertTrue(measure.applyAsInt(tight.lines().get(1).text()) <= 100);
    }

    @Test
    void markdownBulletAndOrderedBoldItemsKeepMarkerOnSameFirstLine() {
        AnnouncementDocument doc = MarkdownAnnouncementParser.parse(
                "- **性能优化**：升级了核心渲染管线并修复了启动卡顿问题\n1. **安全加固**：新增 MCEF 运行时签名校验与自愈\n"
        );
        // A trailing newline yields a trailing BlankLine block by design (see MarkdownAnnouncementParserTest),
        // so only the two list-item blocks are asserted here.
        var contentBlocks = doc.blocks().stream()
                .filter(b -> !(b instanceof MarkdownBlock.BlankLine))
                .toList();
        assertEquals(2, contentBlocks.size(), "Expected exactly 2 list blocks, got: " + doc.blocks());
        MarkdownBlock.BulletListItem bullet = (MarkdownBlock.BulletListItem) contentBlocks.get(0);
        MarkdownBlock.OrderedListItem ordered = (MarkdownBlock.OrderedListItem) contentBlocks.get(1);

        java.util.function.ToIntFunction<String> measure = s -> s.length() * 6;
        // Simulate Minecraft Font.split behavior: break at spaces if present, otherwise hard-wrap at maxW
        java.util.function.BiFunction<String, Integer, List<String>> mcLikeSplitter = (text, maxW) -> {
            int maxChars = Math.max(1, maxW / 6);
            java.util.List<String> out = new java.util.ArrayList<>();
            int pos = 0;
            while (pos < text.length()) {
                int end = Math.min(text.length(), pos + maxChars);
                out.add(text.substring(pos, end));
                pos = end;
            }
            return out;
        };

        var bulletLines = MarkdownTextRenderer.layoutListItemForTest("- ", 8, bullet.spans(), 96, measure, mcLikeSplitter);
        assertTrue(bulletLines.size() >= 2, "Expected long bullet to wrap onto multiple lines");
        assertEquals("- ", bulletLines.get(0).prefixMarker());
        assertTrue(bulletLines.get(0).bodyText().startsWith("性能优化"),
                "Bold text after '- ' must start on the SAME first line as '- ', got: " + bulletLines.get(0).bodyText());
        assertEquals(null, bulletLines.get(1).prefixMarker());
        assertEquals(bulletLines.get(0).bodyIndentX(), bulletLines.get(1).bodyIndentX());

        var orderedLines = MarkdownTextRenderer.layoutListItemForTest("1. ", 10, ordered.spans(), 96, measure, mcLikeSplitter);
        assertTrue(orderedLines.size() >= 2);
        assertEquals("1. ", orderedLines.get(0).prefixMarker());
        assertTrue(orderedLines.get(0).bodyText().startsWith("安全加固"));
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
