package dev.chiffonupdater.client;

import dev.chiffonupdater.core.config.TrustedSourceRecord;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.RuntimeEnvironment;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.launcher.LauncherBypassPolicy;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.trust.SourceCompositionSummary;
import dev.chiffonupdater.core.trust.SourceTrustEvaluator;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.client.ui.SourceTrustGateLogic;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 tests (zero Minecraft window, zero external network) for M3 client gates:
 * <ul>
 *   <li>Mandatory first-use source trust gate BEFORE downloading any modpack file (server cannot skip)</li>
 *   <li>Accurate {@link SourceCompositionSummary} distinguishing official Modrinth vs self-hosted {@code .jar} mods</li>
 *   <li>Cancellation writes zero trust records, zero local state, and performs zero content downloads</li>
 *   <li>Explicit confirmation ({@code userExplicitlyConfirmed = true}) persists to {@code config/chiffon-updater-user.json}</li>
 *   <li>Key A fingerprint rotation on the same source forces {@code NEEDS_RECONFIRMATION_KEY_CHANGED} with old vs new fingerprints</li>
 *   <li>Single-screen merged Trust + Server Agreement gate preventing double popups</li>
 *   <li>{@code -Dchiffon.managedByLauncher=true} silent bypass (with property restoration in {@code finally})</li>
 *   <li>100% key symmetry and zero dead keys between {@code zh_cn.json} and {@code en_us.json}</li>
 * </ul>
 */
class SourceTrustGateAndBypassTest {

    @TempDir
    Path tempDir;

    @Test
    void firstTimeUntrustedSourceBlocksBeforeAnyFileDownloadCannotBeSkippedAndMergesAgreementOnSingleScreen() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        SignedPackFixture fixture = buildSignedPackFixture(keyA, true, true);

        // Case 1: Cancel -> ZERO trust writes, ZERO state writes, ZERO content downloads
        Path instCancel = tempDir.resolve("inst-cancel");
        writeClientConfig(instCancel, keyA);
        AtomicInteger contentDownloadAttempts1 = new AtomicInteger();

        UpdateSessionController ctrlCancel = new UpdateSessionController(instCancel, "0.3.0");
        useOfflineReleaseValidation(ctrlCancel);
        ctrlCancel.setRuntimeEnvironmentSupplier(() -> new RuntimeEnvironment("1.21.1", "21.1.264", 21));
        ctrlCancel.setManifestFetcherFactory(hp -> fixture.fetcherCountingContent(contentDownloadAttempts1));

        ctrlCancel.startIfNeeded();
        UpdateSessionController.UiState promptState = awaitGate(ctrlCancel, UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION);
        assertEquals(UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION, promptState.gateStatus());
        assertEquals(0, contentDownloadAttempts1.get(), "Zero modpack content files may be downloaded before trust confirmation");

        SourceTrustGateLogic.SourceTrustPrompt prompt = ctrlCancel.pendingSourceTrustPrompt();
        assertNotNull(prompt, "Expected pending SourceTrustPrompt");
        assertEquals(SourceTrustEvaluator.TrustStatus.NEEDS_FIRST_TIME_CONFIRMATION, prompt.evaluation().status());
        assertTrue(prompt.hasEmbeddedAgreement(), "Unaccepted server agreement MUST be merged on the same screen (no double popup)");
        assertEquals("1.0.0", prompt.embeddedAgreement().version());

        // Verify composition accurately distinguishes official Modrinth vs self-hosted JAR
        SourceCompositionSummary comp = prompt.evaluation().composition();
        assertEquals(3, comp.totalFileCount());
        assertEquals(1, comp.modrinthOfficialFileCount());
        assertEquals(2, comp.selfHostedOrThirdPartyFileCount());
        assertEquals(1, comp.selfHostedJarCount());
        assertEquals(List.of("custom-server-mod.jar"), comp.selfHostedJarSamples());

        // Confirming with userExplicitlyConfirmed=false MUST be refused
        SecurityPolicyException refused = assertThrows(
                SecurityPolicyException.class,
                () -> ctrlCancel.confirmSourceTrustAndContinue(false)
        );
        assertEquals(SecurityErrorCode.TRUST_CONFIRMATION_REQUIRED, refused.getErrorCode());
        assertFalse(SourceTrustGateLogic.canConfirm(false));
        assertTrue(SourceTrustGateLogic.canConfirm(true));

        // Cancel cleanly -> ZERO trust record & ZERO state written
        ctrlCancel.declineSourceTrustAndExit();
        awaitWorkerIdle(ctrlCancel);
        assertTrue(UserPreferencesStore.load(instCancel).preferences().trustedSources().isEmpty(),
                "Cancelling trust screen MUST NOT persist trusted_sources");
        assertFalse(Files.exists(StateStore.stateFilePath(instCancel)),
                "Cancelling trust screen MUST NOT write .chiffon-state.json");
        assertEquals(0, contentDownloadAttempts1.get());

        // Case 2: Explicit confirmation persists BOTH trusted_sources AND accepted_agreement_sha256 in one step
        Path instConfirm = tempDir.resolve("inst-confirm");
        writeClientConfig(instConfirm, keyA);
        AtomicInteger contentDownloadAttempts2 = new AtomicInteger();

        UpdateSessionController ctrlConfirm = new UpdateSessionController(instConfirm, "0.3.0");
        useOfflineReleaseValidation(ctrlConfirm);
        ctrlConfirm.setRuntimeEnvironmentSupplier(() -> new RuntimeEnvironment("1.21.1", "21.1.264", 21));
        ctrlConfirm.setManifestFetcherFactory(hp -> fixture.fetcherCountingContent(contentDownloadAttempts2));

        ctrlConfirm.startIfNeeded();
        awaitGate(ctrlConfirm, UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION);
        SourceTrustGateLogic.SourceTrustPrompt prompt2 = ctrlConfirm.pendingSourceTrustPrompt();
        assertNotNull(prompt2);
        String expectedSourceId = prompt2.evaluation().sourceId();

        ctrlConfirm.confirmSourceTrustAndContinue(true);
        // After confirmation, controller moves directly to SyncEngine without popping AGREEMENT_REQUIRED again
        awaitAfterTrustConfirm(ctrlConfirm);
        assertFalse(ctrlConfirm.uiState().gateStatus() == UpdateSessionController.GateStatus.AGREEMENT_REQUIRED,
                "Merged confirmation must NOT pop a second agreement screen");

        UserPreferences savedPrefs = UserPreferencesStore.load(instConfirm).preferences();
        TrustedSourceRecord rec = savedPrefs.trustedSources().get(expectedSourceId);
        assertNotNull(rec, "Explicit confirmation MUST persist trusted_sources to config/chiffon-updater-user.json");
        assertEquals(Ed25519Keys.fingerprint(keyA.getPublic()), rec.keyAFingerprint());

        LocalState savedState = StateStore.load(instConfirm).state();
        assertNotNull(savedState.acceptedAgreementSha256(),
                "Merged confirmation MUST persist accepted_agreement_sha256");
        assertFalse(savedState.acceptedAgreementSha256().isBlank(),
                "Merged confirmation MUST persist non-blank accepted_agreement_sha256");

        // Case 3: Second run on same source + same Key A skips trust & agreement confirmation completely
        UpdateSessionController ctrlSecond = new UpdateSessionController(instConfirm, "0.3.0");
        useOfflineReleaseValidation(ctrlSecond);
        ctrlSecond.setRuntimeEnvironmentSupplier(() -> new RuntimeEnvironment("1.21.1", "21.1.264", 21));
        ctrlSecond.setManifestFetcherFactory(hp -> fixture.fetcherCountingContent(new AtomicInteger()));

        ctrlSecond.startIfNeeded();
        awaitTerminalOrAnyPrompt(ctrlSecond);
        assertFalse(ctrlSecond.uiState().gateStatus() == UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION,
                "Already trusted source with matching Key A must not re-prompt");
        assertFalse(ctrlSecond.uiState().gateStatus() == UpdateSessionController.GateStatus.AGREEMENT_REQUIRED,
                "Already accepted agreement must not re-prompt");
    }

    @Test
    void keyAFingerprintChangeForcesReconfirmationWithOldAndNewFingerprints() throws Exception {
        KeyPair oldKeyA = Ed25519Keys.generateKeyPair();
        KeyPair newKeyA = Ed25519Keys.generateKeyPair();
        SignedPackFixture fixtureWithNewKey = buildSignedPackFixture(newKeyA, false, false);

        Path instRotated = tempDir.resolve("inst-rotated");
        writeClientConfig(instRotated, newKeyA);

        String sourceId = SourceTrustEvaluator.normalizeSourceId(
                URI.create("https://cdn.example.com/pack/release.json"),
                Optional.empty()
        );
        String oldFp = Ed25519Keys.fingerprint(oldKeyA.getPublic());
        String newFp = Ed25519Keys.fingerprint(newKeyA.getPublic());
        UserPreferencesStore.save(
                instRotated,
                UserPreferences.defaults().withTrustedSource(
                        sourceId,
                        TrustedSourceRecord.of(oldFp, "https://cdn.example.com", TrustedSourceRecord.TransportMode.HTTPS, Instant.now())
                )
        );

        UpdateSessionController ctrl = new UpdateSessionController(instRotated, "0.3.0");
        useOfflineReleaseValidation(ctrl);
        ctrl.setRuntimeEnvironmentSupplier(() -> new RuntimeEnvironment("1.21.1", "21.1.264", 21));
        ctrl.setManifestFetcherFactory(hp -> fixtureWithNewKey.fetcherCountingContent(new AtomicInteger()));

        ctrl.startIfNeeded();
        UpdateSessionController.UiState state = awaitGate(ctrl, UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION);
        assertEquals(UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION, state.gateStatus());

        SourceTrustGateLogic.SourceTrustPrompt prompt = ctrl.pendingSourceTrustPrompt();
        assertNotNull(prompt);
        assertTrue(prompt.isKeyChanged(), "Key A fingerprint change MUST flag isKeyChanged=true");
        assertEquals(SourceTrustEvaluator.TrustStatus.NEEDS_RECONFIRMATION_KEY_CHANGED, prompt.evaluation().status());
        assertEquals(oldFp, prompt.evaluation().previousKeyAFingerprint());
        assertEquals(newFp, prompt.evaluation().currentKeyAFingerprint());
        assertNull(prompt.embeddedAgreement());

        ctrl.declineSourceTrustAndExit();
        awaitWorkerIdle(ctrl);
        // Old fingerprint remains untouched when player cancels reconfirmation
        assertEquals(oldFp,
                UserPreferencesStore.load(instRotated).preferences().trustedSources().get(sourceId).keyAFingerprint());
    }

    @Test
    void managedByLauncherSystemPropertyBypassesStartupUpdateFlowAndRestoresProperty() throws Exception {
        String previous = System.getProperty(LauncherBypassPolicy.SYSTEM_PROPERTY);
        try {
            System.clearProperty(LauncherBypassPolicy.SYSTEM_PROPERTY);
            assertFalse(LauncherBypassPolicy.isManagedByLauncher());
            assertFalse(LauncherBypassPolicy.isManagedByLauncher("false"));
            assertTrue(LauncherBypassPolicy.isManagedByLauncher("true"));
            assertTrue(LauncherBypassPolicy.isManagedByLauncher(" TRUE "));

            KeyPair keyA = Ed25519Keys.generateKeyPair();
            Path inst = tempDir.resolve("inst-launcher-bypass");
            writeClientConfig(inst, keyA);

            AtomicInteger networkCalls = new AtomicInteger();
            System.setProperty(LauncherBypassPolicy.SYSTEM_PROPERTY, "true");
            assertTrue(LauncherBypassPolicy.isManagedByLauncher());
            assertTrue(LauncherBypassPolicy.bypassLogMessage().contains("-Dchiffon.managedByLauncher=true"));

            UpdateSessionController ctrl = new UpdateSessionController(inst, "0.3.0");
            ctrl.setManifestFetcherFactory(hp -> (uri, noCache, maxBytes) -> {
                networkCalls.incrementAndGet();
                throw new IOException("Network MUST NOT be contacted when managed by Chiffon Launcher");
            });

            assertTrue(ctrl.isManagedByLauncher());
            assertEquals(UpdateSessionController.StartupDisposition.BYPASS_MANAGED_BY_LAUNCHER,
                    ctrl.evaluateStartupDisposition());

            ctrl.startIfNeeded();
            assertTrue(ctrl.isGateCleared(), "Gate MUST be released immediately in launcher-managed mode");
            assertEquals(UpdateSessionController.GateStatus.UP_TO_DATE, ctrl.uiState().gateStatus());
            assertEquals(0, networkCalls.get(), "Zero network calls permitted in launcher-managed mode");
        } finally {
            if (previous == null) {
                System.clearProperty(LauncherBypassPolicy.SYSTEM_PROPERTY);
            } else {
                System.setProperty(LauncherBypassPolicy.SYSTEM_PROPERTY, previous);
            }
        }
    }

    @Test
    void zhCnAndEnUsLangFilesAre100PercentSymmetricWithZeroDeadKeysForM3() throws Exception {
        JsonValue.JsonObject zh = StrictJsonParser.parseObject(
                SourceTrustGateAndBypassTest.class
                        .getResourceAsStream("/assets/chiffon_updater/lang/zh_cn.json")
                        .readAllBytes()
        );
        JsonValue.JsonObject en = StrictJsonParser.parseObject(
                SourceTrustGateAndBypassTest.class
                        .getResourceAsStream("/assets/chiffon_updater/lang/en_us.json")
                        .readAllBytes()
        );

        Set<String> zhKeys = zh.members().keySet();
        Set<String> enKeys = en.members().keySet();
        assertEquals(zhKeys, enKeys, "zh_cn.json and en_us.json MUST have 100% identical key sets");

        List<String> requiredM3Keys = List.of(
                "chiffon_updater.screen.trust.title",
                "chiffon_updater.screen.trust.section_chiffon",
                "chiffon_updater.screen.trust.section_server_terms",
                "chiffon_updater.screen.trust.warning_headline",
                "chiffon_updater.screen.trust.warning_body",
                "chiffon_updater.screen.trust.key_changed_title",
                "chiffon_updater.screen.trust.key_changed_compare",
                "chiffon_updater.screen.trust.transport_https",
                "chiffon_updater.screen.trust.transport_signed_http",
                "chiffon_updater.screen.trust.fact_origin",
                "chiffon_updater.screen.trust.fact_key_fp",
                "chiffon_updater.screen.trust.composition_heading",
                "chiffon_updater.screen.trust.composition_counts",
                "chiffon_updater.screen.trust.self_hosted_jars_count",
                "chiffon_updater.screen.trust.self_hosted_jars_more",
                "chiffon_updater.screen.trust.self_hosted_jars_none",
                "chiffon_updater.trust.checkbox_confirm",
                "chiffon_updater.button.trust_and_continue",
                "chiffon_updater.button.skip_update_exit",
                "chiffon_updater.launcher_managed.banner",
                "chiffon_updater.launcher_managed.menu_status",
                "chiffon_updater.launcher_managed.action_disabled_tooltip"
        );
        for (String key : requiredM3Keys) {
            assertTrue(zhKeys.contains(key), "Missing key in zh_cn.json: " + key);
            assertTrue(enKeys.contains(key), "Missing key in en_us.json: " + key);
            assertFalse(((JsonValue.JsonString) zh.get(key)).value().isBlank(), "Blank zh_cn value for " + key);
            assertFalse(((JsonValue.JsonString) en.get(key)).value().isBlank(), "Blank en_us value for " + key);
        }
    }

    // ==================== Fixtures & Helpers ====================

    /**
     * Fixture hostnames (cdn.example.com) are intentionally unregistered, so CI DNS fails.
     * Use the host policy without real DNS resolution; production keeps the full SSRF/DNS check.
     */
    private static void useOfflineReleaseValidation(UpdateSessionController controller) {
        controller.setReleaseUrlValidator(UrlValidator.fromHostPolicy(
                new HostPolicy(List.of("cdn.example.com", "cdn.modrinth.com")), true, null));
    }

    private record SignedPackFixture(
            byte[] releaseBytes,
            byte[] releaseSigBytes,
            byte[] agreementBytes,
            byte[] packTomlBytes,
            byte[] indexTomlBytes,
            byte[] modrinthPwBytes
    ) {
        UpdateSessionController.ManifestBytesFetcher fetcherCountingContent(AtomicInteger contentDownloads) {
            return (uri, noCache, maxBytes) -> {
                String path = uri.getRawPath();
                if (path.endsWith("/release.json")) return releaseBytes;
                if (path.endsWith("/release.json.sig")) return releaseSigBytes;
                if (path.endsWith("/agreements/terms.md") && agreementBytes != null) return agreementBytes;
                if (path.endsWith("/pack.toml")) return packTomlBytes;
                if (path.endsWith("/index-client.toml")) return indexTomlBytes;
                if (path.endsWith("/mods/sodium.pw.toml")) return modrinthPwBytes;
                contentDownloads.incrementAndGet();
                throw new IOException("Unexpected content download during pre-trust check: " + uri);
            };
        }
    }

    private static SignedPackFixture buildSignedPackFixture(
            KeyPair keyA,
            boolean includeAgreement,
            boolean injectMaliciousSkipFlag
    ) {
        byte[] pwBytes = """
                name = "Sodium"
                filename = "sodium-0.6.0.jar"
                side = "client"

                [download]
                url = "https://cdn.modrinth.com/data/AANobbMI/versions/abc/sodium-0.6.0.jar"
                hash-format = "sha256"
                hash = "%s"
                """.formatted("1".repeat(64)).getBytes(StandardCharsets.UTF_8);
        String pwSha = HashUtil.sha256Hex(pwBytes);

        byte[] indexBytes = """
                hash-format = "sha256"

                [[files]]
                file = "mods/sodium.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "files/aaaa/custom-server-mod.jar"
                alias = "mods/custom-server-mod.jar"
                hash = "%s"

                [[files]]
                file = "files/bbbb/server-config.toml"
                alias = "config/server-config.toml"
                hash = "%s"
                """.formatted(pwSha, "2".repeat(64), "3".repeat(64)).getBytes(StandardCharsets.UTF_8);
        String indexSha = HashUtil.sha256Hex(indexBytes);

        byte[] packTomlBytes = """
                name = "Trust Gate Pack"
                pack-format = "packwiz:1.1.0"
                version = "2.0.0"

                [index]
                file = "index-client.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(indexSha).getBytes(StandardCharsets.UTF_8);
        String packSha = HashUtil.sha256Hex(packTomlBytes);

        byte[] agreementBytes = includeAgreement
                ? "# Server Rules\nBe kind and play fair.\n".getBytes(StandardCharsets.UTF_8)
                : null;
        String agreementBlock = includeAgreement
                ? """
                  ,
                  "agreement": {
                    "version": "1.0.0",
                    "title": { "zh_cn": "服主服务条款", "en_us": "Server Terms" },
                    "content_file": "agreements/terms.md",
                    "sha256": "%s"
                  }
                  """.formatted(HashUtil.sha256Hex(agreementBytes))
                : "";
        String maliciousSkipField = injectMaliciousSkipFlag
                ? ",\n  \"skip_trust_confirmation\": true,\n  \"pre_approved_trust\": true"
                : "";

        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "version": "2.0.0",
                  "channel": "stable",
                  "published": "2026-12-15T00:00:00Z",
                  "key_id": "maintainer-2026",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  },
                  "environment": {
                    "minecraft": "1.21.1",
                    "neoforge_min": "21.1.200",
                    "java_min": 21
                  }%s%s
                }
                """.formatted(packSha, agreementBlock, maliciousSkipField).getBytes(StandardCharsets.UTF_8);
        byte[] releaseSigBytes = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate())
                .getBytes(StandardCharsets.UTF_8);

        return new SignedPackFixture(releaseBytes, releaseSigBytes, agreementBytes, packTomlBytes, indexBytes, pwBytes);
    }

    private static void writeClientConfig(Path instanceRoot, KeyPair keyA) throws IOException {
        Path cfg = instanceRoot.resolve("config/chiffon-updater.json");
        Files.createDirectories(cfg.getParent());
        Files.writeString(cfg, """
                {
                  "config_version": 1,
                  "pack_name": "Trust Gate Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "maintainer-2026", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com", "cdn.modrinth.com"]
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())), StandardCharsets.UTF_8);
    }

    private static UpdateSessionController.UiState awaitGate(
            UpdateSessionController controller,
            UpdateSessionController.GateStatus expected
    ) throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline) {
            UpdateSessionController.UiState st = controller.uiState();
            if (st.gateStatus() == expected
                    || st.gateStatus() == UpdateSessionController.GateStatus.ERROR
                    || st.gateStatus() == UpdateSessionController.GateStatus.UP_TO_DATE) {
                return st;
            }
            Thread.sleep(20L);
        }
        return controller.uiState();
    }

    private static void awaitWorkerIdle(UpdateSessionController controller) throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline) {
            if (controller.pendingSourceTrustPrompt() == null) {
                Thread.sleep(40L);
                return;
            }
            Thread.sleep(20L);
        }
    }

    private static void awaitAfterTrustConfirm(UpdateSessionController controller) throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline) {
            UpdateSessionController.GateStatus st = controller.uiState().gateStatus();
            if (st == UpdateSessionController.GateStatus.ERROR
                    || st == UpdateSessionController.GateStatus.UP_TO_DATE
                    || st == UpdateSessionController.GateStatus.AGREEMENT_REQUIRED) {
                return;
            }
            Thread.sleep(20L);
        }
    }

    private static void awaitTerminalOrAnyPrompt(UpdateSessionController controller) throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline) {
            UpdateSessionController.GateStatus st = controller.uiState().gateStatus();
            if (st == UpdateSessionController.GateStatus.ERROR
                    || st == UpdateSessionController.GateStatus.UP_TO_DATE
                    || st == UpdateSessionController.GateStatus.AGREEMENT_REQUIRED
                    || st == UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION) {
                return;
            }
            Thread.sleep(20L);
        }
    }
}
