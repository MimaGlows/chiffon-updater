package dev.chiffonupdater.client;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.RuntimeEnvironment;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-1 gate-order tests for {@link UpdateSessionController}:
 * verifies that Key B handshake runs IMMEDIATELY after Key A {@code verifyRelease}, BEFORE
 * {@code EnvironmentChecker} and BEFORE agreement fetch/prompt/{@code .chiffon-state.json} writes.
 */
class UpdateSessionGateOrderTest {

    @Test
    void keyBHandshakeFailureBlocksBeforeEnvironmentCheckAgreementFetchOrStateWrite(@TempDir Path tempDir)
            throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();

        byte[] agreementBytes = "# Terms\nPlease accept.\n".getBytes(StandardCharsets.UTF_8);
        String agreementSha = HashUtil.sha256Hex(agreementBytes);

        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "version": "5.5.0",
                  "channel": "stable",
                  "published": "2026-12-01T12:00:00Z",
                  "key_id": "maintainer-2026",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  },
                  "environment": {
                    "minecraft": "1.21.1",
                    "neoforge_min": "21.1.200",
                    "java_min": 21
                  },
                  "agreement": {
                    "version": "1.0.0",
                    "title": { "zh_cn": "使用条款", "en_us": "Terms" },
                    "content_file": "agreements/terms.md",
                    "sha256": "%s"
                  }
                }
                """.formatted("a".repeat(64), agreementSha).getBytes(StandardCharsets.UTF_8);
        String releaseSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());
        String releaseSha = HashUtil.sha256Hex(releaseBytes);

        AtomicReference<String> mode = new AtomicReference<>("EXPIRED");
        HttpServer hsServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        hsServer.setExecutor(Executors.newFixedThreadPool(2));
        hsServer.createContext("/pack/handshake", ex -> {
            String query = ex.getRequestURI().getRawQuery();
            String reqNonce = extractNonce(query);
            long nowSec = Instant.now().getEpochSecond();
            HandshakePayload base = new HandshakePayload(
                    1, "5.5.0", "stable", releaseSha,
                    "2026-12-01T12:00:00Z", OffsetDateTime.parse("2026-12-01T12:00:00Z"),
                    Optional.empty(), Optional.empty()
            );
            HandshakePayload payload = switch (mode.get()) {
                case "EXPIRED" -> base.withFreshness(nowSec - 900, nowSec - 600, Optional.ofNullable(reqNonce));
                case "WRONG_NONCE" -> base.withFreshness(nowSec, nowSec + 300, Optional.of("wrong-replayed-nonce"));
                default -> base.withFreshness(nowSec, nowSec + 300, Optional.ofNullable(reqNonce));
            };
            byte[] envBytes = HandshakeEnvelope.sign(payload, keyB.getPrivate()).toPrettyUtf8Bytes();
            ex.sendResponseHeaders(200, envBytes.length);
            ex.getResponseBody().write(envBytes);
            ex.close();
        });
        hsServer.start();

        try {
            URI localHsUri = URI.create("http://127.0.0.1:" + hsServer.getAddress().getPort() + "/pack/handshake");
            HandshakeClient localHsClient = new HandshakeClient(URI::create, Duration.ofSeconds(3));

            // Sub-case 1: Expired Key B handshake -> ERROR, 0 env checks, 0 agreement fetches, 0 state writes
            Path instExpired = tempDir.resolve("inst-expired");
            writeBundledConfig(instExpired, keyA, keyB);
            AtomicInteger agreementHits1 = new AtomicInteger();
            AtomicInteger envChecks1 = new AtomicInteger();

            UpdateSessionController ctrl1 = new UpdateSessionController(instExpired, "1.0.0");
            useOfflineReleaseValidation(ctrl1);
            ctrl1.setRuntimeEnvironmentSupplier(() -> {
                envChecks1.incrementAndGet();
                return new RuntimeEnvironment("1.20.4", "20.4.0", 17); // Deliberately incompatible to verify Key B runs first
            });
            ctrl1.setManifestFetcherFactory(hp -> (uri, noCache, maxBytes) -> {
                String path = uri.getRawPath();
                if (path.endsWith("/release.json")) return releaseBytes;
                if (path.endsWith("/release.json.sig")) return releaseSig.getBytes(StandardCharsets.UTF_8);
                if (path.endsWith("/agreements/terms.md")) {
                    agreementHits1.incrementAndGet();
                    return agreementBytes;
                }
                throw new IOException("Unexpected manifest fetch: " + uri);
            });
            ctrl1.setHandshakeVerifier((vc, rel) ->
                    localHsClient.verify(VerifyConfig.of(localHsUri, keyB.getPublic(), true), rel));

            ctrl1.startIfNeeded();
            UpdateSessionController.UiState state1 = awaitTerminalOrPrompt(ctrl1);
            assertEquals(UpdateSessionController.GateStatus.ERROR, state1.gateStatus());
            assertNotNull(state1.errorReport());
            assertEquals("HANDSHAKE_EXPIRED", state1.errorReport().errorCode());
            assertEquals(0, envChecks1.get(), "EnvironmentChecker must NOT run before Key B handshake passes");
            assertEquals(0, agreementHits1.get(), "Agreement must NOT be fetched when Key B handshake fails");
            assertFalse(Files.exists(StateStore.stateFilePath(instExpired)), ".chiffon-state.json must NOT be written");

            // Sub-case 2: Nonce mismatch -> ERROR, 0 env checks, 0 agreement fetches, 0 state writes
            mode.set("WRONG_NONCE");
            Path instNonce = tempDir.resolve("inst-nonce");
            writeBundledConfig(instNonce, keyA, keyB);
            AtomicInteger agreementHits2 = new AtomicInteger();
            AtomicInteger envChecks2 = new AtomicInteger();

            UpdateSessionController ctrl2 = new UpdateSessionController(instNonce, "1.0.0");
            useOfflineReleaseValidation(ctrl2);
            ctrl2.setRuntimeEnvironmentSupplier(() -> {
                envChecks2.incrementAndGet();
                return new RuntimeEnvironment("1.21.1", "21.1.264", 21);
            });
            ctrl2.setManifestFetcherFactory(hp -> (uri, noCache, maxBytes) -> {
                String path = uri.getRawPath();
                if (path.endsWith("/release.json")) return releaseBytes;
                if (path.endsWith("/release.json.sig")) return releaseSig.getBytes(StandardCharsets.UTF_8);
                if (path.endsWith("/agreements/terms.md")) {
                    agreementHits2.incrementAndGet();
                    return agreementBytes;
                }
                throw new IOException("Unexpected manifest fetch: " + uri);
            });
            ctrl2.setHandshakeVerifier((vc, rel) ->
                    localHsClient.verify(VerifyConfig.of(localHsUri, keyB.getPublic(), true), rel));

            ctrl2.startIfNeeded();
            UpdateSessionController.UiState state2 = awaitTerminalOrPrompt(ctrl2);
            assertEquals(UpdateSessionController.GateStatus.ERROR, state2.gateStatus());
            assertNotNull(state2.errorReport());
            assertEquals("NONCE_MISMATCH", state2.errorReport().errorCode());
            assertEquals(0, envChecks2.get(), "EnvironmentChecker must NOT run when nonce fails");
            assertEquals(0, agreementHits2.get(), "Agreement must NOT be fetched when nonce fails");
            assertFalse(Files.exists(StateStore.stateFilePath(instNonce)), ".chiffon-state.json must NOT be written");

            // Sub-case 3: Fresh Key B handshake with echoed nonce on an already-trusted source -> passes Key B -> passes Environment -> fetches agreement!
            mode.set("VALID");
            Path instValid = tempDir.resolve("inst-valid");
            writeBundledConfig(instValid, keyA, keyB);
            // Pre-seed local trust record for this source+Key A so Sub-case 3 isolates the standalone Agreement gate
            // (first-time untrusted + merged-agreement gate is covered in SourceTrustGateAndBypassTest).
            String preSourceId = dev.chiffonupdater.core.trust.SourceTrustEvaluator.normalizeSourceId(
                    URI.create("https://cdn.example.com/pack/release.json"),
                    Optional.empty()
            );
            dev.chiffonupdater.core.config.UserPreferencesStore.save(
                    instValid,
                    dev.chiffonupdater.core.config.UserPreferences.defaults().withTrustedSource(
                            preSourceId,
                            dev.chiffonupdater.core.config.TrustedSourceRecord.of(
                                    Ed25519Keys.fingerprint(keyA.getPublic()),
                                    "https://cdn.example.com",
                                    dev.chiffonupdater.core.config.TrustedSourceRecord.TransportMode.HTTPS,
                                    Instant.now()
                            )
                    )
            );
            AtomicInteger agreementHits3 = new AtomicInteger();
            AtomicInteger envChecks3 = new AtomicInteger();

            UpdateSessionController ctrl3 = new UpdateSessionController(instValid, "1.0.0");
            useOfflineReleaseValidation(ctrl3);
            ctrl3.setRuntimeEnvironmentSupplier(() -> {
                envChecks3.incrementAndGet();
                return new RuntimeEnvironment("1.21.1", "21.1.264", 21);
            });
            ctrl3.setManifestFetcherFactory(hp -> (uri, noCache, maxBytes) -> {
                String path = uri.getRawPath();
                if (path.endsWith("/release.json")) return releaseBytes;
                if (path.endsWith("/release.json.sig")) return releaseSig.getBytes(StandardCharsets.UTF_8);
                if (path.endsWith("/agreements/terms.md")) {
                    agreementHits3.incrementAndGet();
                    return agreementBytes;
                }
                throw new IOException("Stop after agreement acceptance: " + uri);
            });
            ctrl3.setHandshakeVerifier((vc, rel) ->
                    localHsClient.verify(VerifyConfig.of(localHsUri, keyB.getPublic(), true), rel));

            ctrl3.startIfNeeded();
            UpdateSessionController.UiState state3 = awaitTerminalOrPrompt(ctrl3);
            assertEquals(UpdateSessionController.GateStatus.AGREEMENT_REQUIRED, state3.gateStatus());
            assertEquals(1, envChecks3.get(), "EnvironmentChecker should run after Key B passes");
            assertEquals(1, agreementHits3.get(), "Agreement should be fetched only after Key A + Key B + Env pass");
            assertFalse(Files.exists(StateStore.stateFilePath(instValid)), "State must not be written before user clicks Accept");

            // Unblock worker thread cleanly so test exits with no lingering waiting future
            ctrl3.acceptAgreement();
            awaitError(ctrl3);
            assertTrue(Files.exists(StateStore.stateFilePath(instValid)), "State written after user accepts agreement");
        } finally {
            hsServer.stop(0);
        }
    }

    @Test
    void maintenanceModeBlocksImmediatelyBeforeEnvCheckAgreementOrDownloads(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();

        byte[] agreementBytes = "# Terms\nPlease accept.\n".getBytes(StandardCharsets.UTF_8);
        String agreementSha = HashUtil.sha256Hex(agreementBytes);
        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "version": "5.5.0",
                  "channel": "stable",
                  "published": "2026-12-01T12:00:00Z",
                  "key_id": "maintainer-2026",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  },
                  "environment": {
                    "minecraft": "1.21.1",
                    "neoforge_min": "21.1.200",
                    "java_min": 21
                  },
                  "agreement": {
                    "version": "1.0.0",
                    "title": { "zh_cn": "使用条款", "en_us": "Terms" },
                    "content_file": "agreements/terms.md",
                    "sha256": "%s"
                  }
                }
                """.formatted("a".repeat(64), agreementSha).getBytes(StandardCharsets.UTF_8);
        String releaseSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());
        String releaseSha = HashUtil.sha256Hex(releaseBytes);

        HttpServer hsServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        hsServer.setExecutor(Executors.newFixedThreadPool(1));
        hsServer.createContext("/pack/handshake", ex -> {
            String reqNonce = extractNonce(ex.getRequestURI().getRawQuery());
            long nowSec = Instant.now().getEpochSecond();
            MaintenanceStatus maint = MaintenanceStatus.of(
                    true,
                    java.util.Map.of("zh_cn", "正在停服维护", "en_us", "Under maintenance"),
                    "2026-12-01 23:00 UTC+8"
            );
            HandshakePayload payload = new HandshakePayload(
                    1, "5.5.0", "stable", releaseSha,
                    "2026-12-01T12:00:00Z", OffsetDateTime.parse("2026-12-01T12:00:00Z"),
                    Optional.empty(), Optional.empty(),
                    Optional.of(nowSec), Optional.of(nowSec + 300), Optional.ofNullable(reqNonce),
                    Optional.of(maint)
            );
            byte[] envBytes = HandshakeEnvelope.sign(payload, keyB.getPrivate()).toPrettyUtf8Bytes();
            ex.sendResponseHeaders(200, envBytes.length);
            ex.getResponseBody().write(envBytes);
            ex.close();
        });
        hsServer.start();

        try {
            Path instMaint = tempDir.resolve("inst-maint");
            writeBundledConfig(instMaint, keyA, keyB);
            AtomicInteger envChecks = new AtomicInteger();
            AtomicInteger agreementHits = new AtomicInteger();

            URI localHsUri = URI.create("http://127.0.0.1:" + hsServer.getAddress().getPort() + "/pack/handshake");
            HandshakeClient localHsClient = new HandshakeClient(URI::create, Duration.ofSeconds(3));

            UpdateSessionController ctrl = new UpdateSessionController(instMaint, "1.0.0");
            useOfflineReleaseValidation(ctrl);
            ctrl.setRuntimeEnvironmentSupplier(() -> {
                envChecks.incrementAndGet();
                return new RuntimeEnvironment("1.20.4", "20.4.0", 17);
            });
            ctrl.setManifestFetcherFactory(hp -> (uri, noCache, maxBytes) -> {
                String path = uri.getRawPath();
                if (path.endsWith("/release.json")) return releaseBytes;
                if (path.endsWith("/release.json.sig")) return releaseSig.getBytes(StandardCharsets.UTF_8);
                if (path.endsWith("/agreements/terms.md")) {
                    agreementHits.incrementAndGet();
                    return agreementBytes;
                }
                throw new IOException("Unexpected fetch during maintenance: " + uri);
            });
            ctrl.setHandshakeVerifier((vc, rel) ->
                    localHsClient.verify(VerifyConfig.of(localHsUri, keyB.getPublic(), true), rel));

            ctrl.startIfNeeded();
            UpdateSessionController.UiState state = awaitTerminalOrPrompt(ctrl);
            assertEquals(UpdateSessionController.GateStatus.MAINTENANCE, state.gateStatus());
            assertNotNull(state.maintenanceStatus());
            assertTrue(state.maintenanceStatus().enabled());
            assertEquals("正在停服维护", state.maintenanceStatus().messageFor("zh_cn").orElseThrow());
            assertEquals("2026-12-01 23:00 UTC+8", state.maintenanceStatus().eta().orElseThrow());
            assertEquals(0, envChecks.get(), "Environment check must NOT run during maintenance");
            assertEquals(0, agreementHits.get(), "Agreement must NOT be fetched during maintenance");
            assertFalse(Files.exists(StateStore.stateFilePath(instMaint)), "State must NOT be written during maintenance");
        } finally {
            hsServer.stop(0);
        }
    }

    @Test
    void p1_7_windowsPendingJournalHonorsRestartAfterUpdateFalse(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path inst = tempDir.resolve("inst-win-no-restart");
        Path cfgFile = inst.resolve("config/chiffon-updater.json");
        Files.createDirectories(cfgFile.getParent());
        String json = """
                {
                  "config_version": 1,
                  "pack_name": "No Auto Restart Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "maintainer-2026", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"],
                  "restart_after_update": false
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()));
        Files.writeString(cfgFile, json, StandardCharsets.UTF_8);

        // Verify pure helper evaluates config.restartAfterUpdate() == false uniformly
        var parsedCfg = dev.chiffonupdater.core.config.UpdaterConfigLoader.load(cfgFile);
        assertFalse(UpdateSessionController.shouldAutoRestart(
                dev.chiffonupdater.core.config.UserPreferences.defaults(),
                parsedCfg
        ));

        if (PlatformDetector.detectCurrent().isWindows()) {
            // Seed a pending journal so worker enters handleWindowsHelperHandoff directly without network
            TransactionJournal pending = new TransactionJournal(
                    TransactionJournal.CURRENT_SCHEMA_VERSION,
                    "tx-test-1",
                    "2.0.0",
                    PlatformDetector.detectCurrent().manifestKey(),
                    "a".repeat(64),
                    "maintainer-2026",
                    Instant.now(),
                    0,
                    dev.chiffonupdater.core.tx.TransactionStager.STAGING_ROOT_DIR + "/tx-test-1",
                    java.util.List.of(),
                    java.util.Map.of(),
                    Optional.empty(),
                    "src-1"
            );
            JournalStore.save(inst, pending);

            UpdateSessionController ctrl = new UpdateSessionController(inst, "1.0.0");
            ctrl.startIfNeeded();
            UpdateSessionController.UiState state = awaitTerminalOrPrompt(ctrl);
            assertEquals(UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT, state.gateStatus(),
                    "Windows handoff must pause at READY_TO_APPLY_EXIT instead of auto-restarting when restart_after_update=false; error="
                            + state.errorReport());
        }
    }

    /**
     * Fixture hostnames (cdn.example.com) are intentionally unregistered, so CI DNS fails.
     * Use the host policy without real DNS resolution; production keeps the full SSRF/DNS check.
     */
    private static void useOfflineReleaseValidation(UpdateSessionController controller) {
        controller.setReleaseUrlValidator(UrlValidator.fromHostPolicy(
                new HostPolicy(List.of("cdn.example.com")), true, null));
    }

    private static void writeBundledConfig(Path instanceRoot, KeyPair keyA, KeyPair keyB) throws IOException {
        Path cfgFile = instanceRoot.resolve("config/chiffon-updater.json");
        Files.createDirectories(cfgFile.getParent());
        String json = """
                {
                  "config_version": 1,
                  "pack_name": "Gate Order Test Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "maintainer-2026", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"],
                  "verify_url": "https://hs.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": true
                }
                """.formatted(
                Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()),
                Ed25519Keys.encodePublicKeyBase64(keyB.getPublic())
        );
        Files.writeString(cfgFile, json, StandardCharsets.UTF_8);
    }

    private static UpdateSessionController.UiState awaitTerminalOrPrompt(UpdateSessionController controller)
            throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (System.nanoTime() < deadline) {
            UpdateSessionController.UiState st = controller.uiState();
            if (st.gateStatus() != UpdateSessionController.GateStatus.IDLE
                    && st.gateStatus() != UpdateSessionController.GateStatus.RUNNING) {
                return st;
            }
            Thread.sleep(20L);
        }
        return controller.uiState();
    }

    private static void awaitError(UpdateSessionController controller) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (System.nanoTime() < deadline) {
            if (controller.uiState().gateStatus() == UpdateSessionController.GateStatus.ERROR) {
                return;
            }
            Thread.sleep(20L);
        }
    }

    private static String extractNonce(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return null;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && "nonce".equals(pair.substring(0, eq))) {
                return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }
}
