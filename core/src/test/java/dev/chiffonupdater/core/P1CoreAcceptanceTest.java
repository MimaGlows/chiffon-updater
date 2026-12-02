package dev.chiffonupdater.core;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.download.DownloadScheduler;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.handshake.HandshakeVerificationResult;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.handshake.LiveNotice;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.markdown.AnnouncementDocument;
import dev.chiffonupdater.core.markdown.MarkdownAnnouncementParser;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.core.options.OptionalGroupSelection;
import dev.chiffonupdater.core.options.OptionalGroupStore;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.SyncEngine;
import dev.chiffonupdater.core.tx.SyncResult;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.KeyPair;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Core P1 acceptance tests covering A13, A27, A30, A32, A41, FR-3.14, FR-3.19b,
 * FR-9.4 (Range resume), FR-9.7 (1.2x disk space check), and FR-9.12 (interleaved scheduler & EMA).
 */
class P1CoreAcceptanceTest {
    private HttpServer server;
    private URI baseUri;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();
        baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void a27_handshakeFingerprintMismatchBlocksWhenRequiredAndWarnsWhenOptional() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "5.4.0", "stable");

        // Handshake signs a DIFFERENT release_sha256 (simulating mismatch between CDN and Handshake)
        server.createContext("/pack/handshake", ex -> {
            String query = ex.getRequestURI().getRawQuery();
            String nonce = null;
            if (query != null && query.startsWith("nonce=")) {
                nonce = query.substring("nonce=".length());
            }
            long nowSec = java.time.Instant.now().getEpochSecond();
            HandshakePayload mismatchedPayload = new HandshakePayload(
                    1,
                    "5.4.0",
                    "stable",
                    "f".repeat(64),
                    "2026-11-30T12:00:00+08:00",
                    OffsetDateTime.parse("2026-11-30T12:00:00+08:00"),
                    Optional.empty(),
                    Optional.empty(),
                    Optional.of(nowSec),
                    Optional.of(nowSec + 300L),
                    Optional.ofNullable(nonce)
            );
            byte[] envelopeBytes = HandshakeEnvelope.sign(mismatchedPayload, keyB.getPrivate()).toPrettyUtf8Bytes();
            ex.sendResponseHeaders(200, envelopeBytes.length);
            ex.getResponseBody().write(envelopeBytes);
            ex.close();
        });

        HandshakeClient client = new HandshakeClient(URI::create, Duration.ofSeconds(3));
        URI hsUri = baseUri.resolve("/pack/handshake");

        // verify_required = true -> MUST block
        VerifyConfig requiredCfg = VerifyConfig.of(hsUri, keyB.getPublic(), true);
        HandshakeVerificationException ex = assertThrows(
                HandshakeVerificationException.class,
                () -> client.verify(requiredCfg, release)
        );
        assertEquals(HandshakeVerificationException.ErrorCode.RELEASE_SHA256_MISMATCH, ex.errorCode());

        // verify_required = false -> MUST warn and allow continuation
        VerifyConfig optionalCfg = VerifyConfig.of(hsUri, keyB.getPublic(), false);
        HandshakeVerificationResult warnRes = client.verify(optionalCfg, release);
        assertEquals(HandshakeVerificationResult.Status.WARN_FINGERPRINT_MISMATCH, warnRes.status());
        assertFalse(warnRes.isVerified());
        assertTrue(warnRes.warningMessage().isPresent());
    }

    @Test
    void a30_handshakeTimeoutBlocksWhenRequiredAndWarnsWhenOptional() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "5.4.0", "stable");

        // Endpoint stalls longer than client timeout
        server.createContext("/pack/slow-handshake", ex -> {
            try {
                Thread.sleep(1200L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            ex.sendResponseHeaders(200, 0);
            ex.close();
        });

        // Default client timeout is 5s (FR-3.16); verify default constant & test with 250ms timeout
        assertEquals(Duration.ofSeconds(5), HandshakeClient.DEFAULT_TIMEOUT);
        HandshakeClient fastTimeoutClient = new HandshakeClient(URI::create, Duration.ofMillis(250));
        URI slowUri = baseUri.resolve("/pack/slow-handshake");

        VerifyConfig requiredCfg = VerifyConfig.of(slowUri, keyB.getPublic(), true);
        HandshakeVerificationException ex = assertThrows(
                HandshakeVerificationException.class,
                () -> fastTimeoutClient.verify(requiredCfg, release)
        );
        assertEquals(HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE, ex.errorCode());

        VerifyConfig optionalCfg = VerifyConfig.of(slowUri, keyB.getPublic(), false);
        HandshakeVerificationResult warnRes = fastTimeoutClient.verify(optionalCfg, release);
        assertEquals(HandshakeVerificationResult.Status.WARN_UNREACHABLE_OR_TIMEOUT, warnRes.status());
        assertTrue(warnRes.warningMessage().isPresent());
    }

    @Test
    void a32_and_fr314_and_fr319b_liveNoticeVerifiedAndSanitizedAndForbiddenFieldsRejected() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "5.4.0", "stable");

        // Static handshake.json (FR-3.19b) containing signed live_notice with markdown image that must be stripped (§4.2)
        LiveNotice notice = new LiveNotice(
                "notice-2026-11-30",
                "2026-11-30T13:00:00+08:00",
                OffsetDateTime.parse("2026-11-30T13:00:00+08:00"),
                Map.of("zh_cn", "临时维护通知", "en_us", "Maintenance Notice"),
                Map.of("zh_cn", "今晚 **22:00** 维护 ![evil](https://evil.example/x.png)", "en_us", "Maintenance at **22:00**")
        );
        HandshakePayload validPayload = new HandshakePayload(
                1,
                "5.4.0",
                "stable",
                release.releaseSha256(),
                "2026-11-30T12:00:00+08:00",
                OffsetDateTime.parse("2026-11-30T12:00:00+08:00"),
                Optional.of(notice),
                Optional.empty()
        );
        byte[] staticHandshakeBytes = HandshakeEnvelope.sign(validPayload, keyB.getPrivate()).toPrettyUtf8Bytes();
        server.createContext("/static/handshake.json", ex -> {
            ex.sendResponseHeaders(200, staticHandshakeBytes.length);
            ex.getResponseBody().write(staticHandshakeBytes);
            ex.close();
        });

        HandshakeClient client = new HandshakeClient(URI::create, Duration.ofSeconds(3));
        HandshakeVerificationResult res = client.verify(
                VerifyConfig.of(baseUri.resolve("/static/handshake.json"), keyB.getPublic(), true),
                release
        );
        assertTrue(res.isVerified());
        assertTrue(res.liveNotice().isPresent());
        String zhBody = res.liveNotice().get().bodyFor("zh_cn").orElseThrow();
        AnnouncementDocument parsedMd = MarkdownAnnouncementParser.parse(zhBody);
        assertEquals(1, parsedMd.sanitizationStats().strippedImages());

        // FR-3.14 isolation red line: payload containing forbidden 'pack_url' or 'files' MUST be rejected even with valid Key B sig
        String illegalPayloadJson = """
                {
                  "schema_version": 1,
                  "version": "5.4.0",
                  "channel": "stable",
                  "release_sha256": "%s",
                  "published": "2026-11-30T12:00:00+08:00",
                  "override_url": "https://evil.example.com/bad.jar"
                }
                """.formatted(release.releaseSha256());
        byte[] illegalEnv = HandshakeEnvelope.signRawPayload(
                illegalPayloadJson.getBytes(StandardCharsets.UTF_8),
                keyB.getPrivate()
        ).toPrettyUtf8Bytes();
        HandshakeVerificationException forbiddenEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyAgainstRelease(illegalEnv, keyB.getPublic(), release)
        );
        assertEquals(HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION, forbiddenEx.errorCode());
    }

    @Test
    void p1_1_rejectsExpiredHandshakeFutureIssuedAtAndNonceMismatch() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "5.4.0", "stable");

        java.time.Instant now = java.time.Instant.parse("2026-12-01T12:00:00Z");
        long nowSec = now.getEpochSecond();

        HandshakePayload base = new HandshakePayload(
                1, "5.4.0", "stable", release.releaseSha256(),
                "2026-12-01T11:00:00Z", OffsetDateTime.parse("2026-12-01T11:00:00Z"),
                Optional.empty(), Optional.empty()
        );

        // 1. Fresh payload within ±300s tolerance + matching nonce -> PASSES
        byte[] validEnv = HandshakeEnvelope.sign(
                base.withFreshness(nowSec - 10, nowSec + 290, Optional.of("nonce-abc-123")),
                keyB.getPrivate()
        ).toPrettyUtf8Bytes();
        HandshakePayload verified = HandshakeVerifier.verifyAgainstRelease(
                validEnv, keyB.getPublic(), release, now, "nonce-abc-123"
        );
        assertEquals(Optional.of("nonce-abc-123"), verified.nonce());

        // 2. Expired payload (expires_at < now - 300s) -> REJECTED with HANDSHAKE_EXPIRED
        byte[] expiredEnv = HandshakeEnvelope.sign(
                base.withFreshness(nowSec - 700, nowSec - 301, Optional.of("nonce-abc-123")),
                keyB.getPrivate()
        ).toPrettyUtf8Bytes();
        HandshakeVerificationException expiredEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyAgainstRelease(expiredEnv, keyB.getPublic(), release, now, "nonce-abc-123")
        );
        assertEquals(HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED, expiredEx.errorCode());

        // 3. Far-future issued_at (issued_at > now + 300s) -> REJECTED with HANDSHAKE_EXPIRED
        byte[] futureEnv = HandshakeEnvelope.sign(
                base.withFreshness(nowSec + 301, nowSec + 601, Optional.of("nonce-abc-123")),
                keyB.getPrivate()
        ).toPrettyUtf8Bytes();
        HandshakeVerificationException futureEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyAgainstRelease(futureEnv, keyB.getPublic(), release, now, "nonce-abc-123")
        );
        assertEquals(HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED, futureEx.errorCode());

        // 4. Nonce mismatch -> REJECTED with NONCE_MISMATCH
        HandshakeVerificationException wrongNonceEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyAgainstRelease(validEnv, keyB.getPublic(), release, now, "different-nonce")
        );
        assertEquals(HandshakeVerificationException.ErrorCode.NONCE_MISMATCH, wrongNonceEx.errorCode());

        // 5. Dynamic payload missing echoed nonce -> REJECTED with NONCE_MISMATCH by client verifier
        byte[] missingNonceDynamicEnv = HandshakeEnvelope.sign(
                base.withFreshness(nowSec, nowSec + 300, Optional.empty()),
                keyB.getPrivate()
        ).toPrettyUtf8Bytes();
        HandshakeVerificationException missingNonceEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyAgainstReleaseForClient(
                        missingNonceDynamicEnv, keyB.getPublic(), release, now, "client-challenge-nonce"
                )
        );
        assertEquals(HandshakeVerificationException.ErrorCode.NONCE_MISMATCH, missingNonceEx.errorCode());
    }

    @Test
    void a13_optionalGroupsRequiresConflictsAndSafeCleanupOnUncheck() throws Exception {
        List<OptionalGroupSpec> specs = List.of(
                new OptionalGroupSpec("shader-core", "Shader Core", List.of("shaderpacks/core"), List.of(), List.of()),
                new OptionalGroupSpec("shader-ultra", "Ultra Shaders", List.of("shaderpacks/ultra"), List.of("shader-core"), List.of("shader-lite")),
                new OptionalGroupSpec("shader-lite", "Lite Shaders", List.of("shaderpacks/lite"), List.of("shader-core"), List.of("shader-ultra")),
                new OptionalGroupSpec("hd-textures", "HD Textures", List.of("resourcepacks/hd"), List.of(), List.of())
        );

        // 1. Enable shader-ultra -> auto-enables required shader-core
        var c1 = OptionalGroupResolver.enableGroup("shader-ultra", Set.of(), specs);
        assertEquals(Set.of("shader-ultra", "shader-core"), c1.enabledGroups());
        assertEquals(Set.of("shader-core"), c1.autoEnabledDependencies());

        // 2. Enable conflicting shader-lite -> auto-disables shader-ultra, keeps shader-core
        var c2 = OptionalGroupResolver.enableGroup("shader-lite", c1.enabledGroups(), specs);
        assertEquals(Set.of("shader-lite", "shader-core"), c2.enabledGroups());
        assertEquals(Set.of("shader-ultra"), c2.autoDisabledConflicts());

        // 3. Disable shader-core -> cascade-disables dependent shader-lite
        var c3 = OptionalGroupResolver.disableGroup("shader-core", c2.enabledGroups(), specs);
        assertTrue(c3.enabledGroups().isEmpty());
        assertEquals(Set.of("shader-lite"), c3.autoDisabledDependents());

        // 4. End-to-end SyncEngine A13: install with hd-textures enabled, then uncheck -> file & state both removed
        Path instanceRoot = tempDir.resolve("a13-instance");
        Files.createDirectories(instanceRoot);

        byte[] coreModBytes = "required-mod-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] hdPackBytes = "hd-texture-pack-bytes".getBytes(StandardCharsets.UTF_8);
        String coreModSha = HashUtil.sha256Hex(coreModBytes);
        String hdPackSha = HashUtil.sha256Hex(hdPackBytes);

        server.createContext("/pack/files/" + coreModSha.substring(0, 16) + "/core.jar", ex -> {
            ex.sendResponseHeaders(200, coreModBytes.length);
            ex.getResponseBody().write(coreModBytes);
            ex.close();
        });
        server.createContext("/pack/files/" + hdPackSha.substring(0, 16) + "/hd.zip", ex -> {
            ex.sendResponseHeaders(200, hdPackBytes.length);
            ex.getResponseBody().write(hdPackBytes);
            ex.close();
        });

        String indexTomlText = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/core.jar"
                alias = "mods/core.jar"
                hash = "%s"
                size = %d

                [[files]]
                file = "files/%s/hd.zip"
                alias = "resourcepacks/hd/hd.zip"
                hash = "%s"
                size = %d
                """.formatted(
                coreModSha.substring(0, 16), coreModSha, coreModBytes.length,
                hdPackSha.substring(0, 16), hdPackSha, hdPackBytes.length
        );
        byte[] indexBytes = indexTomlText.getBytes(StandardCharsets.UTF_8);
        String indexSha = HashUtil.sha256Hex(indexBytes);

        String packTomlText = """
                name = "OptionalPack"
                version = "1.0.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(indexSha);
        byte[] packBytes = packTomlText.getBytes(StandardCharsets.UTF_8);
        String packSha = HashUtil.sha256Hex(packBytes);

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String releaseJson = """
                {
                  "schema_version": 1,
                  "version": "1.0.0",
                  "channel": "stable",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "maintainer-1",
                  "pack": { "url": "%s/pack/pack.toml", "sha256": "%s" },
                  "optional_groups": [
                    {
                      "id": "hd-textures",
                      "label": "HD Textures",
                      "path_prefixes": ["resourcepacks/hd"],
                      "requires": [],
                      "conflicts": []
                    }
                  ]
                }
                """.formatted(baseUri, packSha);
        byte[] releaseBytes = releaseJson.getBytes(StandardCharsets.UTF_8);
        String releaseSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());

        UpdaterConfig config = new UpdaterConfig(
                1, "OptionalPack", baseUri.resolve("/pack/release.json"),
                List.of(TrustedKey.of("maintainer-1", keyA.getPublic())),
                List.of("127.0.0.1"), List.of(), 2, true,
                ThemeConfig.DEFAULT, false, "stable", VerifyConfig.DISABLED
        );
        SignatureChainVerifier verifier = new SignatureChainVerifier();
        VerifiedRelease vr = verifier.verifyRelease(releaseBytes, releaseSig, config.trustedKeyRing(), URI::create, "stable");
        VerifiedPackToml vp = verifier.verifyPackToml(vr, packBytes);
        VerifiedIndexToml vi = verifier.verifyIndexToml(vp, indexBytes);
        VerifiedSignatureChain chain = new VerifiedSignatureChain(vr, vp, vi);

        // Enable hd-textures and sync
        OptionalGroupStore.save(instanceRoot, OptionalGroupSelection.of(Set.of("hd-textures")));
        DownloadConfig dlCfg = new DownloadConfig(2, 1024 * 1024, 1, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        try (DownloadEngine dl = new DownloadEngine(dlCfg, URI::create)) {
            SyncEngine syncEngine = new SyncEngine(dl, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                    new TransactionCommitter(), RuntimePlatform.LINUX_X64);
            SyncResult r1 = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, r1.status());
            assertTrue(Files.exists(instanceRoot.resolve("mods/core.jar")));
            assertTrue(Files.exists(instanceRoot.resolve("resourcepacks/hd/hd.zip")));
            assertTrue(StateStore.load(instanceRoot).state().managedFiles().containsKey("resourcepacks/hd/hd.zip"));

            // Now uncheck hd-textures -> re-sync -> BOTH file on disk and state record MUST be removed (A13)
            OptionalGroupStore.save(instanceRoot, OptionalGroupSelection.EMPTY);
            SyncResult r2 = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, r2.status());
            assertTrue(Files.exists(instanceRoot.resolve("mods/core.jar")), "Required mod must stay");
            assertFalse(Files.exists(instanceRoot.resolve("resourcepacks/hd/hd.zip")), "Unchecked optional file must be deleted");
            LocalState afterState = StateStore.load(instanceRoot).state();
            assertFalse(afterState.managedFiles().containsKey("resourcepacks/hd/hd.zip"), "Unchecked optional file must be removed from state");
        }
    }

    @Test
    void a41_repairModeBypassesSizeMtimeCacheAndRepairsSilentlyCorruptedFile() throws Exception {
        Path instanceRoot = tempDir.resolve("a41-instance");
        Files.createDirectories(instanceRoot);

        byte[] goodBytes = "GOOD-MOD-CONTENT-0123456789".getBytes(StandardCharsets.UTF_8);
        byte[] corruptSameSizeBytes = "EVIL-MOD-CONTENT-0123456789".getBytes(StandardCharsets.UTF_8);
        assertEquals(goodBytes.length, corruptSameSizeBytes.length);
        String goodSha = HashUtil.sha256Hex(goodBytes);

        server.createContext("/pack/files/" + goodSha.substring(0, 16) + "/mod.jar", ex -> {
            ex.sendResponseHeaders(200, goodBytes.length);
            ex.getResponseBody().write(goodBytes);
            ex.close();
        });

        String indexTomlText = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/mod.jar"
                alias = "mods/mod.jar"
                hash = "%s"
                size = %d
                """.formatted(goodSha.substring(0, 16), goodSha, goodBytes.length);
        byte[] indexBytes = indexTomlText.getBytes(StandardCharsets.UTF_8);
        String indexSha = HashUtil.sha256Hex(indexBytes);
        byte[] packBytes = ("name = \"RepairPack\"\nversion = \"1.0.0\"\n[index]\nfile = \"index.toml\"\nhash-format = \"sha256\"\nhash = \"" + indexSha + "\"\n").getBytes(StandardCharsets.UTF_8);
        String packSha = HashUtil.sha256Hex(packBytes);

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "version": "1.0.0",
                  "channel": "stable",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "maintainer-1",
                  "pack": { "url": "%s/pack/pack.toml", "sha256": "%s" }
                }
                """.formatted(baseUri, packSha).getBytes(StandardCharsets.UTF_8);
        String releaseSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());

        UpdaterConfig config = new UpdaterConfig(
                1, "RepairPack", baseUri.resolve("/pack/release.json"),
                List.of(TrustedKey.of("maintainer-1", keyA.getPublic())),
                List.of("127.0.0.1"), List.of(), 2, false,
                ThemeConfig.DEFAULT, false, "stable", VerifyConfig.DISABLED
        );
        SignatureChainVerifier verifier = new SignatureChainVerifier();
        VerifiedRelease vr = verifier.verifyRelease(releaseBytes, releaseSig, config.trustedKeyRing(), URI::create, "stable");
        VerifiedSignatureChain chain = new VerifiedSignatureChain(vr, verifier.verifyPackToml(vr, packBytes), verifier.verifyIndexToml(verifier.verifyPackToml(vr, packBytes), indexBytes));

        DownloadConfig dlCfg = new DownloadConfig(2, 1024 * 1024, 1, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        try (DownloadEngine dl = new DownloadEngine(dlCfg, URI::create)) {
            SyncEngine syncEngine = new SyncEngine(dl, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                    new TransactionCommitter(), RuntimePlatform.LINUX_X64);

            // Initial clean install
            SyncResult init = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, init.status());

            // Silently corrupt file while preserving EXACT same size AND original mtime (cache spoof)
            Path modPath = instanceRoot.resolve("mods/mod.jar");
            FileTime originalMtime = Files.getLastModifiedTime(modPath);
            Files.write(modPath, corruptSameSizeBytes);
            Files.setLastModifiedTime(modPath, originalMtime);

            // Normal fast-check misses spoofed mtime+size (expected A39 behavior)
            SyncResult normalCheck = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);
            assertEquals(SyncResult.Status.UP_TO_DATE, normalCheck.status());
            assertArrayEquals(corruptSameSizeBytes, Files.readAllBytes(modPath));

            // Repair mode (A41) MUST bypass cache, detect corruption, and restore good bytes
            SyncResult repairRes = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(true, false, true), null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, repairRes.status());
            assertArrayEquals(goodBytes, Files.readAllBytes(modPath));
        }
    }

    @Test
    void fr94_largeFileRangeResumeRecoversFromMidStreamDropAndVerifiesFullHash() throws Exception {
        byte[] fullPayload = new byte[64 * 1024];
        for (int i = 0; i < fullPayload.length; i++) {
            fullPayload[i] = (byte) ((i * 31 + 7) & 0xFF);
        }
        String sha256 = HashUtil.sha256Hex(fullPayload);

        AtomicInteger requestCount = new AtomicInteger(0);
        AtomicInteger rangeRequestsSeen = new AtomicInteger(0);

        // Use a real ServerSocket so the first response genuinely drops TCP mid-stream after 24 KiB
        try (java.net.ServerSocket ss = new java.net.ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))) {
            URI rawBaseUri = URI.create("http://127.0.0.1:" + ss.getLocalPort());
            Thread serverThread = new Thread(() -> {
                for (int conn = 0; conn < 3; conn++) {
                    try (java.net.Socket sock = ss.accept()) {
                        java.io.BufferedReader br = new java.io.BufferedReader(
                                new java.io.InputStreamReader(sock.getInputStream(), StandardCharsets.US_ASCII));
                        String requestLine = br.readLine();
                        if (requestLine == null) {
                            continue;
                        }
                        String rangeHeader = null;
                        String line;
                        while ((line = br.readLine()) != null && !line.isEmpty()) {
                            if (line.regionMatches(true, 0, "Range:", 0, 6)) {
                                rangeHeader = line.substring(6).trim();
                            }
                        }
                        int hit = requestCount.incrementAndGet();
                        OutputStream out = sock.getOutputStream();
                        if (hit == 1) {
                            String headers = "HTTP/1.1 200 OK\r\n"
                                    + "Content-Length: " + fullPayload.length + "\r\n"
                                    + "Accept-Ranges: bytes\r\n"
                                    + "Connection: close\r\n\r\n";
                            out.write(headers.getBytes(StandardCharsets.US_ASCII));
                            out.write(fullPayload, 0, 24 * 1024);
                            out.flush();
                            // Close socket immediately -> real TCP mid-stream drop
                            continue;
                        }
                        if (rangeHeader != null && rangeHeader.startsWith("bytes=")) {
                            rangeRequestsSeen.incrementAndGet();
                            int offset = Integer.parseInt(rangeHeader.substring("bytes=".length(), rangeHeader.indexOf('-')));
                            int remaining = fullPayload.length - offset;
                            String headers = "HTTP/1.1 206 Partial Content\r\n"
                                    + "Content-Range: bytes " + offset + "-" + (fullPayload.length - 1) + "/" + fullPayload.length + "\r\n"
                                    + "Content-Length: " + remaining + "\r\n"
                                    + "Connection: close\r\n\r\n";
                            out.write(headers.getBytes(StandardCharsets.US_ASCII));
                            out.write(fullPayload, offset, remaining);
                            out.flush();
                            break;
                        }
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }, "test-range-resume-server");
            serverThread.setDaemon(true);
            serverThread.start();

            // Set resumeThresholdBytes to 8 KiB for fast unit testing
            DownloadConfig cfg = new DownloadConfig(
                    2, 1024 * 1024, 2,
                    Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2,
                    8 * 1024
            );
            try (DownloadEngine engine = new DownloadEngine(cfg, URI::create)) {
                Path dest = tempDir.resolve("big-shader.zip");
                DownloadRequest req = new DownloadRequest(
                        "shaderpacks/big-shader.zip",
                        rawBaseUri.resolve("/files/big-shader.zip"),
                        List.of(),
                        dest,
                        HashAlgorithm.SHA256,
                        sha256,
                        1024 * 1024,
                        "/files/big-shader.zip",
                        fullPayload.length
                );
                DownloadResult res = engine.download(req, null);
                assertEquals(sha256, res.verifiedHash());
                assertEquals(fullPayload.length, res.bytesDownloaded());
                assertTrue(rangeRequestsSeen.get() >= 1, "Expected HTTP Range resume request after mid-stream drop");
                assertArrayEquals(fullPayload, Files.readAllBytes(dest));
                assertFalse(Files.exists(DownloadEngine.resumablePartPath(dest, sha256)),
                        "Resumable .part file should be atomically moved on completion");
            }
            serverThread.join(2000L);
        }
    }

    @Test
    void fr97_diskSpacePreCheckEnforces1_2xSafetyMargin() {
        DiskSpaceChecker tightChecker = new DiskSpaceChecker(dir -> 119_999L, DiskSpaceChecker.SAFETY_MULTIPLIER);
        DownloadException ex = assertThrows(
                DownloadException.class,
                () -> tightChecker.verifySufficientSpace(tempDir, 100_000L)
        );
        assertEquals(DownloadFailureReason.INSUFFICIENT_DISK_SPACE, ex.reason());
        assertTrue(ex.userHint().contains("1.2"));

        DiskSpaceChecker exactChecker = new DiskSpaceChecker(dir -> 120_000L, DiskSpaceChecker.SAFETY_MULTIPLIER);
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(
                () -> exactChecker.verifySufficientSpace(tempDir, 100_000L)
        );
    }

    @Test
    void fr912_interleavedSchedulerAndEmaThroughputSmoothing() {
        String dummyHash = "a".repeat(64);
        List<DownloadRequest> input = List.of(
                new DownloadRequest("small1", baseUri.resolve("/s1"), List.of(), tempDir.resolve("s1"), HashAlgorithm.SHA256, dummyHash, 1000, "s1", 100),
                new DownloadRequest("huge1", baseUri.resolve("/h1"), List.of(), tempDir.resolve("h1"), HashAlgorithm.SHA256, dummyHash, 1000, "h1", 500_000),
                new DownloadRequest("small2", baseUri.resolve("/s2"), List.of(), tempDir.resolve("s2"), HashAlgorithm.SHA256, dummyHash, 1000, "s2", 200),
                new DownloadRequest("huge2", baseUri.resolve("/h2"), List.of(), tempDir.resolve("h2"), HashAlgorithm.SHA256, dummyHash, 1000, "h2", 400_000),
                new DownloadRequest("med", baseUri.resolve("/m"), List.of(), tempDir.resolve("m"), HashAlgorithm.SHA256, dummyHash, 1000, "m", 10_000)
        );

        List<DownloadScheduler.ScheduledItem> scheduled = DownloadScheduler.interleave(input);
        List<String> order = scheduled.stream().map(s -> s.request().label()).toList();
        assertEquals(List.of("huge1", "small1", "huge2", "small2", "med"), order);

        // EMA smoothing test with deterministic monotonic clock
        AtomicLong fakeNanos = new AtomicLong(0L);
        ProgressTracker tracker = new ProgressTracker(fakeNanos::get);
        tracker.resetTransferCounters(1, 10_000_000L);

        // Sample 1: 1 MB in 1s -> 1 MB/s
        fakeNanos.addAndGet(1_000_000_000L);
        tracker.onBytesTransferred(1_000_000L, "huge1");
        double speed1 = tracker.snapshot().bytesPerSecond();
        assertEquals(1_000_000.0, speed1, 1.0);

        // Sample 2: sudden burst 5 MB in 1s -> EMA = 0.25 * 5M + 0.75 * 1M = 2.0M (smoothed, not raw 5M spike)
        fakeNanos.addAndGet(1_000_000_000L);
        tracker.onBytesTransferred(5_000_000L, "huge1");
        double speed2 = tracker.snapshot().bytesPerSecond();
        assertEquals(2_000_000.0, speed2, 1.0);
        assertTrue(tracker.snapshot().estimatedRemainingSeconds() >= 1L);
    }

    private VerifiedRelease buildSignedRelease(KeyPair keyA, String version, String channel) {
        String releaseJson = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "%s",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "maintainer-1",
                  "pack": { "url": "%s/pack/pack.toml", "sha256": "%s" }
                }
                """.formatted(version, channel, baseUri, "a".repeat(64));
        byte[] raw = releaseJson.getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(raw, keyA.getPrivate());
        TrustedKeyRing ring = new TrustedKeyRing(List.of(TrustedKey.of("maintainer-1", keyA.getPublic())));
        return new SignatureChainVerifier().verifyRelease(raw, sig, ring, URI::create, channel);
    }
}
