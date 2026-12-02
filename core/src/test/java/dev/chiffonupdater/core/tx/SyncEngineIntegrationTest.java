package dev.chiffonupdater.core.tx;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.TestKeyFixtures;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.PackReference;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end local {@link HttpServer} integration tests for {@link SyncEngine}, covering:
 * A9, A10, A14, A35/A38 (journal crash recovery), A36 (restart circuit breaker), A37 (manifest max_file_bytes),
 * A39 (stat fast-check 0 hashes), A40 (same-size content edit + mtime bump), FR-9.3 (side=server & preserve=true),
 * FR-9.6 (corrupt state never deletes), and D11 (verified zip gunpack extraction).
 */
class SyncEngineIntegrationTest {
    private HttpServer server;
    private Map<String, byte[]> filesOnServer;
    private AtomicInteger httpHitCounter;
    private DownloadEngine downloadEngine;

    @BeforeEach
    void setUp() throws Exception {
        filesOnServer = new ConcurrentHashMap<>();
        httpHitCounter = new AtomicInteger();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/pack/", ex -> {
            httpHitCounter.incrementAndGet();
            String rawPath = ex.getRequestURI().getRawPath();
            String rel = rawPath.substring("/pack/".length());
            byte[] data = filesOnServer.get(rel);
            if (data == null) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            ex.sendResponseHeaders(200, data.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        server.start();

        DownloadConfig cfg = new DownloadConfig(
                4,
                DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                2,
                Duration.ofSeconds(5),
                Duration.ofSeconds(10),
                Duration.ofMillis(10),
                3
        );
        downloadEngine = new DownloadEngine(cfg, URI::create);
    }

    @AfterEach
    void tearDown() {
        if (downloadEngine != null) {
            downloadEngine.close();
        }
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void a9_a39_a40_fastCheckCacheHitAndCorruptAndSameSizeMtimeRepair(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        UpdaterConfig config = createConfig(tempDir);

        byte[] modBytes = "MOD-ALPHA-VALID-CONTENT-12345".getBytes(StandardCharsets.UTF_8);
        byte[] cfgBytes = "enable = true\n".getBytes(StandardCharsets.UTF_8);
        serveFile("mods/alpha.jar", modBytes);
        serveFile("config/alpha.toml", cfgBytes);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "mods/alpha.jar"
                hash = "%s"

                [[files]]
                file = "config/alpha.toml"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(modBytes), HashUtil.sha256Hex(cfgBytes));

        VerifiedSignatureChain chain = buildChain(config, "1.0.0", indexToml, OptionalLong.empty());

        AtomicInteger hashesComputed = new AtomicInteger();
        LocalIntegrityChecker checker = new LocalIntegrityChecker(p -> hashesComputed.incrementAndGet());
        SyncEngine engine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), checker, new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );

        // Initial install
        SyncResult first = engine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), new ProgressTracker());
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, first.status());
        assertEquals(2, first.changeSummary().addedCount());
        assertArrayEquals(modBytes, Files.readAllBytes(instanceRoot.resolve("mods/alpha.jar")));

        // A39: Subsequent startup with unchanged size & mtime -> stat cache HIT, ZERO hashes computed, ZERO HTTP hits!
        hashesComputed.set(0);
        httpHitCounter.set(0);
        SyncResult second = engine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.UP_TO_DATE, second.status());
        assertEquals(0, hashesComputed.get(), "A39 failed: stat cache hit must compute 0 hashes");
        assertEquals(0, httpHitCounter.get(), "A39 failed: up-to-date launch must make 0 HTTP requests");

        // A40: Edit file content keeping EXACT same byte length and bumping mtime -> cache miss -> rehash -> re-download!
        Path modPath = instanceRoot.resolve("mods/alpha.jar");
        byte[] sameSizeCorrupt = "MOD-ALPHA-CORRUPT-XXXXX-12345".getBytes(StandardCharsets.UTF_8);
        assertEquals(modBytes.length, sameSizeCorrupt.length);
        FileTime oldTime = Files.getLastModifiedTime(modPath);
        Files.write(modPath, sameSizeCorrupt);
        Files.setLastModifiedTime(modPath, FileTime.from(oldTime.toInstant().plusSeconds(5)));

        hashesComputed.set(0);
        httpHitCounter.set(0);
        SyncResult repairedA40 = engine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, repairedA40.status());
        assertEquals(1, repairedA40.changeSummary().updatedCount());
        assertTrue(hashesComputed.get() >= 1, "A40 failed: mtime change must trigger hash recomputation");
        assertEquals(1, httpHitCounter.get());
        assertArrayEquals(modBytes, Files.readAllBytes(modPath));

        // A9: Corrupt file with different size -> automatically re-downloaded
        Files.writeString(modPath, "BROKEN", StandardCharsets.UTF_8);
        SyncResult repairedA9 = engine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, repairedA9.status());
        assertArrayEquals(modBytes, Files.readAllBytes(modPath));
    }

    @Test
    void a10_andFr96_safeCleanupPreservesPlayerModsAndCorruptStateNeverDeletes(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        UpdaterConfig config = createConfig(tempDir);

        byte[] keepMod = "KEEP-MOD".getBytes(StandardCharsets.UTF_8);
        byte[] removeCleanMod = "REMOVE-CLEAN-MOD".getBytes(StandardCharsets.UTF_8);
        byte[] removeModifiedMod = "REMOVE-MODIFIED-MOD".getBytes(StandardCharsets.UTF_8);
        serveFile("mods/keep.jar", keepMod);
        serveFile("mods/remove-clean.jar", removeCleanMod);
        serveFile("mods/remove-modified.jar", removeModifiedMod);

        String v1Index = """
                hash-format = "sha256"
                [[files]]
                file = "mods/keep.jar"
                hash = "%s"
                [[files]]
                file = "mods/remove-clean.jar"
                hash = "%s"
                [[files]]
                file = "mods/remove-modified.jar"
                hash = "%s"
                """.formatted(
                HashUtil.sha256Hex(keepMod),
                HashUtil.sha256Hex(removeCleanMod),
                HashUtil.sha256Hex(removeModifiedMod)
        );

        SyncEngine engine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );
        engine.sync(instanceRoot, config, buildChain(config, "1.0.0", v1Index, OptionalLong.empty()),
                SyncEngine.SyncOptions.normal(), null);

        // Player installs their own mod AND modifies remove-modified.jar locally
        Path playerMod = instanceRoot.resolve("mods/player-custom.jar");
        Files.writeString(playerMod, "PLAYER-CUSTOM-MOD", StandardCharsets.UTF_8);
        Path modifiedManaged = instanceRoot.resolve("mods/remove-modified.jar");
        Files.writeString(modifiedManaged, "USER-EDITED-THIS", StandardCharsets.UTF_8);

        // v2 removes remove-clean.jar and remove-modified.jar
        String v2Index = """
                hash-format = "sha256"
                [[files]]
                file = "mods/keep.jar"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(keepMod));

        SyncResult v2 = engine.sync(instanceRoot, config, buildChain(config, "2.0.0", v2Index, OptionalLong.empty()),
                SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, v2.status());
        assertEquals(1, v2.changeSummary().removedCount());
        assertEquals(1, v2.changeSummary().skippedUserModifiedCount());

        assertTrue(Files.exists(instanceRoot.resolve("mods/keep.jar")));
        assertFalse(Files.exists(instanceRoot.resolve("mods/remove-clean.jar")), "Unchanged removed managed mod must be deleted");
        assertTrue(Files.exists(modifiedManaged), "User-modified removed mod must NOT be deleted (FR-9.5)");
        assertTrue(Files.exists(playerMod), "A10 failed: player-installed mod must NOT be deleted");

        // FR-9.6: Corrupt .chiffon-state.json -> treated as first install -> NEVER deletes anything
        Files.writeString(StateStore.stateFilePath(instanceRoot), "CORRUPT{JSON", StandardCharsets.UTF_8);
        String v3Index = """
                hash-format = "sha256"
                """;
        SyncResult v3 = engine.sync(instanceRoot, config, buildChain(config, "3.0.0", v3Index, OptionalLong.empty()),
                SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.UP_TO_DATE, v3.status());
        assertEquals(0, v3.changeSummary().removedCount());
        assertTrue(Files.exists(instanceRoot.resolve("mods/keep.jar")), "FR-9.6 failed: corrupt state must never trigger deletions");
    }

    @Test
    void a14_andFr93_handlesUnicodeFilenamesPreserveAndServerSideSkipping(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        UpdaterConfig config = createConfig(tempDir);

        byte[] cnModBytes = "CHINESE-MOD-JAR-V1".getBytes(StandardCharsets.UTF_8);
        byte[] preserveCfgBytes = "fov = 90\n".getBytes(StandardCharsets.UTF_8);

        String clientPwToml = """
                name = "中文模组"
                filename = "中文 模组 (v1.0).jar"
                side = "client"

                [download]
                url = "%s"
                hash-format = "sha512"
                hash = "%s"
                """.formatted(
                packUri("mods/" + PackUrlEncoder.encodeRelativePath("中文 模组 (v1.0).jar")),
                HashUtil.sha512Hex(cnModBytes)
        );

        String serverOnlyPwToml = """
                name = "Server Only Mod"
                filename = "server-only.jar"
                side = "server"

                [download]
                url = "%s"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(
                packUri("mods/does-not-exist-server-only.jar"),
                HashUtil.sha256Hex("unused".getBytes(StandardCharsets.UTF_8))
        );

        serveFile("mods/中文 模组 (v1.0).jar", cnModBytes);
        serveFile("mods/cn-mod.pw.toml", clientPwToml.getBytes(StandardCharsets.UTF_8));
        serveFile("mods/server-only.pw.toml", serverOnlyPwToml.getBytes(StandardCharsets.UTF_8));
        serveFile("config/测试 (配置) 文件.toml", preserveCfgBytes);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "mods/cn-mod.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/server-only.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "config/测试 (配置) 文件.toml"
                hash = "%s"
                preserve = true
                """.formatted(
                HashUtil.sha256Hex(clientPwToml.getBytes(StandardCharsets.UTF_8)),
                HashUtil.sha256Hex(serverOnlyPwToml.getBytes(StandardCharsets.UTF_8)),
                HashUtil.sha256Hex(preserveCfgBytes)
        );

        SyncEngine engine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );

        SyncResult r1 = engine.sync(instanceRoot, config, buildChain(config, "1.0.0", indexToml, OptionalLong.empty()),
                SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, r1.status());
        assertArrayEquals(cnModBytes, Files.readAllBytes(instanceRoot.resolve("mods/中文 模组 (v1.0).jar")));
        assertArrayEquals(preserveCfgBytes, Files.readAllBytes(instanceRoot.resolve("config/测试 (配置) 文件.toml")));
        assertFalse(Files.exists(instanceRoot.resolve("mods/server-only.jar")));

        // User edits preserved config; v2 updates config hash -> preserve=true must NOT overwrite user's file!
        Path preservedFile = instanceRoot.resolve("config/测试 (配置) 文件.toml");
        Files.writeString(preservedFile, "fov = 110\n", StandardCharsets.UTF_8);
        byte[] v2CfgBytes = "fov = 70\n".getBytes(StandardCharsets.UTF_8);
        serveFile("config/测试 (配置) 文件.toml", v2CfgBytes);
        String v2Index = indexToml.replace(HashUtil.sha256Hex(preserveCfgBytes), HashUtil.sha256Hex(v2CfgBytes));

        SyncResult r2 = engine.sync(instanceRoot, config, buildChain(config, "1.1.0", v2Index, OptionalLong.empty()),
                SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.UP_TO_DATE, r2.status());
        assertEquals("fov = 110\n", Files.readString(preservedFile, StandardCharsets.UTF_8));
    }

    @Test
    void a35_a36_a38_crashMidCommitRecoveryAndRestartCircuitBreaker(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        UpdaterConfig config = createConfig(tempDir);

        byte[] f1 = "FILE-ONE".getBytes(StandardCharsets.UTF_8);
        byte[] f2 = "FILE-TWO".getBytes(StandardCharsets.UTF_8);
        byte[] f3 = "FILE-THREE".getBytes(StandardCharsets.UTF_8);
        serveFile("mods/one.jar", f1);
        serveFile("mods/two.jar", f2);
        serveFile("mods/three.jar", f3);

        String indexToml = """
                hash-format = "sha256"
                [[files]]
                file = "mods/one.jar"
                hash = "%s"
                [[files]]
                file = "mods/two.jar"
                hash = "%s"
                [[files]]
                file = "mods/three.jar"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(f1), HashUtil.sha256Hex(f2), HashUtil.sha256Hex(f3));

        VerifiedSignatureChain chain = buildChain(config, "5.4.0", indexToml, OptionalLong.empty());

        // Simulate file lock / AccessDeniedException at op #2 ("mods/two.jar") on first two attempts
        TransactionCommitter failingCommitter = new TransactionCommitter(new PathSafetyPolicy(), (idx, op) -> {
            if (idx == 1) {
                throw new AccessDeniedException(op.targetRelativePath());
            }
        });
        SyncEngine failingEngine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                failingCommitter, RuntimePlatform.LINUX_X64
        );

        // Attempt 1: stages all 3 files, commits op 0 ("mods/one.jar"), fails on op 1 ("mods/two.jar") -> P0-1 rolls back op 0!
        SyncResult attempt1 = failingEngine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMIT_FAILED_RETRYABLE, attempt1.status());
        assertEquals(CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED, attempt1.commitFailure().category());
        assertEquals("mods/two.jar", attempt1.commitFailure().offendingPath());
        assertTrue(attempt1.commitFailure().messageZhCn().contains("文件被占用"));
        assertTrue(JournalStore.exists(instanceRoot), "Journal must remain on partial commit failure");
        assertFalse(Files.exists(instanceRoot.resolve("mods/one.jar")), "P0-1: Op 0 must be rolled back on op 1 failure");
        assertFalse(Files.exists(instanceRoot.resolve("mods/two.jar")), "Op 1 failed");
        assertTrue(Files.exists(CommitLogWriter.logPath(instanceRoot)), "logs/chiffon-commit.log must exist");
        assertTrue(Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8).contains("mods/two.jar"));

        // Attempt 2: resumes from journal WITHOUT re-downloading, fails again -> trips RestartLoopGuard (A36)!
        httpHitCounter.set(0);
        SyncResult attempt2 = failingEngine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(0, httpHitCounter.get(), "A35/A38 failed: recovery must not re-download staged files");
        assertEquals(SyncResult.Status.CIRCUIT_BROKEN, attempt2.status());
        assertTrue(attempt2.restartDecision().circuitBroken());
        assertEquals(2, attempt2.restartDecision().attempts());

        // Without manual retry, subsequent launch stays CIRCUIT_BROKEN (FR-5.10)
        SyncEngine healthyEngine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );
        SyncResult stillBroken = healthyEngine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.CIRCUIT_BROKEN, stillBroken.status());

        // Player clicks manual Retry -> reset counter -> resumes pending journal cleanly with 0 HTTP hits (A38)!
        RestartLoopGuard.resetOnManualRetry(instanceRoot);
        httpHitCounter.set(0);
        SyncResult recovered = healthyEngine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, recovered.status());
        assertTrue(recovered.recoveredFromPendingJournal());
        assertEquals(0, httpHitCounter.get(), "Recovery must reuse existing staged files without re-downloading");
        assertFalse(JournalStore.exists(instanceRoot), "Journal must be deleted after full commit");
        assertEquals("5.4.0", StateStore.load(instanceRoot).state().installedVersion());
        assertArrayEquals(f1, Files.readAllBytes(instanceRoot.resolve("mods/one.jar")));
        assertArrayEquals(f2, Files.readAllBytes(instanceRoot.resolve("mods/two.jar")));
        assertArrayEquals(f3, Files.readAllBytes(instanceRoot.resolve("mods/three.jar")));
    }

    @Test
    void d11_andA37_extractsVerifiedZipGunpackAndEnforcesManifestMaxFileBytes(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        UpdaterConfig config = createConfig(tempDir);

        byte[] gunJson = "{\"id\":\"tacz:ak47\"}".getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream zipOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(zipOut)) {
            zos.putNextEntry(new ZipEntry("default_pack/guns/ak47.json"));
            zos.write(gunJson);
            zos.closeEntry();
        }
        byte[] zipBytes = zipOut.toByteArray();
        serveFile("tacz/gunpack.zip", zipBytes);

        String indexToml = """
                hash-format = "sha256"
                [[files]]
                file = "tacz/gunpack.zip"
                hash = "%s"
                extract = true
                """.formatted(HashUtil.sha256Hex(zipBytes));

        SyncEngine engine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );

        // Tight max_file_bytes smaller than zipBytes -> rejected before commit (A37 via release.json)
        VerifiedSignatureChain tooTightChain = buildChain(config, "1.0.0", indexToml, OptionalLong.of(16L));
        DownloadException sizeEx = assertThrows(DownloadException.class, () ->
                engine.sync(instanceRoot, config, tooTightChain, SyncEngine.SyncOptions.normal(), null)
        );
        assertEquals(DownloadFailureReason.SIZE_LIMIT_EXCEEDED, sizeEx.reason());
        assertFalse(JournalStore.exists(instanceRoot));

        // Normal limit -> zip verified, extracted safely, committed, and tracked in state
        VerifiedSignatureChain normalChain = buildChain(config, "1.0.0", indexToml, OptionalLong.of(1024 * 1024L));
        SyncResult ok = engine.sync(instanceRoot, config, normalChain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, ok.status());
        assertArrayEquals(gunJson, Files.readAllBytes(instanceRoot.resolve("tacz/default_pack/guns/ak47.json")));
        assertTrue(StateStore.load(instanceRoot).state().managedFiles().containsKey("tacz/default_pack/guns/ak47.json"));
    }

    private void serveFile(String relativePath, byte[] data) {
        filesOnServer.put(PackUrlEncoder.encodeRelativePath(relativePath), data);
    }

    private URI packUri(String encodedRelativePath) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/pack/" + encodedRelativePath);
    }

    private UpdaterConfig createConfig(Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey key = TestKeyFixtures.generateIn(tempDir, "test-key-1");
        TrustedKey trusted = TrustedKey.fromBase64(key.keyId(), key.publicKeySpkiBase64());
        return new UpdaterConfig(
                1,
                "Test Pack",
                packUri("release.json"),
                List.of(trusted),
                List.of("127.0.0.1"),
                List.of(),
                4,
                false,
                new ThemeConfig("#2E70D8"),
                true,
                "stable",
                VerifyConfig.DISABLED
        );
    }

    private VerifiedSignatureChain buildChain(
            UpdaterConfig config,
            String version,
            String indexTomlText,
            OptionalLong maxFileBytes
    ) {
        byte[] indexBytes = indexTomlText.getBytes(StandardCharsets.UTF_8);
        String indexSha = HashUtil.sha256Hex(indexBytes);
        byte[] packBytes = ("version = \"" + version + "\"\n[index]\nfile = \"index.toml\"\nhash-format = \"sha256\"\nhash = \"" + indexSha + "\"\n")
                .getBytes(StandardCharsets.UTF_8);
        String packSha = HashUtil.sha256Hex(packBytes);

        TrustedKey key = config.trustedKeys().get(0);
        ReleaseManifest manifest = new ReleaseManifest(
                1,
                version,
                "stable",
                OffsetDateTime.parse("2026-11-30T12:00:00+08:00"),
                "2026-11-30T12:00:00+08:00",
                key.keyId(),
                new PackReference(packUri("pack.toml"), packSha),
                Optional.empty(),
                Map.of(),
                maxFileBytes,
                List.of()
        );

        byte[] rawRelease = ("{\"version\":\"" + version + "\"}").getBytes(StandardCharsets.UTF_8);
        String relSha = HashUtil.sha256Hex(rawRelease);
        VerifiedRelease verifiedRelease = new VerifiedRelease(
                manifest,
                rawRelease,
                relSha,
                key,
                SignatureVerificationResult.verified(key, relSha)
        );
        VerifiedPackToml verifiedPack = new VerifiedPackToml(
                new PackTomlIndexInfo("index.toml", "sha256", indexSha, "Test Pack", version, "packwiz:1.1.0", Map.of()),
                packBytes,
                packSha
        );
        VerifiedIndexToml verifiedIndex = new VerifiedIndexToml("index.toml", indexBytes, indexSha);
        return new VerifiedSignatureChain(verifiedRelease, verifiedPack, verifiedIndex);
    }
}
