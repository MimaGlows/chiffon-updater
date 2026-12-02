package dev.chiffonupdater.core.tx;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.TestKeyFixtures;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.PackReference;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for production deployment feedback items P0 #1, P0 #2, P1 #3 (REPLACE_DIR), and P2 #5.
 */
class ProductionFeedbackRegressionTest {
    private HttpServer server;
    private Map<String, byte[]> filesOnServer;
    private DownloadEngine downloadEngine;

    @BeforeEach
    void setUp() throws Exception {
        filesOnServer = new ConcurrentHashMap<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/pack/", exchange -> {
            String path = exchange.getRequestURI().getRawPath().substring("/pack/".length());
            byte[] data = filesOnServer.get(path);
            if (data == null) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            exchange.getResponseHeaders().add("Content-Type", "application/octet-stream");
            exchange.sendResponseHeaders(200, data.length);
            exchange.getResponseBody().write(data);
            exchange.close();
        });
        server.start();
        downloadEngine = new DownloadEngine(
                DownloadConfig.defaults(4),
                URI::create
        );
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
    void p0_1_identicalHashFilesInSameDirectoryUseDistinctPartFilesAndAllDownloadCleanly(@TempDir Path tempDir)
            throws Exception {
        byte[] sharedNormalMap = new byte[8580];
        for (int i = 0; i < sharedNormalMap.length; i++) {
            sharedNormalMap[i] = (byte) ((i * 31) & 0xFF);
        }
        String sharedHash = HashUtil.sha256Hex(sharedNormalMap);

        List<String> names = List.of(
                "cs_glock_bunsen_burner_n.png",
                "cs_glock_candy_apple_n.png",
                "cs_glock_high_beam_n.png",
                "cs_glock_moonrise_n.png"
        );

        Path uvDir = tempDir.resolve("tacz/gunpack/textures/gun/uv");
        List<DownloadRequest> requests = new ArrayList<>();
        Set<Path> partPaths = new java.util.HashSet<>();
        for (String name : names) {
            String rel = "tacz/gunpack/textures/gun/uv/" + name;
            serveFile(rel, sharedNormalMap);
            Path dest = uvDir.resolve(name);
            partPaths.add(DownloadEngine.resumablePartPath(dest, sharedHash));
            requests.add(new DownloadRequest(
                    rel,
                    packUri(rel),
                    List.of(),
                    dest,
                    HashAlgorithm.SHA256,
                    sharedHash,
                    1024 * 1024L,
                    rel,
                    sharedNormalMap.length
            ));
        }

        // Every distinct filename MUST get a distinct resumable .part file path
        assertEquals(4, partPaths.size(), "Identical-hash files in same directory must not share a .part file");

        List<DownloadResult> results = downloadEngine.downloadAll(requests, null);
        assertEquals(4, results.size());
        for (String name : names) {
            Path dest = uvDir.resolve(name);
            assertTrue(Files.isRegularFile(dest), "Missing downloaded file: " + name);
            assertArrayEquals(sharedNormalMap, Files.readAllBytes(dest));
        }
    }

    @Test
    void p0_2_rollbackNeverPollutesStagingWhenTargetIsModifiedExternallyMidCommit(@TempDir Path tempDir)
            throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("config/drippyloadingscreen"));
        Files.createDirectories(instanceRoot.resolve("mods"));

        byte[] oldProp = "#Old run\ntimestamp=1000\n".getBytes(StandardCharsets.UTF_8);
        byte[] newProp = "#Pack default\ntimestamp=2000\n".getBytes(StandardCharsets.UTF_8);
        byte[] gameRewrittenProp = "#Game rewrote during commit\ntimestamp=9999\n".getBytes(StandardCharsets.UTF_8);
        byte[] modBytes = "mod-v2".getBytes(StandardCharsets.UTF_8);

        Path liveProp = instanceRoot.resolve("config/drippyloadingscreen/early_window_reference.properties");
        Files.write(liveProp, oldProp);

        String stagingRelDir = ".chiffon-staging/5.3.0";
        String stagedPropRel = stagingRelDir + "/files/config/drippyloadingscreen/early_window_reference.properties";
        String stagedModRel = stagingRelDir + "/files/mods/example.jar";
        Path stagedProp = instanceRoot.resolve(stagedPropRel);
        Path stagedMod = instanceRoot.resolve(stagedModRel);
        Files.createDirectories(stagedProp.getParent());
        Files.createDirectories(stagedMod.getParent());
        Files.write(stagedProp, newProp);
        Files.write(stagedMod, modBytes);

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "5.3.0",
                RuntimePlatform.LINUX_X64.manifestKey(),
                "b".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRelDir,
                List.of(
                        new JournalOperation(JournalOperation.Type.REPLACE,
                                "config/drippyloadingscreen/early_window_reference.properties",
                                stagedPropRel, HashAlgorithm.SHA256, HashUtil.sha256Hex(newProp), newProp.length, null),
                        new JournalOperation(JournalOperation.Type.REPLACE,
                                "mods/example.jar",
                                stagedModRel, HashAlgorithm.SHA256, HashUtil.sha256Hex(modBytes), modBytes.length, null)
                ),
                Map.of(),
                Optional.empty()
        );
        JournalStore.save(instanceRoot, journal);

        // Simulate external process rewriting liveProp after op 0 committed, right before op 1 fails!
        TransactionCommitter committer = new TransactionCommitter(new PathSafetyPolicy(), (idx, op) -> {
            if (idx == 1) {
                Files.write(liveProp, gameRewrittenProp);
                throw new AccessDeniedException(op.targetRelativePath());
            }
        });

        CommitResult failed = committer.commit(instanceRoot, journal, null);
        assertFalse(failed.succeeded());

        // 1. Live target MUST be restored to original oldProp
        assertArrayEquals(oldProp, Files.readAllBytes(liveProp));
        // 2. Staging MUST NOT be polluted with gameRewrittenProp!
        assertFalse(Files.exists(stagedProp), "Rollback must refuse to write dirty target back into staging");
        // 3. Verification immediately detects missing staged file instead of corrupted dirty bytes
        TransactionCommitter.StagingVerificationResult check = new TransactionCommitter().verifyStagingIntegrity(instanceRoot, journal);
        assertFalse(check.valid());
        assertEquals(CommitFailureCategory.STAGING_FILE_MISSING, check.firstFailure().category());
    }

    @Test
    void p0_2_preCommitCheckRejectsMissingStagedFileWithoutTouchingLiveFilesAndSyncSelfHeals(@TempDir Path tempDir)
            throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));
        Path liveA = instanceRoot.resolve("mods/a.jar");
        byte[] oldA = "old-a".getBytes(StandardCharsets.UTF_8);
        byte[] newA = "new-a".getBytes(StandardCharsets.UTF_8);
        byte[] newB = "new-b".getBytes(StandardCharsets.UTF_8);
        Files.write(liveA, oldA);

        serveFile("mods/a.jar", newA);
        serveFile("mods/b.jar", newB);

        String stagingRelDir = ".chiffon-staging/1.0.0";
        String stagedARel = stagingRelDir + "/files/mods/a.jar";
        String stagedBRel = stagingRelDir + "/files/mods/b.jar";
        Files.createDirectories(instanceRoot.resolve(stagedARel).getParent());
        Files.write(instanceRoot.resolve(stagedARel), newA);
        // Deliberately omit stagedBRel to simulate missing staged file

        TransactionJournal brokenJournal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "1.0.0",
                RuntimePlatform.LINUX_X64.manifestKey(),
                "c".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRelDir,
                List.of(
                        new JournalOperation(JournalOperation.Type.REPLACE, "mods/a.jar", stagedARel,
                                HashAlgorithm.SHA256, HashUtil.sha256Hex(newA), newA.length, null),
                        new JournalOperation(JournalOperation.Type.REPLACE, "mods/b.jar", stagedBRel,
                                HashAlgorithm.SHA256, HashUtil.sha256Hex(newB), newB.length, null)
                ),
                Map.of(),
                Optional.empty()
        );
        JournalStore.save(instanceRoot, brokenJournal);

        // Direct committer fails in pre-commit check with 0 committed ops and liveA untouched
        CommitResult res = new TransactionCommitter().commit(instanceRoot, brokenJournal, null);
        assertFalse(res.succeeded());
        assertEquals(0, res.committedOperations());
        assertEquals(CommitFailureCategory.STAGING_FILE_MISSING, res.failure().category());
        assertArrayEquals(oldA, Files.readAllBytes(liveA), "Pre-commit check must fail before mutating live files");

        // SyncEngine detects broken staging on retry, discards stale journal, and cleanly re-stages + commits!
        UpdaterConfig config = createConfig(tempDir);
        String indexToml = """
                hash-format = "sha256"
                [[files]]
                file = "mods/a.jar"
                hash = "%s"
                size = %d
                [[files]]
                file = "mods/b.jar"
                hash = "%s"
                size = %d
                """.formatted(HashUtil.sha256Hex(newA), newA.length, HashUtil.sha256Hex(newB), newB.length);
        VerifiedSignatureChain chain = buildChain(config, "1.0.0", indexToml);

        SyncEngine engine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );
        SyncResult healed = engine.sync(instanceRoot, config, chain, SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, healed.status());
        assertArrayEquals(newA, Files.readAllBytes(liveA));
        assertArrayEquals(newB, Files.readAllBytes(instanceRoot.resolve("mods/b.jar")));
        assertFalse(JournalStore.exists(instanceRoot));
    }

    @Test
    void p1_3_extractDirUsesSingleReplaceDirOpAndPreservesUserFilesOnUpdate(@TempDir Path tempDir)
            throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        UpdaterConfig config = createConfig(tempDir);

        byte[] zipV1 = buildZip(Map.of(
                "pack/gun_a.json", "a-v1".getBytes(StandardCharsets.UTF_8),
                "pack/stale.json", "stale-v1".getBytes(StandardCharsets.UTF_8)
        ));
        serveFile("tacz.zip", zipV1);

        String indexV1 = """
                hash-format = "sha256"
                [[files]]
                file = "tacz.zip"
                hash = "%s"
                extract = true
                extract-dir = "tacz"
                size = %d
                """.formatted(HashUtil.sha256Hex(zipV1), zipV1.length);

        SyncEngine engine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.LINUX_X64
        );

        // Stage first on Windows mode to inspect journal op count -> MUST be 1 single REPLACE_DIR op!
        SyncEngine winEngine = new SyncEngine(
                downloadEngine, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                new TransactionCommitter(), RuntimePlatform.WIN32_X64
        );
        SyncResult stagedV1 = winEngine.sync(instanceRoot, config, buildChain(config, "1.0.0", indexV1),
                SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.PENDING_HELPER_COMMIT, stagedV1.status());

        TransactionJournal j1 = JournalStore.load(instanceRoot).orElseThrow();
        assertEquals(1, j1.operations().size(), "Dedicated extract-dir archive must emit 1 REPLACE_DIR op");
        assertEquals(JournalOperation.Type.REPLACE_DIR, j1.operations().get(0).type());
        assertEquals("tacz", j1.operations().get(0).targetRelativePath());

        // Commit v1
        CommitResult commitV1 = new TransactionCommitter().commitFromJournalFile(instanceRoot, null);
        assertTrue(commitV1.succeeded());
        assertEquals("a-v1", Files.readString(instanceRoot.resolve("tacz/pack/gun_a.json")));
        assertEquals("stale-v1", Files.readString(instanceRoot.resolve("tacz/pack/stale.json")));

        // User adds a custom gunpack file inside tacz/
        Path userCustom = instanceRoot.resolve("tacz/my_custom/skin.png");
        Files.createDirectories(userCustom.getParent());
        Files.writeString(userCustom, "user-custom-content");

        // Update to v2: gun_a updated, stale removed, gun_b added
        byte[] zipV2 = buildZip(Map.of(
                "pack/gun_a.json", "a-v2".getBytes(StandardCharsets.UTF_8),
                "pack/gun_b.json", "b-v2".getBytes(StandardCharsets.UTF_8)
        ));
        serveFile("tacz.zip", zipV2);
        String indexV2 = """
                hash-format = "sha256"
                [[files]]
                file = "tacz.zip"
                hash = "%s"
                extract = true
                extract-dir = "tacz"
                size = %d
                """.formatted(HashUtil.sha256Hex(zipV2), zipV2.length);

        SyncResult resV2 = engine.sync(instanceRoot, config, buildChain(config, "1.1.0", indexV2),
                SyncEngine.SyncOptions.normal(), null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, resV2.status());

        assertEquals("a-v2", Files.readString(instanceRoot.resolve("tacz/pack/gun_a.json")));
        assertEquals("b-v2", Files.readString(instanceRoot.resolve("tacz/pack/gun_b.json")));
        assertFalse(Files.exists(instanceRoot.resolve("tacz/pack/stale.json")), "Unmodified stale extracted file should be cleaned");
        assertTrue(Files.exists(userCustom), "User-added file inside extract-dir must be preserved (FR-9.5)");
        assertEquals("user-custom-content", Files.readString(userCustom));
    }

    @Test
    void p2_5_syncPlannerComputesKnownBytesAndLiveUpdatesUnknownSummary(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);

        List<PackFileSpec> specs = List.of(
                new PackFileSpec("mods/known.jar", URI.create("https://example.com/known.jar"), List.of(),
                        HashAlgorithm.SHA256, "a".repeat(64), false, false, null, 2L * 1024 * 1024, null),
                new PackFileSpec("mods/external.jar", URI.create("https://example.com/ext.jar"), List.of(),
                        HashAlgorithm.SHA256, "b".repeat(64), false, false, null, -1L, null)
        );

        SyncPlanner planner = new SyncPlanner(new PathSafetyPolicy(), new LocalIntegrityChecker());
        SyncPlan plan = planner.plan(
                instanceRoot,
                "5.3.3",
                RuntimePlatform.WIN32_X64,
                "c".repeat(64),
                "key-1",
                specs,
                Optional.empty(),
                new StateLoadResult(LocalState.empty(), StateLoadResult.Status.MISSING, "missing"),
                false
        );

        ChangeSummary summary = plan.summary();
        assertEquals(2L * 1024 * 1024, summary.totalBytes());
        assertEquals(1, summary.unknownSizeCount());
        assertFalse(summary.formatZhCn().contains("大小计算中"));
        assertTrue(summary.formatZhCn().contains("共约 2.00 MB（1 项大小未知）"), summary.formatZhCn());

        // When Content-Length arrives during download, ProgressTracker live-updates ChangeSummary
        ProgressTracker tracker = new ProgressTracker();
        tracker.setChangeSummary(summary);
        tracker.addKnownTotalBytes(1L * 1024 * 1024);

        ChangeSummary live = tracker.snapshot().changeSummary();
        assertEquals(3L * 1024 * 1024, live.totalBytes());
        assertEquals(0, live.unknownSizeCount());
        assertTrue(live.formatZhCn().contains("共 3.00 MB"), live.formatZhCn());
    }

    private void serveFile(String relativePath, byte[] data) {
        filesOnServer.put(PackUrlEncoder.encodeRelativePath(relativePath), data);
    }

    private URI packUri(String relativePath) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/pack/"
                + PackUrlEncoder.encodeRelativePath(relativePath));
    }

    private byte[] buildZip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(e.getKey()));
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
        return out.toByteArray();
    }

    private UpdaterConfig createConfig(Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey key = TestKeyFixtures.generateIn(tempDir, "test-key-1");
        TrustedKey trusted = TrustedKey.fromBase64(key.keyId(), key.publicKeySpkiBase64());
        return new UpdaterConfig(
                1, "Test Pack", packUri("release.json"), List.of(trusted),
                List.of("127.0.0.1"), List.of(), 4, false,
                new ThemeConfig("#2E70D8"), true, "stable", VerifyConfig.DISABLED
        );
    }

    private VerifiedSignatureChain buildChain(UpdaterConfig config, String version, String indexTomlText) {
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
                OffsetDateTime.parse("2026-12-02T00:00:00Z"),
                "2026-12-02T00:00:00Z",
                key.keyId(),
                new PackReference(packUri("pack.toml"), packSha),
                Optional.empty(),
                Map.of(),
                OptionalLong.of(16L * 1024 * 1024),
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
