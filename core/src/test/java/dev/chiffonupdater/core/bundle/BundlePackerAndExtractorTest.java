package dev.chiffonupdater.core.bundle;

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
import dev.chiffonupdater.core.manifest.PackReference;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.tx.PlannedOperation;
import dev.chiffonupdater.core.tx.SyncEngine;
import dev.chiffonupdater.core.tx.SyncResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 coverage for {@link BundlePacker}, {@link BundleSelectionPlanner},
 * {@link BundleExtractor}, and end-to-end {@link SyncEngine} bundle download + single-file fallback.
 */
class BundlePackerAndExtractorTest {

    @TempDir
    Path tempDir;

    @Test
    void packsDeterministicallySplitsShardsIsolatesOptionalScopesAndExcludesSensitiveAndSavesPaths() throws Exception {
        Path srcDir = tempDir.resolve("src");
        Files.createDirectories(srcDir);

        List<BundlePacker.PackInput> inputs = new ArrayList<>();
        // 4 required config files (each 400 bytes) -> with targetShardBytes=1000, must split into 2 deterministic shards
        for (int i = 3; i >= 0; i--) { // intentionally reversed order to verify lexicographical determinism
            String rel = "config/req_" + i + ".toml";
            byte[] data = ("required-content-" + i + "-" + "x".repeat(380)).getBytes(StandardCharsets.UTF_8);
            inputs.add(packInput(srcDir, rel, data, null, null));
        }
        // 2 files under optionalGroup="shaders"
        inputs.add(packInput(srcDir, "config/shader_a.txt", "shader-a".getBytes(StandardCharsets.UTF_8), "shaders", null));
        inputs.add(packInput(srcDir, "config/shader_b.txt", "shader-b".getBytes(StandardCharsets.UTF_8), "shaders", null));
        // 2 files under optionalItemId="opt-mod-1"
        inputs.add(packInput(srcDir, "config/opt_item_a.txt", "item-a".getBytes(StandardCharsets.UTF_8), null, "opt-mod-1"));
        inputs.add(packInput(srcDir, "config/opt_item_b.txt", "item-b".getBytes(StandardCharsets.UTF_8), null, "opt-mod-1"));
        // 1 oversized file (> maxSingleFileBytes=1024) -> excluded
        inputs.add(packInput(srcDir, "mods/big.jar", new byte[2048], null, null));
        // Forbidden/sensitive/protected paths -> MUST NEVER enter any bundle
        inputs.add(packInput(srcDir, "saves/myworld/level.dat", "save-data".getBytes(StandardCharsets.UTF_8), null, null));
        inputs.add(packInput(srcDir, "options.txt", "fov:0.5".getBytes(StandardCharsets.UTF_8), null, null));
        inputs.add(packInput(srcDir, "config/secret.key", "private-key".getBytes(StandardCharsets.UTF_8), null, null));

        BundlePackConfig cfg = new BundlePackConfig(true, 1024L, 1000L, 2, 100);
        URI baseUri = URI.create("https://pack.example.com/pack/");

        Path out1 = tempDir.resolve("out1");
        Path out2 = tempDir.resolve("out2");
        List<BundleSpec> bundles1 = BundlePacker.pack(inputs, out1, baseUri, cfg, new PathSafetyPolicy());
        List<BundleSpec> bundles2 = BundlePacker.pack(inputs, out2, baseUri, cfg, new PathSafetyPolicy());

        // Bit-for-bit identical output across runs
        assertEquals(bundles1, bundles2);
        // 2 required shards + 1 optionalGroup shard + 1 optionalItemId shard = 4 bundles
        assertEquals(4, bundles1.size());

        List<BundleSpec> requiredBundles = bundles1.stream().filter(b -> !b.isOptionalScoped()).toList();
        assertEquals(2, requiredBundles.size());
        assertEquals(List.of("config/req_0.toml", "config/req_1.toml"),
                requiredBundles.get(0).entries().stream().map(BundleSpec.Entry::path).toList());
        assertEquals(List.of("config/req_2.toml", "config/req_3.toml"),
                requiredBundles.get(1).entries().stream().map(BundleSpec.Entry::path).toList());

        BundleSpec groupBundle = bundles1.stream()
                .filter(b -> "shaders".equals(b.optionalGroup()))
                .findFirst().orElseThrow();
        assertNull(groupBundle.optionalItemId());
        assertEquals(2, groupBundle.entries().size());

        BundleSpec itemBundle = bundles1.stream()
                .filter(b -> "opt-mod-1".equals(b.optionalItemId()))
                .findFirst().orElseThrow();
        assertNull(itemBundle.optionalGroup());
        assertEquals(2, itemBundle.entries().size());

        // Confirm zero forbidden/oversized paths slipped into any bundle and archives exist with content-addressed names
        for (BundleSpec b : bundles1) {
            assertTrue(b.path().startsWith("bundles/bundle-"));
            assertTrue(b.path().endsWith(".zip"));
            assertTrue(Files.isRegularFile(out1.resolve(b.path())));
            for (BundleSpec.Entry e : b.entries()) {
                assertFalse(e.path().startsWith("saves/"));
                assertFalse(e.path().equals("options.txt"));
                assertFalse(e.path().endsWith(".key"));
                assertFalse(e.path().equals("mods/big.jar"));
            }
        }
    }

    @Test
    void selectionPlannerUsesSingleFileForOneMissingAndBundleForMultiple() {
        List<BundleSpec.Entry> entries = List.of(
                new BundleSpec.Entry("config/a.toml", sha("a"), 1024),
                new BundleSpec.Entry("config/b.toml", sha("b"), 1024),
                new BundleSpec.Entry("config/c.toml", sha("c"), 1024)
        );
        BundleSpec bundle = new BundleSpec(
                "bundle-" + "a".repeat(16),
                "bundles/bundle-" + "a".repeat(16) + ".zip",
                URI.create("https://pack.example.com/bundles/bundle-" + "a".repeat(16) + ".zip"),
                "a".repeat(64),
                2000L,
                3072L,
                null,
                null,
                entries
        );

        PlannedOperation opA = addOp("config/a.toml", sha("a"), 1024);
        PlannedOperation opB = addOp("config/b.toml", sha("b"), 1024);

        // 1. Only 1 missing file -> MUST NOT download the bundle; goes direct single-file
        BundleSelectionPlanner.BundleDownloadPlan oneMissing = BundleSelectionPlanner.plan(List.of(opA), List.of(bundle));
        assertFalse(oneMissing.usesAnyBundle());
        assertEquals(1, oneMissing.individualOperations().size());
        assertEquals("config/a.toml", oneMissing.individualOperations().get(0).targetRelativePath());

        // 2. 2 missing files -> downloads the bundle, 0 remaining individual ops
        BundleSelectionPlanner.BundleDownloadPlan twoMissing = BundleSelectionPlanner.plan(List.of(opA, opB), List.of(bundle));
        assertTrue(twoMissing.usesAnyBundle());
        assertEquals(1, twoMissing.selectedBundles().size());
        assertEquals(2, twoMissing.selectedBundles().get(0).matchedOperations().size());
        assertTrue(twoMissing.individualOperations().isEmpty());
    }

    @Test
    void extractorEnforcesSha256PreserveZipSlipSymlinkZipBombAndProtectedPaths() throws Exception {
        PathSafetyPolicy policy = new PathSafetyPolicy();
        BundleExtractor extractor = new BundleExtractor(policy);

        // 1. Happy path + preserve=true does NOT overwrite existing live file
        Path instanceRoot = tempDir.resolve("instance");
        Path stagingRoot = tempDir.resolve("staging");
        Files.createDirectories(instanceRoot.resolve("config"));
        byte[] existingPreserveBytes = "user-custom-setting=true".getBytes(StandardCharsets.UTF_8);
        Files.write(instanceRoot.resolve("config/preserved.toml"), existingPreserveBytes);

        byte[] newFileBytes = "server-default=1".getBytes(StandardCharsets.UTF_8);
        byte[] preservePackBytes = "pack-default=0".getBytes(StandardCharsets.UTF_8);
        Path validZip = tempDir.resolve("valid-bundle.zip");
        writeZip(validZip, Map.of(
                "config/new.toml", newFileBytes,
                "config/preserved.toml", preservePackBytes
        ));
        BundleSpec validSpec = specForZip(validZip, List.of(
                new BundleSpec.Entry("config/new.toml", HashUtil.sha256Hex(newFileBytes), newFileBytes.length),
                new BundleSpec.Entry("config/preserved.toml", HashUtil.sha256Hex(preservePackBytes), preservePackBytes.length)
        ));

        BundleExtractor.ExtractionResult res = extractor.verifyAndExtractSelected(
                validZip,
                validSpec,
                instanceRoot,
                stagingRoot,
                List.of(
                        new BundleExtractor.RequestedEntry("config/new.toml", HashAlgorithm.SHA256, HashUtil.sha256Hex(newFileBytes), false),
                        new BundleExtractor.RequestedEntry("config/preserved.toml", HashAlgorithm.SHA256, HashUtil.sha256Hex(preservePackBytes), true)
                )
        );
        assertEquals(1, res.extractedFiles().size());
        assertEquals("config/new.toml", res.extractedFiles().get(0).targetRelativePath());
        assertArrayEquals(newFileBytes, Files.readAllBytes(res.extractedFiles().get(0).stagedFile()));
        assertEquals(List.of("config/preserved.toml"), res.skippedPreservedPaths());
        assertArrayEquals(existingPreserveBytes, Files.readAllBytes(instanceRoot.resolve("config/preserved.toml")));

        // 2. Whole-bundle SHA-256 mismatch -> IOException before reading ZIP
        BundleSpec wrongWholeSha = new BundleSpec(
                validSpec.id(), validSpec.path(), validSpec.url(), "f".repeat(64),
                validSpec.sizeBytes(), validSpec.uncompressedBytes(), null, null, validSpec.entries()
        );
        assertThrows(IOException.class, () -> extractor.verifyAndExtractSelected(
                validZip, wrongWholeSha, instanceRoot, tempDir.resolve("s-sha"),
                List.of(new BundleExtractor.RequestedEntry("config/new.toml", HashAlgorithm.SHA256, HashUtil.sha256Hex(newFileBytes), false))
        ));

        // 3. Per-file SHA-256 mismatch -> IOException and staged file cleaned up
        Path sInner = tempDir.resolve("s-inner");
        assertThrows(IOException.class, () -> extractor.verifyAndExtractSelected(
                validZip, validSpec, instanceRoot, sInner,
                List.of(new BundleExtractor.RequestedEntry("config/new.toml", HashAlgorithm.SHA256, "0".repeat(64), false))
        ));
        assertFalse(Files.exists(sInner.resolve("config/new.toml")));

        // 4. Zip Slip "../evil.txt" -> SecurityPolicyException
        Path slipZip = tempDir.resolve("slip.zip");
        byte[] evil = "evil".getBytes(StandardCharsets.UTF_8);
        writeZip(slipZip, Map.of("../evil.txt", evil));
        BundleSpec slipSpec = specForZip(slipZip, List.of(
                new BundleSpec.Entry("config/dummy.toml", HashUtil.sha256Hex(evil), evil.length)
        ));
        assertThrows(SecurityPolicyException.class, () -> extractor.verifyAndExtractSelected(
                slipZip, slipSpec, instanceRoot, tempDir.resolve("s-slip"), List.of()
        ));

        // 5. Protected saves/ path inside bundle -> SecurityPolicyException
        Path savesZip = tempDir.resolve("saves-escape.zip");
        writeZip(savesZip, Map.of("saves/world/level.dat", evil));
        BundleSpec savesSpec = specForZip(savesZip, List.of(
                new BundleSpec.Entry("config/dummy.toml", HashUtil.sha256Hex(evil), evil.length)
        ));
        assertThrows(SecurityPolicyException.class, () -> extractor.verifyAndExtractSelected(
                savesZip, savesSpec, instanceRoot, tempDir.resolve("s-saves"), List.of()
        ));

        // 6. POSIX Symlink in ZIP Central Directory -> SecurityPolicyException(SYMLINK_DETECTED)
        Path symlinkZip = tempDir.resolve("symlink-bundle.zip");
        writeZipWithPosixSymlink(symlinkZip, "config/link.toml", "/etc/passwd");
        BundleSpec symlinkSpec = specForZip(symlinkZip, List.of(
                new BundleSpec.Entry("config/link.toml", HashUtil.sha256Hex("/etc/passwd".getBytes(StandardCharsets.UTF_8)), 11)
        ));
        SecurityPolicyException symEx = assertThrows(SecurityPolicyException.class, () -> extractor.verifyAndExtractSelected(
                symlinkZip, symlinkSpec, instanceRoot, tempDir.resolve("s-sym"), List.of()
        ));
        assertEquals(SecurityErrorCode.SYMLINK_DETECTED, symEx.getErrorCode());

        // 7. Zip Bomb uncompressed byte limit -> IOException & cleanup
        Path bombZip = tempDir.resolve("bomb.zip");
        byte[] payload = new byte[4096];
        Arrays.fill(payload, (byte) 'A');
        writeZip(bombZip, Map.of("config/big.toml", payload));
        BundleSpec bombSpec = specForZip(bombZip, List.of(
                new BundleSpec.Entry("config/big.toml", HashUtil.sha256Hex(payload), payload.length)
        ));
        BundleExtractor tightByteExtractor = new BundleExtractor(policy, 1024L, 100);
        Path sBomb = tempDir.resolve("s-bomb");
        assertThrows(IOException.class, () -> tightByteExtractor.verifyAndExtractSelected(
                bombZip, bombSpec, instanceRoot, sBomb,
                List.of(new BundleExtractor.RequestedEntry("config/big.toml", HashAlgorithm.SHA256, HashUtil.sha256Hex(payload), false))
        ));
        assertFalse(Files.exists(sBomb.resolve("config/big.toml")));

        // 8. Zip Bomb max entries limit -> SecurityPolicyException
        Path manyEntriesZip = tempDir.resolve("many.zip");
        Map<String, byte[]> fiveEntries = new LinkedHashMap<>();
        for (int i = 0; i < 5; i++) {
            fiveEntries.put("config/f" + i + ".toml", ("v" + i).getBytes(StandardCharsets.UTF_8));
        }
        writeZip(manyEntriesZip, fiveEntries);
        BundleSpec manySpec = specForZip(manyEntriesZip, List.of(
                new BundleSpec.Entry("config/f0.toml", HashUtil.sha256Hex("v0".getBytes(StandardCharsets.UTF_8)), 2)
        ));
        BundleExtractor tightCountExtractor = new BundleExtractor(policy, 1024 * 1024L, 3);
        assertThrows(SecurityPolicyException.class, () -> tightCountExtractor.verifyAndExtractSelected(
                manyEntriesZip, manySpec, instanceRoot, tempDir.resolve("s-count"), List.of()
        ));
    }

    @Test
    void syncEngineUsesBundleOnHappyPathAndFallsBackToSingleFilesWhenBundleCorrupted() throws Exception {
        Map<String, byte[]> filesOnServer = new ConcurrentHashMap<>();
        List<String> requestedPaths = new CopyOnWriteArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/pack/", ex -> {
            String rel = ex.getRequestURI().getRawPath().substring("/pack/".length());
            requestedPaths.add(rel);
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

        DownloadEngine downloadEngine = new DownloadEngine(
                new DownloadConfig(4, DownloadConfig.DEFAULT_MAX_FILE_BYTES, 1,
                        Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofMillis(10), 2),
                URI::create
        );

        try {
            URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/pack/");
            Path srcDir = tempDir.resolve("sync-src");
            Files.createDirectories(srcDir);

            byte[] c1 = "alpha=1\n".getBytes(StandardCharsets.UTF_8);
            byte[] c2 = "beta=2\n".getBytes(StandardCharsets.UTF_8);
            byte[] c3 = "gamma=3\n".getBytes(StandardCharsets.UTF_8);
            String h1 = HashUtil.sha256Hex(c1);
            String h2 = HashUtil.sha256Hex(c2);
            String h3 = HashUtil.sha256Hex(c3);

            // Serve individual fallback files on server
            filesOnServer.put("config/a.toml", c1);
            filesOnServer.put("config/b.toml", c2);
            filesOnServer.put("config/c.toml", c3);

            // Pack a real bundle containing all 3 config files
            Path bundleOut = tempDir.resolve("sync-bundles");
            List<BundleSpec> packed = BundlePacker.pack(
                    List.of(
                            packInput(srcDir, "config/a.toml", c1, null, null),
                            packInput(srcDir, "config/b.toml", c2, null, null),
                            packInput(srcDir, "config/c.toml", c3, null, null)
                    ),
                    bundleOut,
                    baseUri,
                    BundlePackConfig.defaults(),
                    new PathSafetyPolicy()
            );
            assertEquals(1, packed.size());
            BundleSpec bundle = packed.get(0);
            byte[] goodBundleBytes = Files.readAllBytes(bundleOut.resolve(bundle.path()));
            filesOnServer.put(bundle.path(), goodBundleBytes);

            String indexToml = """
                    hash-format = "sha256"

                    [[files]]
                    file = "config/a.toml"
                    hash = "%s"

                    [[files]]
                    file = "config/b.toml"
                    hash = "%s"

                    [[files]]
                    file = "config/c.toml"
                    hash = "%s"
                    """.formatted(h1, h2, h3);

            UpdaterConfig cfg = createTestConfig(tempDir.resolve("keys"), baseUri);
            VerifiedSignatureChain chain = buildChainWithBundles(cfg, "1.0.0", indexToml, baseUri, packed);
            SyncEngine engine = new SyncEngine(downloadEngine);

            SyncEngine.SyncOptions inProcessOpts = new SyncEngine.SyncOptions(false, false, true);

            // 1. Happy path: downloads ONLY the single bundle ZIP (zero individual /config/*.toml HTTP requests!)
            Path happyInstance = tempDir.resolve("inst-happy");
            Files.createDirectories(happyInstance);
            SyncResult happyRes = engine.sync(happyInstance, cfg, chain, inProcessOpts, null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, happyRes.status());
            assertArrayEquals(c1, Files.readAllBytes(happyInstance.resolve("config/a.toml")));
            assertArrayEquals(c2, Files.readAllBytes(happyInstance.resolve("config/b.toml")));
            assertArrayEquals(c3, Files.readAllBytes(happyInstance.resolve("config/c.toml")));
            assertEquals(1, requestedPaths.size(), "Expected exactly 1 bundle HTTP fetch, got: " + requestedPaths);
            assertEquals(bundle.path(), requestedPaths.get(0));

            // 2. Corrupted bundle on server -> transparently falls back to downloading all 3 individual files!
            requestedPaths.clear();
            filesOnServer.put(bundle.path(), "CORRUPTED-BUNDLE-BYTES".getBytes(StandardCharsets.UTF_8));
            Path fallbackInstance = tempDir.resolve("inst-fallback");
            Files.createDirectories(fallbackInstance);
            SyncResult fallbackRes = engine.sync(fallbackInstance, cfg, chain, inProcessOpts, null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, fallbackRes.status());
            assertArrayEquals(c1, Files.readAllBytes(fallbackInstance.resolve("config/a.toml")));
            assertArrayEquals(c2, Files.readAllBytes(fallbackInstance.resolve("config/b.toml")));
            assertArrayEquals(c3, Files.readAllBytes(fallbackInstance.resolve("config/c.toml")));
            assertTrue(requestedPaths.contains("config/a.toml"));
            assertTrue(requestedPaths.contains("config/b.toml"));
            assertTrue(requestedPaths.contains("config/c.toml"));
        } finally {
            downloadEngine.close();
            server.stop(0);
        }
    }

    private static BundlePacker.PackInput packInput(
            Path srcDir, String rel, byte[] data, String optGroup, String optItemId
    ) throws IOException {
        Path p = srcDir.resolve(rel);
        Files.createDirectories(p.getParent());
        Files.write(p, data);
        return new BundlePacker.PackInput(rel, p, HashUtil.sha256Hex(data), data.length, optGroup, optItemId);
    }

    private static String sha(String text) {
        return HashUtil.sha256Hex(text.getBytes(StandardCharsets.UTF_8));
    }

    private static PlannedOperation addOp(String rel, String sha256, long size) {
        PackFileSpec spec = new PackFileSpec(
                rel,
                URI.create("https://pack.example.com/" + PackUrlEncoder.encodeRelativePath(rel)),
                List.of(),
                HashAlgorithm.SHA256,
                sha256,
                false,
                false,
                null,
                size
        );
        return PlannedOperation.add(spec, "Missing local file");
    }

    private static void writeZip(Path zipFile, Map<String, byte[]> entries) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipFile))) {
            for (Map.Entry<String, byte[]> e : new LinkedHashMap<>(entries).entrySet()) {
                ZipEntry ze = new ZipEntry(e.getKey());
                ze.setTime(0L);
                zos.putNextEntry(ze);
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
    }

    private static BundleSpec specForZip(Path zipFile, List<BundleSpec.Entry> entries) throws IOException {
        String sha = HashUtil.sha256Hex(zipFile);
        long size = Files.size(zipFile);
        long uncomp = entries.stream().mapToLong(BundleSpec.Entry::sizeBytes).sum();
        return new BundleSpec(
                "bundle-" + sha.substring(0, 16),
                "bundles/bundle-" + sha.substring(0, 16) + ".zip",
                URI.create("https://pack.example.com/bundles/bundle-" + sha.substring(0, 16) + ".zip"),
                sha,
                size,
                uncomp,
                null,
                null,
                entries
        );
    }

    /**
     * Builds a minimal valid ZIP archive containing a single UNIX POSIX symlink entry
     * ({@code versionMadeBy = (3 << 8) | 20}, {@code externalFileAttrs = (0120777 << 16)}).
     */
    private static void writeZipWithPosixSymlink(Path zipFile, String entryName, String linkTarget) throws IOException {
        byte[] nameBytes = entryName.getBytes(StandardCharsets.UTF_8);
        byte[] dataBytes = linkTarget.getBytes(StandardCharsets.UTF_8);
        CRC32 crc32 = new CRC32();
        crc32.update(dataBytes);
        int crc = (int) crc32.getValue();

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Local File Header (30 bytes + name + data)
        ByteBuffer lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN);
        lfh.putInt(0x04034b50); // signature
        lfh.putShort((short) 20); // version needed
        lfh.putShort((short) 0); // flags
        lfh.putShort((short) 0); // method = STORED
        lfh.putShort((short) 0); // mod time
        lfh.putShort((short) 0); // mod date
        lfh.putInt(crc);
        lfh.putInt(dataBytes.length);
        lfh.putInt(dataBytes.length);
        lfh.putShort((short) nameBytes.length);
        lfh.putShort((short) 0); // extra len
        out.write(lfh.array());
        out.write(nameBytes);
        out.write(dataBytes);

        int cdOffset = out.size();
        // Central Directory Header (46 bytes + name)
        ByteBuffer cd = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN);
        cd.putInt(0x02014b50); // signature
        cd.putShort((short) ((3 << 8) | 20)); // creator OS = UNIX (3), version 2.0
        cd.putShort((short) 20); // version needed
        cd.putShort((short) 0); // flags
        cd.putShort((short) 0); // method = STORED
        cd.putShort((short) 0); // mod time
        cd.putShort((short) 0); // mod date
        cd.putInt(crc);
        cd.putInt(dataBytes.length);
        cd.putInt(dataBytes.length);
        cd.putShort((short) nameBytes.length);
        cd.putShort((short) 0); // extra len
        cd.putShort((short) 0); // comment len
        cd.putShort((short) 0); // disk start
        cd.putShort((short) 0); // internal attrs
        cd.putInt(0120777 << 16); // external attrs: POSIX S_IFLNK | 0777
        cd.putInt(0); // relative offset of LFH
        out.write(cd.array());
        out.write(nameBytes);

        int cdSize = out.size() - cdOffset;
        // End of Central Directory (22 bytes)
        ByteBuffer eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
        eocd.putInt(0x06054b50);
        eocd.putShort((short) 0);
        eocd.putShort((short) 0);
        eocd.putShort((short) 1);
        eocd.putShort((short) 1);
        eocd.putInt(cdSize);
        eocd.putInt(cdOffset);
        eocd.putShort((short) 0);
        out.write(eocd.array());

        Files.write(zipFile, out.toByteArray());
    }

    private static UpdaterConfig createTestConfig(Path keyDir, URI baseUri) throws IOException {
        Files.createDirectories(keyDir);
        TestKeyFixtures.EphemeralKey key = TestKeyFixtures.generateIn(keyDir, "bundle-test-key");
        TrustedKey trusted = TrustedKey.fromBase64(key.keyId(), key.publicKeySpkiBase64());
        return new UpdaterConfig(
                1,
                "Bundle Test Pack",
                baseUri.resolve("release.json"),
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

    private static VerifiedSignatureChain buildChainWithBundles(
            UpdaterConfig config,
            String version,
            String indexTomlText,
            URI baseUri,
            List<BundleSpec> bundles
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
                OffsetDateTime.parse("2026-12-14T12:00:00+08:00"),
                "2026-12-14T12:00:00+08:00",
                key.keyId(),
                new PackReference(baseUri.resolve("pack.toml"), packSha),
                Optional.empty(),
                Map.of(),
                OptionalLong.empty(),
                List.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.of("bundle-pack"),
                Map.of(),
                List.of(),
                List.of(),
                bundles,
                List.of()
        );
        byte[] rawRelease = ("{\"version\":\"" + version + "\"}").getBytes(StandardCharsets.UTF_8);
        String relSha = HashUtil.sha256Hex(rawRelease);
        return new VerifiedSignatureChain(
                new VerifiedRelease(manifest, rawRelease, relSha, key, SignatureVerificationResult.verified(key, relSha)),
                new VerifiedPackToml(
                        new PackTomlIndexInfo("index.toml", "sha256", indexSha, "Bundle Test Pack", version, "packwiz:1.1.0", Map.of()),
                        packBytes,
                        packSha
                ),
                new VerifiedIndexToml("index.toml", indexBytes, indexSha)
        );
    }

    @Test
    void kubeJsContentAddressedPathAndIndexParserAllowKubeJsAndBlockOutsideJsOrExecutables() {
        PathSafetyPolicy policy = new PathSafetyPolicy();
        String sha = HashUtil.sha256Hex("console.log('hi')".getBytes(StandardCharsets.UTF_8));

        // P0-02: kubejs/**/*.js maps to kubejs/_files/<sha16>/<name> (valid on both v0.2.x and v0.3.x)
        String caKubeJs = dev.chiffonupdater.core.packwiz.PackArtifactPaths.contentAddressedPath(
                "kubejs/client_scripts/script_00.js", sha
        );
        assertTrue(caKubeJs.startsWith("kubejs/_files/"), "Expected kubejs/_files/... but got " + caKubeJs);
        assertEquals(caKubeJs, policy.validateManifestRelativePath(caKubeJs));

        // Defense-in-depth: IndexTomlParser also accepts files/<sha16>/script.js when alias targets kubejs/
        String indexWithFilesKubeJs = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/script_00.js"
                alias = "kubejs/client_scripts/script_00.js"
                hash = "%s"
                """.formatted(sha.substring(0, 16), sha);
        dev.chiffonupdater.core.packwiz.IndexToml parsed = dev.chiffonupdater.core.packwiz.IndexTomlParser.parse(
                indexWithFilesKubeJs.getBytes(StandardCharsets.UTF_8), policy
        );
        assertEquals(1, parsed.files().size());
        assertEquals("kubejs/client_scripts/script_00.js", parsed.files().get(0).effectiveLocalRelativePath());

        // Still strictly rejects .js targeting outside kubejs/ and forbidden executables like .exe
        String badJsOutsideKubeJs = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/evil.js"
                alias = "config/evil.js"
                hash = "%s"
                """.formatted(sha.substring(0, 16), sha);
        assertThrows(dev.chiffonupdater.core.packwiz.PackwizParseException.class, () ->
                dev.chiffonupdater.core.packwiz.IndexTomlParser.parse(
                        badJsOutsideKubeJs.getBytes(StandardCharsets.UTF_8), policy
                ));

        String badExeAliasedToKubeJs = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/dropper.exe"
                alias = "kubejs/dropper.js"
                hash = "%s"
                """.formatted(sha.substring(0, 16), sha);
        assertThrows(dev.chiffonupdater.core.packwiz.PackwizParseException.class, () ->
                dev.chiffonupdater.core.packwiz.IndexTomlParser.parse(
                        badExeAliasedToKubeJs.getBytes(StandardCharsets.UTF_8), policy
                ));
    }

    @Test
    void suspectedCredentialConfigsExcludedFromGenericBundlesWhileBenignModConfigsPass() throws Exception {
        Path srcDir = tempDir.resolve("cred-src");
        Path stagingDir = tempDir.resolve("cred-stage");
        Files.createDirectories(srcDir.resolve("config"));
        Files.createDirectories(stagingDir);

        Path secretByName = srcDir.resolve("config/azure-client-secret.json");
        Path secretByContent = srcDir.resolve("config/oauth-integration.json");
        Path benignSecretRooms = srcDir.resolve("config/secretroomsmod.toml");
        Path normalCfg = srcDir.resolve("config/normal.toml");

        Files.writeString(secretByName, "{\"client_secret\":\"s3cr3t-value\"}", StandardCharsets.UTF_8);
        Files.writeString(secretByContent, "{\"api_key\":\"sk-live-12345\"}", StandardCharsets.UTF_8);
        Files.writeString(benignSecretRooms, "enableGhostBlocks = true\n", StandardCharsets.UTF_8);
        Files.writeString(normalCfg, "enabled = true\n", StandardCharsets.UTF_8);

        assertTrue(dev.chiffonupdater.core.security.SensitiveFilePolicy.checkSuspectedCredentialPath("config/azure-client-secret.json") != null);
        assertTrue(dev.chiffonupdater.core.security.SensitiveFilePolicy.checkSuspectedCredentialPath("config/secretroomsmod.toml") == null);
        assertTrue(dev.chiffonupdater.core.security.SensitiveFilePolicy.checkSuspectedCredentialContent(secretByContent) != null);

        List<BundlePacker.PackInput> inputs = List.of(
                new BundlePacker.PackInput("config/azure-client-secret.json", secretByName,
                        HashUtil.sha256Hex(secretByName), Files.size(secretByName), null, null),
                new BundlePacker.PackInput("config/oauth-integration.json", secretByContent,
                        HashUtil.sha256Hex(secretByContent), Files.size(secretByContent), null, null),
                new BundlePacker.PackInput("config/secretroomsmod.toml", benignSecretRooms,
                        HashUtil.sha256Hex(benignSecretRooms), Files.size(benignSecretRooms), null, null),
                new BundlePacker.PackInput("config/normal.toml", normalCfg,
                        HashUtil.sha256Hex(normalCfg), Files.size(normalCfg), null, null)
        );

        List<BundleSpec> bundles = BundlePacker.pack(
                inputs,
                stagingDir,
                URI.create("https://pack.example.com/pack/"),
                BundlePackConfig.defaults(),
                new PathSafetyPolicy()
        );
        assertEquals(1, bundles.size());
        List<String> bundledPaths = bundles.get(0).entries().stream().map(BundleSpec.Entry::path).toList();
        assertTrue(bundledPaths.contains("config/normal.toml"));
        assertTrue(bundledPaths.contains("config/secretroomsmod.toml"));
        assertFalse(bundledPaths.contains("config/azure-client-secret.json"));
        assertFalse(bundledPaths.contains("config/oauth-integration.json"));
    }
}
