package dev.chiffonupdater.core.mcef;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.TestKeyFixtures;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.PackReference;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;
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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end tests for MCEF native runtime hosting across {@link SyncEngine}, {@link McefArchiveExtractor},
 * {@link McefRuntimeInstaller}, and {@link TransactionCommitter}.
 */
class McefRuntimeSyncTest {
    private HttpServer server;
    private Map<String, byte[]> filesOnServer;
    private AtomicInteger downloadHits;
    private DownloadEngine downloadEngine;

    @BeforeEach
    void setUp() throws Exception {
        filesOnServer = new ConcurrentHashMap<>();
        downloadHits = new AtomicInteger();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/pack/", ex -> {
            downloadHits.incrementAndGet();
            String rel = ex.getRequestURI().getRawPath().substring("/pack/".length());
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
                2,
                DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                1,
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
    void enablesOptionalGroupInstallsMcefFromTarGzThenDisablesAndCleansSafely(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("config/mcef"));
        // Seed existing user custom setting in mcef.properties to verify it is preserved across install & uninstall
        Files.writeString(
                instanceRoot.resolve("config/mcef/mcef.properties"),
                "use-cache=false\nuser-agent=CustomUA\ncustom-flag=keepme\n",
                StandardCharsets.UTF_8
        );
        // Seed an unrelated user file outside MCEF managed files to ensure uninstall NEVER deletes external files
        Path externalMod = instanceRoot.resolve("mods/user-extra.jar");
        Files.createDirectories(externalMod.getParent());
        Files.writeString(externalMod, "keep-me-forever", StandardCharsets.UTF_8);

        byte[] d3dBytes = "FAKE-D3DCOMPILER-47-DLL".getBytes(StandardCharsets.UTF_8);
        byte[] libcefBytes = "FAKE-LIBCEF-DLL-PAYLOAD".getBytes(StandardCharsets.UTF_8);
        byte[] extraDat = "FAKE-ICUDTL-DAT".getBytes(StandardCharsets.UTF_8);

        // Build pure-Java .tar.gz with single-folder wrapper prefix windows_amd64/
        Map<String, byte[]> tarEntries = new LinkedHashMap<>();
        tarEntries.put("windows_amd64/d3dcompiler_47.dll", d3dBytes);
        tarEntries.put("windows_amd64/libcef.dll", libcefBytes);
        tarEntries.put("windows_amd64/icudtl.dat", extraDat);
        byte[] tarGzBytes = buildTarGz(tarEntries, null);
        String archiveSha = HashUtil.sha256Hex(tarGzBytes);
        filesOnServer.put("mcef/windows_amd64.tar.gz", tarGzBytes);

        McefRuntimeArtifact artifact = new McefRuntimeArtifact(
                "2.1.6",
                packUri("mcef/windows_amd64.tar.gz"),
                archiveSha,
                OptionalLong.of(tarGzBytes.length),
                OptionalLong.of(d3dBytes.length + libcefBytes.length + extraDat.length),
                "mods/mcef-libraries/windows_amd64",
                Optional.of("mods/mcef-libraries/windows_amd64.tar.gz.sha256"),
                Optional.of("SHA256-VERIFIED-MARKER\n"),
                Map.of(
                        "d3dcompiler_47.dll", HashUtil.sha256Hex(d3dBytes),
                        "libcef.dll", HashUtil.sha256Hex(libcefBytes)
                ),
                Optional.of("web_background"),
                Optional.of(URI.create("https://mirror.example.com/mcef")),
                true
        );

        OptionalGroupSpec webGroup = new OptionalGroupSpec(
                "web_background",
                "Web Background",
                Map.of("zh_cn", "网页背景", "en_us", "Web Background"),
                Map.of(),
                false,
                0,
                0L,
                List.of(),
                List.of(),
                List.of(),
                ApplyMode.RESTART
        );

        UpdaterConfig config = createConfig(tempDir);
        VerifiedSignatureChain chain = buildChain(config, "5.4.0", List.of(webGroup), Map.of("win32-x64", artifact));

        // 1. Enable optional group web_background -> downloads, extracts, verifies required_files, commits
        UserPreferencesStore.save(instanceRoot, UserPreferences.defaults().withOptionalGroupSelections(
                Map.of("web_background", true)
        ));

        SyncEngine engine = new SyncEngine(
                downloadEngine,
                new PathSafetyPolicy(),
                new LocalIntegrityChecker(),
                new TransactionCommitter(),
                RuntimePlatform.WIN32_X64
        );
        SyncEngine.SyncOptions inProcessOpts = new SyncEngine.SyncOptions(false, false, true);

        SyncResult installRes = engine.sync(instanceRoot, config, chain, inProcessOpts, null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, installRes.status());
        assertEquals(ApplyMode.RESTART, installRes.applyMode());
        assertTrue(installRes.requiresRestart());

        assertArrayEquals(d3dBytes, Files.readAllBytes(instanceRoot.resolve("mods/mcef-libraries/windows_amd64/d3dcompiler_47.dll")));
        assertArrayEquals(libcefBytes, Files.readAllBytes(instanceRoot.resolve("mods/mcef-libraries/windows_amd64/libcef.dll")));
        assertEquals("SHA256-VERIFIED-MARKER\n", Files.readString(instanceRoot.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256"), StandardCharsets.UTF_8));

        // Verify config/mcef/mcef.properties updated with skip-download=true while preserving user keys
        var loadedProps = McefPropertiesEditor.readIfExists(instanceRoot.resolve("config/mcef/mcef.properties")).orElseThrow();
        assertTrue(loadedProps.isSkipDownloadTrue());
        assertEquals("https://mirror.example.com/mcef", loadedProps.downloadMirror());
        assertEquals("false", loadedProps.entries().get("use-cache"));
        assertEquals("CustomUA", loadedProps.entries().get("user-agent"));
        assertEquals("keepme", loadedProps.entries().get("custom-flag"));

        // Verify .chiffon-state.json recorded mcef_runtime
        LocalState afterInstall = StateStore.load(instanceRoot).state();
        assertTrue(afterInstall.mcefRuntime().isPresent());
        InstalledMcefRuntimeRecord rec = afterInstall.mcefRuntime().get();
        assertEquals("2.1.6", rec.version());
        assertEquals("web_background", rec.groupId());
        assertEquals(3, rec.managedFiles().size());

        // 2. Re-sync with unchanged state -> UP_TO_DATE, zero new downloads
        int hitsBeforeResync = downloadHits.get();
        SyncResult noOpRes = engine.sync(instanceRoot, config, chain, inProcessOpts, null);
        assertEquals(SyncResult.Status.UP_TO_DATE, noOpRes.status());
        assertEquals(hitsBeforeResync, downloadHits.get());

        // 3. Disable optional group web_background -> transactionally removes ONLY Chiffon-managed files,
        // clears state, resets skip-download=false, leaves external/user files untouched
        Path userAddedInsideMcef = instanceRoot.resolve("mods/mcef-libraries/windows_amd64/user-note.txt");
        Files.writeString(userAddedInsideMcef, "do-not-delete", StandardCharsets.UTF_8);

        UserPreferencesStore.save(instanceRoot, UserPreferences.defaults().withOptionalGroupSelections(
                Map.of("web_background", false)
        ));
        SyncResult removeRes = engine.sync(instanceRoot, config, chain, inProcessOpts, null);
        assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, removeRes.status());
        assertEquals(ApplyMode.RESTART, removeRes.applyMode());

        assertFalse(Files.exists(instanceRoot.resolve("mods/mcef-libraries/windows_amd64/d3dcompiler_47.dll")));
        assertFalse(Files.exists(instanceRoot.resolve("mods/mcef-libraries/windows_amd64/libcef.dll")));
        assertFalse(Files.exists(instanceRoot.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256")));
        assertTrue(Files.exists(externalMod), "External mod file must never be deleted");
        assertTrue(Files.exists(userAddedInsideMcef), "Non-Chiffon user file must never be deleted");

        assertTrue(StateStore.load(instanceRoot).state().mcefRuntime().isEmpty());
        var resetProps = McefPropertiesEditor.readIfExists(instanceRoot.resolve("config/mcef/mcef.properties")).orElseThrow();
        assertFalse(resetProps.isSkipDownloadTrue());
        assertEquals("false", resetProps.entries().get("use-cache"));
        assertEquals("keepme", resetProps.entries().get("custom-flag"));
    }

    @Test
    void rejectsZipSlipTraversalTarSymlinkAndRequiredFileHashMismatchWithZeroTargetPollution(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot);
        McefArchiveExtractor extractor = new McefArchiveExtractor(new PathSafetyPolicy());

        byte[] dllBytes = "GOOD-DLL".getBytes(StandardCharsets.UTF_8);

        // 1. ZIP containing .. traversal
        byte[] evilZip = buildZip(Map.of(
                "d3dcompiler_47.dll", dllBytes,
                "../evil.dll", "PWN".getBytes(StandardCharsets.UTF_8)
        ));
        Path evilZipPath = tempDir.resolve("evil.zip");
        Files.write(evilZipPath, evilZip);
        McefRuntimeArtifact zipArtifact = new McefRuntimeArtifact(
                "2.1.6",
                URI.create("https://cdn.example.com/mcef/evil.zip"),
                HashUtil.sha256Hex(evilZip),
                OptionalLong.of(evilZip.length),
                OptionalLong.empty(),
                "mods/mcef-libraries/windows_amd64",
                Optional.empty(),
                Optional.empty(),
                Map.of("d3dcompiler_47.dll", HashUtil.sha256Hex(dllBytes)),
                Optional.empty(),
                Optional.empty(),
                false
        );
        Path stage1 = tempDir.resolve("stage1");
        assertThrows(SecurityPolicyException.class, () -> extractor.verifyAndExtract(
                evilZipPath, instanceRoot, stage1, zipArtifact, 10 * 1024 * 1024L
        ));
        assertFalse(Files.exists(instanceRoot.resolve("mods/mcef-libraries")));
        assertFalse(Files.exists(stage1));

        // 2. TAR.GZ containing symlink entry
        byte[] symlinkTarGz = buildTarGz(Map.of("d3dcompiler_47.dll", dllBytes), "link.dll");
        Path symlinkTarPath = tempDir.resolve("symlink.tar.gz");
        Files.write(symlinkTarPath, symlinkTarGz);
        McefRuntimeArtifact symlinkArtifact = new McefRuntimeArtifact(
                "2.1.6",
                URI.create("https://cdn.example.com/mcef/symlink.tar.gz"),
                HashUtil.sha256Hex(symlinkTarGz),
                OptionalLong.of(symlinkTarGz.length),
                OptionalLong.empty(),
                "mods/mcef-libraries/windows_amd64",
                Optional.empty(),
                Optional.empty(),
                Map.of("d3dcompiler_47.dll", HashUtil.sha256Hex(dllBytes)),
                Optional.empty(),
                Optional.empty(),
                false
        );
        Path stage2 = tempDir.resolve("stage2");
        assertThrows(SecurityPolicyException.class, () -> extractor.verifyAndExtract(
                symlinkTarPath, instanceRoot, stage2, symlinkArtifact, 10 * 1024 * 1024L
        ));
        assertFalse(Files.exists(stage2));

        // 3. Valid ZIP archive hash, but required_files hash does NOT match extracted file
        byte[] goodZip = buildZip(Map.of("d3dcompiler_47.dll", dllBytes));
        Path goodZipPath = tempDir.resolve("mismatch.zip");
        Files.write(goodZipPath, goodZip);
        McefRuntimeArtifact badHashArtifact = new McefRuntimeArtifact(
                "2.1.6",
                URI.create("https://cdn.example.com/mcef/mismatch.zip"),
                HashUtil.sha256Hex(goodZip),
                OptionalLong.of(goodZip.length),
                OptionalLong.empty(),
                "mods/mcef-libraries/windows_amd64",
                Optional.empty(),
                Optional.empty(),
                Map.of("d3dcompiler_47.dll", "f".repeat(64)),
                Optional.empty(),
                Optional.empty(),
                false
        );
        Path stage3 = tempDir.resolve("stage3");
        IOException mismatchEx = assertThrows(IOException.class, () -> extractor.verifyAndExtract(
                goodZipPath, instanceRoot, stage3, badHashArtifact, 10 * 1024 * 1024L
        ));
        assertTrue(mismatchEx.getMessage().contains("SHA-256 mismatch"));
        assertFalse(Files.exists(stage3));
        assertFalse(Files.exists(instanceRoot.resolve("mods/mcef-libraries")));
    }

    private URI packUri(String rel) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/pack/" + rel);
    }

    private UpdaterConfig createConfig(Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey key = TestKeyFixtures.generateIn(tempDir, "test-mcef-key");
        TrustedKey trusted = TrustedKey.fromBase64(key.keyId(), key.publicKeySpkiBase64());
        return new UpdaterConfig(
                1,
                "MCEF Test Pack",
                packUri("release.json"),
                List.of(trusted),
                List.of("127.0.0.1"),
                List.of(),
                2,
                true,
                new ThemeConfig("#2E70D8"),
                true,
                "stable",
                VerifyConfig.DISABLED
        );
    }

    private VerifiedSignatureChain buildChain(
            UpdaterConfig config,
            String version,
            List<OptionalGroupSpec> optionalGroups,
            Map<String, McefRuntimeArtifact> mcefRuntime
    ) {
        String indexTomlText = "hash-format = \"sha256\"\n";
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
                OffsetDateTime.parse("2026-12-02T20:00:00+08:00"),
                "2026-12-02T20:00:00+08:00",
                key.keyId(),
                new PackReference(packUri("pack.toml"), packSha),
                Optional.empty(),
                Map.of(),
                OptionalLong.empty(),
                optionalGroups,
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                mcefRuntime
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
                new PackTomlIndexInfo("index.toml", "sha256", indexSha, "MCEF Test Pack", version, "packwiz:1.1.0", Map.of()),
                packBytes,
                packSha
        );
        VerifiedIndexToml verifiedIndex = new VerifiedIndexToml("index.toml", indexBytes, indexSha);
        return new VerifiedSignatureChain(verifiedRelease, verifiedPack, verifiedIndex);
    }

    private static byte[] buildZip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(entry.getKey()));
                zos.write(entry.getValue());
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }

    private static byte[] buildTarGz(Map<String, byte[]> regularEntries, String symlinkEntryName) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (GZIPOutputStream gzos = new GZIPOutputStream(baos)) {
            for (Map.Entry<String, byte[]> entry : regularEntries.entrySet()) {
                writeTarHeader(gzos, entry.getKey(), entry.getValue().length, (byte) '0');
                gzos.write(entry.getValue());
                int pad = (512 - (entry.getValue().length % 512)) % 512;
                if (pad > 0) {
                    gzos.write(new byte[pad]);
                }
            }
            if (symlinkEntryName != null) {
                writeTarHeader(gzos, symlinkEntryName, 0, (byte) '2');
            }
            gzos.write(new byte[1024]); // two 512-byte EOF zero blocks
        }
        return baos.toByteArray();
    }

    private static void writeTarHeader(OutputStream out, String name, int size, byte typeFlag) throws IOException {
        byte[] header = new byte[512];
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(nameBytes, 0, header, 0, Math.min(nameBytes.length, 100));
        writeAscii(header, 100, "0000755\0");
        writeAscii(header, 108, "0000000\0");
        writeAscii(header, 116, "0000000\0");
        writeAscii(header, 124, String.format("%011o\0", size));
        writeAscii(header, 136, "00000000000\0");
        for (int i = 148; i < 156; i++) {
            header[i] = ' ';
        }
        header[156] = typeFlag;
        writeAscii(header, 257, "ustar\0");
        writeAscii(header, 263, "00");
        int checksum = 0;
        for (byte b : header) {
            checksum += (b & 0xFF);
        }
        writeAscii(header, 148, String.format("%06o\0 ", checksum));
        out.write(header);
    }

    private static void writeAscii(byte[] dest, int offset, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes, 0, dest, offset, bytes.length);
    }
}
