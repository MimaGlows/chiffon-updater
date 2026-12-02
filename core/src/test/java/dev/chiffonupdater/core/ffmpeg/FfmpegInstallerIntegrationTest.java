package dev.chiffonupdater.core.ffmpeg;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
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
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Local {@link HttpServer} integration tests for {@link FfmpegInstaller} covering A16 and A17.
 */
class FfmpegInstallerIntegrationTest {
    private HttpServer server;
    private DownloadEngine downloadEngine;
    private FfmpegInstaller installer;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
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
        installer = new FfmpegInstaller(downloadEngine, new PathSafetyPolicy());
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
    void a16_failsCleanlyOnArchiveOrBinaryHashMismatchAndRecoversOnRetry(@TempDir Path tempDir) throws Exception {
        byte[] goodBinary = "FFMPEG-4.1.0-GOOD-BINARY".getBytes(StandardCharsets.UTF_8);
        byte[] tamperedBinary = "FFMPEG-4.1.0-TAMPERED-BIN".getBytes(StandardCharsets.UTF_8);

        byte[] goodTgz = buildTgz("package/ffmpeg.exe", goodBinary);
        byte[] tamperedArchiveWithBadBinary = buildTgz("package/ffmpeg.exe", tamperedBinary);

        AtomicReference<byte[]> servedPayload = new AtomicReference<>("CORRUPT-ARCHIVE".getBytes(StandardCharsets.UTF_8));
        server.createContext("/ffmpeg/win32-x64-4.1.0.tgz", ex -> {
            byte[] data = servedPayload.get();
            ex.sendResponseHeaders(200, data.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(data);
            }
        });

        URI archiveUrl = serverUri("/ffmpeg/win32-x64-4.1.0.tgz");
        FfmpegArtifact artifact = new FfmpegArtifact(
                "4.1.0",
                archiveUrl,
                HashUtil.sha256Hex(goodTgz),
                "package/ffmpeg.exe",
                HashUtil.sha256Hex(goodBinary)
        );

        // 1. Archive hash mismatch -> fails and leaves zero files behind
        FfmpegInstallException archiveFail = assertThrows(FfmpegInstallException.class, () ->
                installer.installOrUpgrade(tempDir, RuntimePlatform.WIN32_X64, artifact, 1024 * 1024, null)
        );
        assertEquals(FfmpegInstallException.ErrorCode.ARCHIVE_DOWNLOAD_OR_HASH_FAILED, archiveFail.errorCode());
        assertFalse(Files.exists(tempDir.resolve("ffmpeg/bin/ffmpeg.exe")));

        // 2. Archive hash matches tampered archive, but binary_sha256 mismatches -> rejected before landing
        servedPayload.set(tamperedArchiveWithBadBinary);
        FfmpegArtifact mismatchedBinaryArtifact = new FfmpegArtifact(
                "4.1.0",
                archiveUrl,
                HashUtil.sha256Hex(tamperedArchiveWithBadBinary),
                "package/ffmpeg.exe",
                HashUtil.sha256Hex(goodBinary)
        );
        FfmpegInstallException binaryFail = assertThrows(FfmpegInstallException.class, () ->
                installer.installOrUpgrade(tempDir, RuntimePlatform.WIN32_X64, mismatchedBinaryArtifact, 1024 * 1024, null)
        );
        assertEquals(FfmpegInstallException.ErrorCode.BINARY_HASH_MISMATCH, binaryFail.errorCode());
        assertFalse(Files.exists(tempDir.resolve("ffmpeg/bin/ffmpeg.exe")));

        // 3. Server fixed -> retry succeeds
        servedPayload.set(goodTgz);
        FfmpegInstallResult ok = installer.installOrUpgrade(
                tempDir, RuntimePlatform.WIN32_X64, artifact, 1024 * 1024, null
        );
        assertFalse(ok.skippedUpToDate());
        assertArrayEquals(goodBinary, Files.readAllBytes(ok.installedPath()));

        // 4. Subsequent check skips download (FR-6.2)
        FfmpegInstallResult skipped = installer.installOrUpgrade(
                tempDir, RuntimePlatform.WIN32_X64, artifact, 1024 * 1024, null
        );
        assertTrue(skipped.skippedUpToDate());
    }

    @Test
    void a17_upgradesFfmpegAtomicallyAndSupportsZipArchiveAndPosix755(@TempDir Path tempDir) throws Exception {
        RuntimePlatform platform = PlatformDetector.detectCurrent();
        String binInArchive = platform.isWindows() ? "package/ffmpeg.exe" : "package/ffmpeg";

        byte[] v1Bin = "FFMPEG-4.1.0-BINARY".getBytes(StandardCharsets.UTF_8);
        byte[] v2Bin = "FFMPEG-4.1.5-UPGRADED-BINARY".getBytes(StandardCharsets.UTF_8);

        byte[] v1Tgz = buildTgz(binInArchive, v1Bin);
        byte[] v2Zip = buildZip(binInArchive, v2Bin);

        server.createContext("/ffmpeg/v1.tgz", ex -> {
            ex.sendResponseHeaders(200, v1Tgz.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(v1Tgz);
            }
        });
        server.createContext("/ffmpeg/v2.zip", ex -> {
            ex.sendResponseHeaders(200, v2Zip.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(v2Zip);
            }
        });

        FfmpegArtifact v1 = new FfmpegArtifact(
                "4.1.0",
                serverUri("/ffmpeg/v1.tgz"),
                HashUtil.sha256Hex(v1Tgz),
                binInArchive,
                HashUtil.sha256Hex(v1Bin)
        );
        FfmpegArtifact v2 = new FfmpegArtifact(
                "4.1.5",
                serverUri("/ffmpeg/v2.zip"),
                HashUtil.sha256Hex(v2Zip),
                binInArchive,
                HashUtil.sha256Hex(v2Bin)
        );

        FfmpegInstallResult r1 = installer.installOrUpgrade(tempDir, platform, v1, 1024 * 1024, null);
        assertArrayEquals(v1Bin, Files.readAllBytes(r1.installedPath()));

        FfmpegInstallResult r2 = installer.installOrUpgrade(tempDir, platform, v2, 1024 * 1024, null);
        assertFalse(r2.skippedUpToDate());
        assertEquals("4.1.5", r2.version());
        assertArrayEquals(v2Bin, Files.readAllBytes(r2.installedPath()));
        assertEquals(HashUtil.sha256Hex(v2Bin), HashUtil.sha256Hex(r2.installedPath()));

        // Verify POSIX 755 permission on macOS/Linux (FR-6.4)
        if (platform.isPosix() && Files.getFileStore(r2.installedPath()).supportsFileAttributeView("posix")) {
            String perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(r2.installedPath()));
            assertEquals("rwxr-xr-x", perms);
        }
    }

    private URI serverUri(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    private static byte[] buildTgz(String entryPath, byte[] binaryBytes) throws IOException {
        ByteArrayOutputStream tar = new ByteArrayOutputStream();
        writeTarEntry(tar, "package/package.json", "{\"name\":\"ffmpeg\"}".getBytes(StandardCharsets.UTF_8));
        writeTarEntry(tar, entryPath, binaryBytes);
        tar.write(new byte[1024]);

        ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
        try (GZIPOutputStream gos = new GZIPOutputStream(gzOut)) {
            gos.write(tar.toByteArray());
        }
        return gzOut.toByteArray();
    }

    private static byte[] buildZip(String entryPath, byte[] binaryBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            zos.putNextEntry(new ZipEntry("package/README.md"));
            zos.write("ignored".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry(entryPath));
            zos.write(binaryBytes);
            zos.closeEntry();
        }
        return out.toByteArray();
    }

    private static void writeTarEntry(ByteArrayOutputStream tar, String name, byte[] data) throws IOException {
        byte[] header = new byte[512];
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(nameBytes, 0, header, 0, Math.min(nameBytes.length, 100));
        writeAscii(header, 100, "0000755\0");
        writeAscii(header, 108, "0000000\0");
        writeAscii(header, 116, "0000000\0");
        writeAscii(header, 124, String.format("%011o\0", data.length));
        writeAscii(header, 136, "00000000000\0");
        for (int i = 148; i < 156; i++) {
            header[i] = ' ';
        }
        header[156] = '0';
        writeAscii(header, 257, "ustar\0");
        writeAscii(header, 263, "00");
        int checksum = 0;
        for (byte b : header) {
            checksum += (b & 0xFF);
        }
        writeAscii(header, 148, String.format("%06o\0 ", checksum));
        tar.write(header);
        tar.write(data);
        int rem = data.length % 512;
        if (rem != 0) {
            tar.write(new byte[512 - rem]);
        }
    }

    private static void writeAscii(byte[] dest, int offset, String value) {
        byte[] b = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(b, 0, dest, offset, b.length);
    }
}
