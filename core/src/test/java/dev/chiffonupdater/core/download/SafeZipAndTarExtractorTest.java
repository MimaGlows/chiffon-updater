package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.ffmpeg.TarGzExtractor;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SafeZipAndTarExtractorTest {
    private final PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
    private final SafeZipExtractor zipExtractor = new SafeZipExtractor(pathPolicy);

    @Test
    void extractsVerifiedZipSafely(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Path stagingFiles = tempDir.resolve("staging");
        Files.createDirectories(instanceRoot);

        Path zipPath = tempDir.resolve("gunpack.zip");
        byte[] contentA = "{\"gun\":\"m4a1\"}".getBytes(StandardCharsets.UTF_8);
        byte[] contentB = "model-data".getBytes(StandardCharsets.UTF_8);
        writeZip(zipPath, List.of(
                new ZipSpec("pack_v1/gun.json", contentA),
                new ZipSpec("pack_v1/models/m4.bin.dat", contentB)
        ));
        String zipHash = HashUtil.sha256Hex(zipPath);

        List<SafeZipExtractor.ExtractedEntry> extracted = zipExtractor.verifyAndExtract(
                zipPath,
                HashAlgorithm.SHA256,
                zipHash,
                instanceRoot,
                stagingFiles,
                "tacz",
                1024 * 1024
        );

        assertEquals(2, extracted.size());
        assertEquals("tacz/pack_v1/gun.json", extracted.get(0).targetRelativePath());
        assertEquals(HashUtil.sha256Hex(contentA), extracted.get(0).sha256());
        assertArrayEquals(contentA, Files.readAllBytes(extracted.get(0).stagedFile()));
    }

    @Test
    void rejectsZipSlipAndExecutableAndZipBomb(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Path stagingFiles = tempDir.resolve("staging");
        Files.createDirectories(instanceRoot);

        // 1. Zip Slip traversal
        Path slipZip = tempDir.resolve("slip.zip");
        writeZip(slipZip, List.of(new ZipSpec("../../evil.txt", "pwn".getBytes(StandardCharsets.UTF_8))));
        String slipHash = HashUtil.sha256Hex(slipZip);
        assertThrows(SecurityPolicyException.class, () -> zipExtractor.verifyAndExtract(
                slipZip, HashAlgorithm.SHA256, slipHash, instanceRoot, stagingFiles, "tacz", 1024 * 1024
        ));

        // 2. Executable inside ZIP
        Path exeZip = tempDir.resolve("exe.zip");
        writeZip(exeZip, List.of(new ZipSpec("payload/dropper.exe", "MZ".getBytes(StandardCharsets.UTF_8))));
        String exeHash = HashUtil.sha256Hex(exeZip);
        assertThrows(SecurityPolicyException.class, () -> zipExtractor.verifyAndExtract(
                exeZip, HashAlgorithm.SHA256, exeHash, instanceRoot, stagingFiles, "tacz", 1024 * 1024
        ));

        // 3. Zip bomb exceeding maxTotalExtractedBytes
        Path bombZip = tempDir.resolve("bomb.zip");
        writeZip(bombZip, List.of(new ZipSpec("big/data.json", new byte[64 * 1024])));
        String bombHash = HashUtil.sha256Hex(bombZip);
        assertThrows(IOException.class, () -> zipExtractor.verifyAndExtract(
                bombZip, HashAlgorithm.SHA256, bombHash, instanceRoot, stagingFiles, "tacz", 4 * 1024
        ));
        assertFalse(Files.exists(stagingFiles.resolve("tacz/big/data.json")));
    }

    @Test
    void p1_4_rejectsSymlinkOrJunctionInsideStagingExtractionDir(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = Files.createDirectories(tempDir.resolve("instance"));
        Path stagingFiles = Files.createDirectories(tempDir.resolve("staging"));
        Path outsideDir = Files.createDirectories(tempDir.resolve("outside"));

        Path taczStagingLink = stagingFiles.resolve("tacz");
        boolean linkCreated = false;
        try {
            Files.createSymbolicLink(taczStagingLink, outsideDir);
            linkCreated = true;
        } catch (UnsupportedOperationException | IOException | SecurityException ignored) {
            if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")) {
                Process p = new ProcessBuilder(
                        "cmd.exe", "/c", "mklink", "/J",
                        taczStagingLink.toAbsolutePath().toString(),
                        outsideDir.toAbsolutePath().toString()
                ).redirectErrorStream(true).start();
                linkCreated = p.waitFor() == 0 && Files.exists(taczStagingLink);
            }
        }
        assertTrue(linkCreated, "Expected to create symlink or Windows NTFS junction for staging extraction test");

        try {
            Path zipPath = tempDir.resolve("gunpack.zip");
            writeZip(zipPath, List.of(new ZipSpec("pack_v1/gun.json", "{\"id\":\"tacz:ak\"}".getBytes(StandardCharsets.UTF_8))));
            String zipHash = HashUtil.sha256Hex(zipPath);

            SecurityPolicyException ex = assertThrows(SecurityPolicyException.class, () -> zipExtractor.verifyAndExtract(
                    zipPath, HashAlgorithm.SHA256, zipHash, instanceRoot, stagingFiles, "tacz", 1024 * 1024
            ));
            assertEquals(SecurityErrorCode.SYMLINK_DETECTED, ex.getErrorCode());
            assertFalse(Files.exists(outsideDir.resolve("pack_v1/gun.json")), "Must never write outside staging root");
        } finally {
            Files.deleteIfExists(taczStagingLink);
        }
    }

    @Test
    void extractsOnlyTargetBinaryFromTgzArchive(@TempDir Path tempDir) throws Exception {
        byte[] fakeBinary = "FAKE-FFMPEG-ELF-BINARY-4.1.0".getBytes(StandardCharsets.UTF_8);
        Path tgz = tempDir.resolve("ffmpeg.tgz");
        writeTgz(tgz, List.of(
                new TarSpec("package/package.json", "{\"name\":\"ffmpeg\"}".getBytes(StandardCharsets.UTF_8)),
                new TarSpec("package/ffmpeg", fakeBinary),
                new TarSpec("package/README.md", "readme".getBytes(StandardCharsets.UTF_8))
        ));

        Path extractedOut = tempDir.resolve("out/ffmpeg");
        TarGzExtractor.ExtractedBinary res = TarGzExtractor.extractSingleEntry(
                tgz, "package/ffmpeg", extractedOut, 1024 * 1024
        );
        assertEquals(fakeBinary.length, res.sizeBytes());
        assertEquals(HashUtil.sha256Hex(fakeBinary), res.sha256());
        assertArrayEquals(fakeBinary, Files.readAllBytes(extractedOut));
        assertFalse(Files.exists(tempDir.resolve("out/package.json")));
    }

    @Test
    void detectsAllFiveSupportedPlatforms() {
        assertEquals(RuntimePlatform.WIN32_X64, PlatformDetector.detect("Windows 11", "amd64"));
        assertFalse(RuntimePlatform.WIN32_X64.isPosix());
        assertEquals(RuntimePlatform.DARWIN_X64, PlatformDetector.detect("Mac OS X", "x86_64"));
        assertTrue(RuntimePlatform.DARWIN_X64.isPosix());
        assertEquals(RuntimePlatform.DARWIN_ARM64, PlatformDetector.detect("Mac OS X", "aarch64"));
        assertEquals(RuntimePlatform.LINUX_X64, PlatformDetector.detect("Linux", "amd64"));
        assertEquals(RuntimePlatform.LINUX_ARM64, PlatformDetector.detect("Linux", "arm64"));
        assertThrows(UnsupportedOperationException.class, () -> PlatformDetector.detect("FreeBSD", "amd64"));
    }

    private record ZipSpec(String name, byte[] data) {
    }

    private record TarSpec(String name, byte[] data) {
    }

    private static void writeZip(Path path, List<ZipSpec> entries) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(path))) {
            for (ZipSpec spec : entries) {
                zos.putNextEntry(new ZipEntry(spec.name()));
                zos.write(spec.data());
                zos.closeEntry();
            }
        }
    }

    public static void writeTgz(Path path, List<TarSpec> entries) throws IOException {
        ByteArrayOutputStream tarBytes = new ByteArrayOutputStream();
        for (TarSpec spec : entries) {
            byte[] header = new byte[512];
            byte[] nameBytes = spec.name().getBytes(StandardCharsets.UTF_8);
            System.arraycopy(nameBytes, 0, header, 0, Math.min(nameBytes.length, 100));
            writeAscii(header, 100, "0000755\0");
            writeAscii(header, 108, "0000000\0");
            writeAscii(header, 116, "0000000\0");
            writeAscii(header, 124, String.format("%011o\0", spec.data().length));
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

            tarBytes.write(header);
            tarBytes.write(spec.data());
            int rem = spec.data().length % 512;
            if (rem != 0) {
                tarBytes.write(new byte[512 - rem]);
            }
        }
        tarBytes.write(new byte[1024]); // EOF two zero blocks

        try (GZIPOutputStream gos = new GZIPOutputStream(Files.newOutputStream(path))) {
            gos.write(tarBytes.toByteArray());
        }
    }

    private static void writeAscii(byte[] dest, int offset, String value) {
        byte[] b = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(b, 0, dest, offset, b.length);
    }
}
