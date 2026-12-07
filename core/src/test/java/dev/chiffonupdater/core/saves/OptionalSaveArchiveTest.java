package dev.chiffonupdater.core.saves;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalArchiveFormat;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.options.OptionalItemInstallStatusChecker;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalState;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link SaveArchiveInspector} and {@link OptionalSaveInstaller} covering:
 * root &amp; single-subdir {@code level.dat} normalization, missing {@code level.dat} rejection,
 * Zip Slip &amp; POSIX symlink rejection, non-destructive conflict suffixing,
 * gameplay-modification resilience, and safe explicit-only deletion.
 */
class OptionalSaveArchiveTest {
    @TempDir
    Path tempDir;

    @Test
    void extractsRootLevelAndSingleSubdirWorldsNormalizedIntoSaves() throws Exception {
        Path instanceRoot = tempDir.resolve("inst");
        Files.createDirectories(instanceRoot);

        // Case 1: root-level level.dat
        Path rootZip = writeZip(tempDir.resolve("skyblock.zip"), Map.of(
                "level.dat", "NBT-ROOT",
                "region/r.0.0.mca", "CHUNK-0"
        ));
        OptionalItemSpec rootItem = buildSaveItem("save-root", "skyblock.zip", "skyblock", rootZip);

        OptionalSaveInstaller installer = new OptionalSaveInstaller();
        OptionalSaveInstaller.InstallResult res1 = installer.installSaveArchive(instanceRoot, rootItem, rootZip);
        assertFalse(res1.alreadyInstalled());
        assertEquals("skyblock", res1.installedFolderName());
        assertTrue(Files.isRegularFile(instanceRoot.resolve("saves/skyblock/level.dat")));
        assertTrue(Files.isRegularFile(instanceRoot.resolve("saves/skyblock/region/r.0.0.mca")));
        assertTrue(ManagedSaveMarker.read(instanceRoot.resolve("saves/skyblock")).isPresent());

        // Case 2: single top-level directory <world>/level.dat
        Path nestedZip = writeZip(tempDir.resolve("wrapped.zip"), Map.of(
                "adventure_map/level.dat", "NBT-ADV",
                "adventure_map/data/scoreboard.dat", "SCORE"
        ));
        OptionalItemSpec nestedItem = buildSaveItem("save-adv", "wrapped.zip", "adventure_map", nestedZip);
        OptionalSaveInstaller.InstallResult res2 = installer.installSaveArchive(instanceRoot, nestedItem, nestedZip);
        assertFalse(res2.alreadyInstalled());
        assertEquals("adventure_map", res2.installedFolderName());
        assertTrue(Files.isRegularFile(instanceRoot.resolve("saves/adventure_map/level.dat")));
        assertTrue(Files.isRegularFile(instanceRoot.resolve("saves/adventure_map/data/scoreboard.dat")));
        assertFalse(Files.exists(instanceRoot.resolve("saves/adventure_map/adventure_map")));
    }

    @Test
    void rejectsMissingLevelDatZipSlipExecutableAndPosixSymlink() throws Exception {
        Path noLevelDat = writeZip(tempDir.resolve("bad-no-level.zip"), Map.of("readme.txt", "hello"));
        assertThrows(SecurityPolicyException.class, () -> SaveArchiveInspector.inspect(noLevelDat, "bad"));

        Path zipSlip = writeZip(tempDir.resolve("bad-slip.zip"), Map.of(
                "level.dat", "NBT",
                "../escape.txt", "EVIL"
        ));
        SecurityPolicyException slipEx = assertThrows(SecurityPolicyException.class,
                () -> SaveArchiveInspector.inspect(zipSlip, "slip"));
        assertEquals(SecurityErrorCode.PATH_TRAVERSAL, slipEx.getErrorCode());

        Path execZip = writeZip(tempDir.resolve("bad-exec.zip"), Map.of(
                "level.dat", "NBT",
                "payload.exe", "MZ"
        ));
        SecurityPolicyException execEx = assertThrows(SecurityPolicyException.class,
                () -> SaveArchiveInspector.inspect(execZip, "exec"));
        assertEquals(SecurityErrorCode.EXECUTABLE_NOT_ALLOWED, execEx.getErrorCode());

        Path symlinkZip = writeZipWithPosixSymlink(tempDir.resolve("bad-symlink.zip"), "link_to_etc");
        SecurityPolicyException symEx = assertThrows(SecurityPolicyException.class,
                () -> SaveArchiveInspector.inspect(symlinkZip, "sym"));
        assertEquals(SecurityErrorCode.SYMLINK_DETECTED, symEx.getErrorCode());
    }

    @Test
    void conflictSuffixProtectsPlayerWorldGameplayEditsDoNotRedownloadAndDeleteRequiresExplicitConfirmation() throws Exception {
        Path instanceRoot = tempDir.resolve("inst-conflict");
        // Pre-existing player world with the same name "my_world"
        Path playerWorld = instanceRoot.resolve("saves/my_world");
        Files.createDirectories(playerWorld);
        Files.writeString(playerWorld.resolve("level.dat"), "PLAYER-ORIGINAL-PROGRESS");

        Path packWorldZip = writeZip(tempDir.resolve("my_world.zip"), Map.of(
                "my_world/level.dat", "PACK-INITIAL-WORLD",
                "my_world/region/r.0.0.mca", "INITIAL-CHUNKS"
        ));
        OptionalItemSpec saveItem = buildSaveItem("save-my-world", "my_world.zip", "my_world", packWorldZip);

        OptionalSaveInstaller installer = new OptionalSaveInstaller();
        OptionalSaveInstaller.InstallResult first = installer.installSaveArchive(instanceRoot, saveItem, packWorldZip);
        assertFalse(first.alreadyInstalled());
        assertEquals("my_world (整合包)", first.installedFolderName());
        // Original player world untouched!
        assertEquals("PLAYER-ORIGINAL-PROGRESS", Files.readString(playerWorld.resolve("level.dat")));

        // Simulate player entering the pack world and modifying level.dat + adding new chunks
        Path managedWorld = instanceRoot.resolve("saves/my_world (整合包)");
        Files.writeString(managedWorld.resolve("level.dat"), "MODIFIED-BY-PLAYER-AFTER-10-HOURS");
        Files.writeString(managedWorld.resolve("region/r.1.0.mca"), "NEW-PLAYER-BUILD");

        // Local installation checker MUST still report INSTALLED
        OptionalItemInstallStatusChecker checker = new OptionalItemInstallStatusChecker(installer);
        OptionalItemInstallStatusChecker.ItemInstallState status = checker.checkAll(
                instanceRoot, List.of(saveItem), LocalState.empty()).get("save-my-world");
        assertTrue(status.isInstalled());
        assertEquals("my_world (整合包)", status.installedSaveFolder());

        // Re-running installer MUST treat it as already installed and NEVER overwrite player edits
        OptionalSaveInstaller.InstallResult second = installer.installSaveArchive(instanceRoot, saveItem, packWorldZip);
        assertTrue(second.alreadyInstalled());
        assertEquals("MODIFIED-BY-PLAYER-AFTER-10-HOURS", Files.readString(managedWorld.resolve("level.dat")));
        assertTrue(Files.exists(managedWorld.resolve("region/r.1.0.mca")));

        // Explicit deletion removes ONLY the managed world, leaving player's original world untouched
        assertTrue(installer.deleteManagedSaveIfConfirmed(instanceRoot, "save-my-world"));
        assertFalse(Files.exists(managedWorld));
        assertTrue(Files.exists(playerWorld.resolve("level.dat")));
        // Attempting to delete a non-managed/non-existent id is a safe no-op
        assertFalse(installer.deleteManagedSaveIfConfirmed(instanceRoot, "unmanaged-world"));
        assertTrue(Files.exists(playerWorld.resolve("level.dat")));
    }

    private static OptionalItemSpec buildSaveItem(String id, String filename, String worldFolder, Path zip) throws IOException {
        String sha256 = HashUtil.sha256Hex(zip);
        long size = Files.size(zip);
        return new OptionalItemSpec(
                id,
                OptionalCategory.SAVES,
                worldFolder,
                filename,
                "saves/" + worldFolder,
                size,
                sha256,
                null,
                false,
                ApplyMode.IMMEDIATE,
                OptionalArchiveFormat.ZIP_DIR,
                null,
                URI.create("https://pack.example.com/files/" + sha256.substring(0, 16) + "/" + filename),
                worldFolder,
                List.of(),
                List.of()
        );
    }

    private static Path writeZip(Path target, Map<String, String> entries) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(target))) {
            for (Map.Entry<String, String> e : entries.entrySet()) {
                ZipEntry ze = new ZipEntry(e.getKey());
                ze.setTime(0L);
                zos.putNextEntry(ze);
                zos.write(e.getValue().getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
        }
        return target;
    }

    /**
     * Synthesizes a minimal valid ZIP file whose Central Directory header encodes Unix creator OS (3)
     * and POSIX symlink mode ({@code 0120777} -> {@code S_IFLNK}) to verify pure-JDK symlink detection.
     */
    private static Path writeZipWithPosixSymlink(Path target, String linkName) throws IOException {
        byte[] nameBytes = linkName.getBytes(StandardCharsets.UTF_8);
        byte[] dataBytes = "/etc/passwd".getBytes(StandardCharsets.UTF_8);
        CRC32 crc = new CRC32();
        crc.update(dataBytes);
        int crcVal = (int) crc.getValue();

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Local File Header (30 + nameLen + dataLen)
        ByteBuffer lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN);
        lfh.putInt(0x04034B50);
        lfh.putShort((short) 20);
        lfh.putShort((short) 0);
        lfh.putShort((short) 0); // STORED
        lfh.putShort((short) 0);
        lfh.putShort((short) 0);
        lfh.putInt(crcVal);
        lfh.putInt(dataBytes.length);
        lfh.putInt(dataBytes.length);
        lfh.putShort((short) nameBytes.length);
        lfh.putShort((short) 0);
        out.write(lfh.array());
        out.write(nameBytes);
        out.write(dataBytes);

        int cdOffset = out.size();
        // Central Directory Header (46 + nameLen) with versionMadeBy = (3 << 8) | 20 and externalAttrs = (0120777 << 16)
        ByteBuffer cdh = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN);
        cdh.putInt(0x02014B50);
        cdh.putShort((short) ((3 << 8) | 20)); // Unix creator OS = 3
        cdh.putShort((short) 20);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putInt(crcVal);
        cdh.putInt(dataBytes.length);
        cdh.putInt(dataBytes.length);
        cdh.putShort((short) nameBytes.length);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putInt(0120777 << 16); // POSIX S_IFLNK (0xA000) | 0777
        cdh.putInt(0);
        out.write(cdh.array());
        out.write(nameBytes);
        int cdSize = out.size() - cdOffset;

        // End of Central Directory (22 bytes)
        ByteBuffer eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
        eocd.putInt(0x06054B50);
        eocd.putShort((short) 0);
        eocd.putShort((short) 0);
        eocd.putShort((short) 1);
        eocd.putShort((short) 1);
        eocd.putInt(cdSize);
        eocd.putInt(cdOffset);
        eocd.putShort((short) 0);
        out.write(eocd.array());

        Files.write(target, out.toByteArray());
        return target;
    }

    @Test
    void p2_01_macOsMetadataBytesCountTowardCumulativeCapInInspectorAndInstaller() throws Exception {
        // level.dat (20 B) + __MACOSX/big (50 B) + extra.dat (60 B) = 130 B > cap 100 B
        Path zip = writeZip(tempDir.resolve("macmeta-bomb.zip"), Map.of(
                "level.dat", "A".repeat(20),
                "__MACOSX/._level.dat", "M".repeat(50),
                "extra.dat", "B".repeat(60)
        ));
        SecurityPolicyException inspEx = assertThrows(SecurityPolicyException.class,
                () -> SaveArchiveInspector.inspect(zip, "macmeta", new PathSafetyPolicy(), 100L, 100));
        assertEquals(SecurityErrorCode.PATH_TOO_LONG, inspEx.getErrorCode());

        // Same archive passes with 200 B cap and reports full 130 B (or at least >= 130 B)
        SaveArchiveInspector.InspectionResult ok = SaveArchiveInspector.inspect(zip, "macmeta", new PathSafetyPolicy(), 200L, 100);
        assertEquals(130L, ok.totalUncompressedBytes());

        // Installer also enforces cumulative cap including skipped metadata entries
        String sha256 = HashUtil.sha256Hex(zip);
        OptionalItemSpec spec = new OptionalItemSpec(
                "save-macmeta", OptionalCategory.SAVES, "Mac Meta Save", "macmeta.zip",
                "saves/macmeta", Files.size(zip), sha256, null, false, ApplyMode.IMMEDIATE,
                OptionalArchiveFormat.ZIP_DIR, null, URI.create("https://pack.example.com/files/macmeta.zip"),
                "macmeta", List.of(), List.of()
        );
        OptionalSaveInstaller installer = new OptionalSaveInstaller(new PathSafetyPolicy(), 100L, 100);
        assertThrows(SecurityPolicyException.class,
                () -> installer.installSaveArchive(tempDir.resolve("inst-macmeta"), spec, zip));
    }

    @Test
    void p2_05_zip64CentralDirectoryIsSupportedAndStillRejectsPosixSymlinks() throws Exception {
        Path validZip64 = writeMinimalZip64(tempDir.resolve("valid-zip64.zip"), "level.dat", false);
        SaveArchiveInspector.InspectionResult res = SaveArchiveInspector.inspect(validZip64, "world64");
        assertEquals("world64", res.suggestedWorldFolderName());
        assertEquals(1, res.fileEntryCount());

        Path symlinkZip64 = writeMinimalZip64(tempDir.resolve("symlink-zip64.zip"), "link_in_zip64", true);
        SecurityPolicyException symEx = assertThrows(SecurityPolicyException.class,
                () -> SaveArchiveInspector.inspect(symlinkZip64, "world64"));
        assertEquals(SecurityErrorCode.SYMLINK_DETECTED, symEx.getErrorCode());
    }

    /**
     * Builds a syntactically valid ZIP64 archive (with standard EOCD sentinel 0xFFFF/0xFFFFFFFF,
     * ZIP64 EOCD Record 0x06064B50, and ZIP64 EOCD Locator 0x07064B50) for testing ZIP64 CD scanning.
     */
    private static Path writeMinimalZip64(Path target, String entryName, boolean asSymlink) throws IOException {
        byte[] nameBytes = entryName.getBytes(StandardCharsets.UTF_8);
        byte[] dataBytes = "ZIP64-WORLD-NBT".getBytes(StandardCharsets.UTF_8);
        CRC32 crc = new CRC32();
        crc.update(dataBytes);
        int crcVal = (int) crc.getValue();

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Local File Header (30 bytes + name + data)
        ByteBuffer lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN);
        lfh.putInt(0x04034B50);
        lfh.putShort((short) 45); // version needed 4.5 (ZIP64)
        lfh.putShort((short) 0);
        lfh.putShort((short) 0); // STORED
        lfh.putShort((short) 0);
        lfh.putShort((short) 0);
        lfh.putInt(crcVal);
        lfh.putInt(dataBytes.length);
        lfh.putInt(dataBytes.length);
        lfh.putShort((short) nameBytes.length);
        lfh.putShort((short) 0);
        out.write(lfh.array());
        out.write(nameBytes);
        out.write(dataBytes);

        long cdOffset = out.size();
        // Central Directory Header (46 bytes + name)
        ByteBuffer cdh = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN);
        cdh.putInt(0x02014B50);
        cdh.putShort((short) ((3 << 8) | 45)); // UNIX creator OS = 3
        cdh.putShort((short) 45);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putInt(crcVal);
        cdh.putInt(dataBytes.length);
        cdh.putInt(dataBytes.length);
        cdh.putShort((short) nameBytes.length);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putShort((short) 0);
        cdh.putInt((asSymlink ? 0120777 : 0100644) << 16);
        cdh.putInt(0);
        out.write(cdh.array());
        out.write(nameBytes);
        long cdSize = out.size() - cdOffset;

        // ZIP64 EOCD Record (56 bytes)
        long zip64EocdOffset = out.size();
        ByteBuffer z64 = ByteBuffer.allocate(56).order(ByteOrder.LITTLE_ENDIAN);
        z64.putInt(0x06064B50);
        z64.putLong(44L); // remaining size
        z64.putShort((short) 45);
        z64.putShort((short) 45);
        z64.putInt(0);
        z64.putInt(0);
        z64.putLong(1L); // entries on disk
        z64.putLong(1L); // total entries
        z64.putLong(cdSize);
        z64.putLong(cdOffset);
        out.write(z64.array());

        // ZIP64 EOCD Locator (20 bytes)
        ByteBuffer loc = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
        loc.putInt(0x07064B50);
        loc.putInt(0);
        loc.putLong(zip64EocdOffset);
        loc.putInt(1);
        out.write(loc.array());

        // Standard EOCD (22 bytes) with ZIP64 sentinels (0xFFFF / 0xFFFFFFFF)
        ByteBuffer eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
        eocd.putInt(0x06054B50);
        eocd.putShort((short) 0);
        eocd.putShort((short) 0);
        eocd.putShort((short) 0xFFFF);
        eocd.putShort((short) 0xFFFF);
        eocd.putInt(0xFFFFFFFF);
        eocd.putInt(0xFFFFFFFF);
        eocd.putShort((short) 0);
        out.write(eocd.array());

        Files.write(target, out.toByteArray());
        return target;
    }
}
