package dev.chiffonupdater.core.saves;

import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.text.Normalizer;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Pure-JDK security inspector and hierarchy normalizer for client-downloadable Minecraft save ZIP archives.
 *
 * <p>Shared by both {@code :server} (upload pre-validation) and {@code :core}/{@code :neoforge} (client extraction).
 * Enforces:
 * <ul>
 *   <li>ZIP magic validation and Central Directory POSIX symlink ({@code S_IFLNK}) rejection</li>
 *   <li>Strict Zip Slip defense (no {@code ..}, backslashes, absolute/drive paths, illegal Windows chars, or reserved names)</li>
 *   <li>Executable extension rejection inside save archives</li>
 *   <li>Entry count cap and real decompressed byte cap (defeats spoofed Zip Bombs)</li>
 *   <li>Automatic {@code level.dat} layout detection: root-level ({@code level.dat}) or single-folder
 *       ({@code <world>/level.dat}); rejects archives missing {@code level.dat} or nested deeper</li>
 * </ul>
 */
public final class SaveArchiveInspector {
    public static final int DEFAULT_MAX_ENTRIES = 10_000;
    public static final long DEFAULT_MAX_UNCOMPRESSED_BYTES = 2L * 1024L * 1024L * 1024L; // 2 GiB

    private static final int EOCD_SIGNATURE = 0x06054B50;
    private static final int ZIP64_EOCD_LOCATOR_SIGNATURE = 0x07064B50;
    private static final int ZIP64_EOCD_SIGNATURE = 0x06064B50;
    private static final int CEN_SIGNATURE = 0x02014B50;
    private static final int UNIX_CREATOR_OS = 3;
    private static final int POSIX_FILE_TYPE_MASK = 0xF000;
    private static final int POSIX_SYMLINK_MODE = 0xA000; // octal 0120000

    public record InspectionResult(
            String stripPrefix,
            String suggestedWorldFolderName,
            int fileEntryCount,
            long totalUncompressedBytes
    ) {
    }

    private SaveArchiveInspector() {
    }

    public static InspectionResult inspect(Path zipPath, String fallbackNameHint) throws IOException {
        return inspect(
                zipPath,
                fallbackNameHint,
                new PathSafetyPolicy(),
                DEFAULT_MAX_UNCOMPRESSED_BYTES,
                DEFAULT_MAX_ENTRIES
        );
    }

    public static InspectionResult inspect(
            Path zipPath,
            String fallbackNameHint,
            PathSafetyPolicy pathPolicy,
            long maxUncompressedBytes,
            int maxEntries
    ) throws IOException {
        Objects.requireNonNull(zipPath, "zipPath");
        Objects.requireNonNull(pathPolicy, "pathPolicy");
        if (maxUncompressedBytes <= 0L) {
            throw new IllegalArgumentException("maxUncompressedBytes must be positive");
        }
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        if (!Files.isRegularFile(zipPath)) {
            throw new IOException("Save archive does not exist or is not a regular file: " + zipPath);
        }

        verifyZipMagicAndRejectSymlinksInCentralDirectory(zipPath);

        int totalEntries = 0;
        int fileEntries = 0;
        long totalBytes = 0L;
        boolean hasRootLevelDat = false;
        Set<String> topLevelRoots = new LinkedHashSet<>();
        Set<String> singleLevelDatRoots = new LinkedHashSet<>();
        byte[] buffer = new byte[16 * 1024];

        try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(Files.newInputStream(zipPath)))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                totalEntries++;
                if (totalEntries > maxEntries) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.PATH_TOO_LONG,
                            entry.getName(),
                            "Save archive exceeds maximum entry count of " + maxEntries
                    );
                }

                String rawName = entry.getName();
                String normalized = validateAndNormalizeRawEntryName(rawName, entry.isDirectory(), pathPolicy);
                if (normalized.isEmpty()) {
                    zis.closeEntry();
                    continue;
                }

                // Ignore macOS Finder metadata entries safely, while still counting their decompressed bytes
                // against the cumulative maxUncompressedBytes cap to prevent metadata zip-bomb bypass (P2-01).
                if (isMacOsMetadataEntry(normalized)) {
                    totalBytes = drainEntryBounded(zis, buffer, totalBytes, maxUncompressedBytes, rawName);
                    zis.closeEntry();
                    continue;
                }

                int firstSlash = normalized.indexOf('/');
                if (firstSlash < 0) {
                    topLevelRoots.add(normalized);
                    if (!entry.isDirectory() && "level.dat".equalsIgnoreCase(normalized)) {
                        hasRootLevelDat = true;
                    }
                } else {
                    String rootSeg = normalized.substring(0, firstSlash);
                    String tail = normalized.substring(firstSlash + 1);
                    topLevelRoots.add(rootSeg);
                    if (!entry.isDirectory() && "level.dat".equalsIgnoreCase(tail)) {
                        singleLevelDatRoots.add(rootSeg);
                    }
                }

                if (!entry.isDirectory()) {
                    fileEntries++;
                    pathPolicy.enforceNoExecutableExtensionForArchiveEntry(normalized);
                    totalBytes = drainEntryBounded(zis, buffer, totalBytes, maxUncompressedBytes, rawName);
                }
                zis.closeEntry();
            }
        }

        if (fileEntries == 0) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EMPTY_PATH,
                    zipPath.getFileName().toString(),
                    "Save archive is empty and contains no Minecraft world files"
            );
        }

        String stripPrefix;
        String suggestedFolder;
        if (hasRootLevelDat) {
            stripPrefix = "";
            String baseHint = (fallbackNameHint != null && !fallbackNameHint.isBlank())
                    ? fallbackNameHint
                    : zipPath.getFileName().toString();
            suggestedFolder = PathSafetyPolicy.sanitizeWorldFolderName(baseHint);
        } else if (singleLevelDatRoots.size() == 1 && topLevelRoots.size() == 1) {
            String soleRoot = singleLevelDatRoots.iterator().next();
            stripPrefix = soleRoot + "/";
            suggestedFolder = PathSafetyPolicy.sanitizeWorldFolderName(soleRoot);
        } else if (singleLevelDatRoots.size() > 1) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ILLEGAL_PATH_CHAR,
                    zipPath.getFileName().toString(),
                    "Save archive contains multiple worlds; package exactly one Minecraft world per ZIP"
            );
        } else {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ILLEGAL_PATH_CHAR,
                    zipPath.getFileName().toString(),
                    "Save archive is missing level.dat at root or single top-level world folder"
            );
        }

        // Validate normalized world folder name strictly
        suggestedFolder = pathPolicy.validateSingleSaveFolderName(suggestedFolder);
        return new InspectionResult(stripPrefix, suggestedFolder, fileEntries, totalBytes);
    }

    /**
     * Validates a raw ZIP entry name against Zip Slip, backslashes, absolute paths, reserved names,
     * illegal Windows characters, and length caps.
     */
    static String validateAndNormalizeRawEntryName(
            String rawName,
            boolean isDirectory,
            PathSafetyPolicy pathPolicy
    ) {
        if (rawName == null || rawName.isBlank()) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EMPTY_PATH,
                    rawName,
                    "Save archive contains blank entry name"
            );
        }
        if (rawName.startsWith("/") || rawName.startsWith("\\") || rawName.indexOf('\\') >= 0) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    rawName,
                    "Save archive entry uses forbidden absolute path or backslash: " + rawName
            );
        }
        String nfc = Normalizer.normalize(rawName, Normalizer.Form.NFC);
        if (isDirectory) {
            while (nfc.endsWith("/")) {
                nfc = nfc.substring(0, nfc.length() - 1);
            }
            if (nfc.isEmpty()) {
                return "";
            }
        }
        if (nfc.endsWith("/")) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ILLEGAL_PATH_CHAR,
                    rawName,
                    "File entry must not end with '/': " + rawName
            );
        }
        // validateManifestRelativePath checks control chars, drive letters, '.', '..', empty segments,
        // illegal Windows chars, Windows reserved device names, and maxRelativeLength.
        return pathPolicy.validateManifestRelativePath(nfc);
    }

    static boolean isMacOsMetadataEntry(String normalized) {
        String lower = normalized.toLowerCase(Locale.ROOT);
        return lower.equals("__macosx")
                || lower.startsWith("__macosx/")
                || lower.equals(".ds_store")
                || lower.endsWith("/.ds_store");
    }

    private static long drainEntryBounded(
            ZipInputStream zis,
            byte[] buffer,
            long currentTotal,
            long maxUncompressedBytes,
            String entryName
    ) throws IOException {
        long total = currentTotal;
        int read;
        while ((read = zis.read(buffer)) >= 0) {
            total += read;
            if (total > maxUncompressedBytes) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.PATH_TOO_LONG,
                        entryName,
                        "Save archive decompressed size exceeds limit of " + maxUncompressedBytes + " bytes"
                );
            }
        }
        return total;
    }

    /**
     * Pure-JDK ZIP Central Directory scanner that verifies ZIP magic and rejects any entry whose
     * Unix external attributes mark it as a symbolic link ({@code S_IFLNK}, mode {@code 0120000}).
     */
    static void verifyZipMagicAndRejectSymlinksInCentralDirectory(Path zipPath) throws IOException {
        try (FileChannel ch = FileChannel.open(zipPath, StandardOpenOption.READ)) {
            long fileSize = ch.size();
            if (fileSize < 22L) {
                throw new IOException("File is too small to be a valid ZIP archive: " + zipPath.getFileName());
            }

            // Check ZIP magic bytes (PK\x03\x04 or empty archive PK\x05\x06)
            ByteBuffer magic = ByteBuffer.allocate(4);
            readFully(ch, 0L, magic);
            magic.flip();
            int sig = ((magic.get(0) & 0xFF) << 24)
                    | ((magic.get(1) & 0xFF) << 16)
                    | ((magic.get(2) & 0xFF) << 8)
                    | (magic.get(3) & 0xFF);
            if (sig != 0x504B0304 && sig != 0x504B0506) {
                throw new IOException("Invalid ZIP magic bytes in save archive: " + zipPath.getFileName());
            }

            // Locate End of Central Directory (EOCD) within the last min(fileSize, 65557) bytes
            int tailLen = (int) Math.min(fileSize, 65_557L);
            long tailOffset = fileSize - tailLen;
            ByteBuffer tail = ByteBuffer.allocate(tailLen).order(ByteOrder.LITTLE_ENDIAN);
            readFully(ch, tailOffset, tail);

            int eocdPos = -1;
            for (int i = tailLen - 22; i >= 0; i--) {
                if (tail.getInt(i) == EOCD_SIGNATURE) {
                    int commentLen = tail.getShort(i + 20) & 0xFFFF;
                    if (i + 22 + commentLen == tailLen) {
                        eocdPos = i;
                        break;
                    }
                }
            }
            if (eocdPos < 0) {
                throw new IOException("Invalid ZIP archive: End of Central Directory record not found");
            }

            long totalEntries = tail.getShort(eocdPos + 10) & 0xFFFFL;
            long cdSize = tail.getInt(eocdPos + 12) & 0xFFFFFFFFL;
            long cdOffset = tail.getInt(eocdPos + 16) & 0xFFFFFFFFL;

            // P2-05: Support ZIP64 End of Central Directory when any standard EOCD field uses a sentinel value
            if (totalEntries == 0xFFFFL || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
                long eocdFileOffset = tailOffset + eocdPos;
                if (eocdFileOffset < 20L) {
                    throw new IOException("Corrupt ZIP64 archive: missing ZIP64 EOCD locator");
                }
                ByteBuffer locator = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
                readFully(ch, eocdFileOffset - 20L, locator);
                if (locator.getInt(0) != ZIP64_EOCD_LOCATOR_SIGNATURE) {
                    throw new IOException("Corrupt ZIP64 archive: invalid ZIP64 EOCD locator signature");
                }
                long zip64EocdOffset = locator.getLong(8);
                if (zip64EocdOffset < 0L || zip64EocdOffset + 56L > eocdFileOffset - 20L) {
                    throw new IOException("Corrupt ZIP64 archive: ZIP64 EOCD offset out of bounds");
                }
                ByteBuffer z64 = ByteBuffer.allocate(56).order(ByteOrder.LITTLE_ENDIAN);
                readFully(ch, zip64EocdOffset, z64);
                if (z64.getInt(0) != ZIP64_EOCD_SIGNATURE) {
                    throw new IOException("Corrupt ZIP64 archive: invalid ZIP64 EOCD record signature");
                }
                totalEntries = z64.getLong(32);
                cdSize = z64.getLong(40);
                cdOffset = z64.getLong(48);
                if (totalEntries < 0L || cdSize < 0L || cdOffset < 0L) {
                    throw new IOException("Corrupt ZIP64 Central Directory bounds");
                }
            }

            if (cdOffset + cdSize > fileSize) {
                throw new IOException("Corrupt ZIP Central Directory bounds");
            }
            if (cdSize == 0L || totalEntries == 0L) {
                return;
            }
            // Guard against absurdly huge Central Directory allocations (> 32 MiB)
            if (cdSize > 32L * 1024L * 1024L) {
                throw new IOException("ZIP Central Directory exceeds 32 MiB safety cap");
            }

            ByteBuffer cd = ByteBuffer.allocate((int) cdSize).order(ByteOrder.LITTLE_ENDIAN);
            readFully(ch, cdOffset, cd);

            int pos = 0;
            while (pos + 46 <= cd.capacity()) {
                int cenSig = cd.getInt(pos);
                if (cenSig != CEN_SIGNATURE) {
                    throw new IOException("Corrupt ZIP Central Directory entry signature at offset " + pos);
                }
                int versionMadeBy = cd.getShort(pos + 4) & 0xFFFF;
                int creatorOs = (versionMadeBy >>> 8) & 0xFF;
                int nameLen = cd.getShort(pos + 28) & 0xFFFF;
                int extraLen = cd.getShort(pos + 30) & 0xFFFF;
                int commentLen = cd.getShort(pos + 32) & 0xFFFF;
                int externalAttrs = cd.getInt(pos + 38);

                int nextPos = pos + 46 + nameLen + extraLen + commentLen;
                if (nextPos > cd.capacity()) {
                    throw new IOException("Truncated ZIP Central Directory entry");
                }

                byte[] nameBytes = new byte[nameLen];
                cd.position(pos + 46);
                cd.get(nameBytes);
                String entryName = new String(nameBytes, StandardCharsets.UTF_8);

                if (creatorOs == UNIX_CREATOR_OS) {
                    int unixMode = (externalAttrs >>> 16) & 0xFFFF;
                    if ((unixMode & POSIX_FILE_TYPE_MASK) == POSIX_SYMLINK_MODE) {
                        throw new SecurityPolicyException(
                                SecurityErrorCode.SYMLINK_DETECTED,
                                entryName,
                                "Symbolic link entry is forbidden inside save archive: " + entryName
                        );
                    }
                }
                pos = nextPos;
            }
        }
    }

    private static void readFully(FileChannel ch, long position, ByteBuffer dst) throws IOException {
        long pos = position;
        while (dst.hasRemaining()) {
            int n = ch.read(dst, pos);
            if (n < 0) {
                throw new IOException("Unexpected EOF while reading ZIP archive");
            }
            pos += n;
        }
    }
}
