package dev.chiffonupdater.core.bundle;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure Java 21 {@link ZipFile} bundle verifier and extractor with full defense-in-depth:
 * <ol>
 *   <li>100% whole-archive SHA-256 verification before reading ZIP entries</li>
 *   <li>Cross-platform ZIP Central Directory POSIX symlink ({@code S_IFLNK}) hard rejection</li>
 *   <li>Zip Slip, absolute path, backslash, and drive-letter rejection</li>
 *   <li>Cumulative uncompressed byte cap (default 256 MiB) and entry count cap (default 10,000) against Zip Bombs</li>
 *   <li>100% {@link PathSafetyPolicy#resolveManagedFile(Path, String)} validation (blocks {@code saves/},
 *       {@code options.txt}, executables, reserved device names, and disk symlinks)</li>
 *   <li>Per-file SHA-256 verification against both {@link BundleSpec} and signed index hashes, honoring {@code preserve}</li>
 * </ol>
 */
public final class BundleExtractor {
    public static final long DEFAULT_MAX_UNCOMPRESSED_BYTES = 256L * 1024L * 1024L;
    public static final int DEFAULT_MAX_ENTRIES = 10_000;

    private static final int STREAM_BUFFER_BYTES = 16 * 1024;
    private static final int EOCD_SIGNATURE = 0x06054b50;
    private static final int CEN_SIGNATURE = 0x02014b50;
    private static final int MAX_EOCD_SEARCH = 65_535 + 22;
    private static final long MAX_CENTRAL_DIRECTORY_BYTES = 16L * 1024L * 1024L;
    private static final int UNIX_CREATOR_OS = 3;
    private static final int POSIX_FILE_TYPE_MASK = 0xF000;
    private static final int POSIX_SYMLINK_MODE = 0xA000;

    public record RequestedEntry(
            String targetRelativePath,
            HashAlgorithm expectedHashAlgorithm,
            String expectedHash,
            boolean preserve
    ) {
        public RequestedEntry {
            Objects.requireNonNull(targetRelativePath, "targetRelativePath");
            Objects.requireNonNull(expectedHashAlgorithm, "expectedHashAlgorithm");
            expectedHash = HashUtil.normalizeHex(expectedHashAlgorithm, expectedHash);
        }
    }

    public record ExtractedFile(
            String targetRelativePath,
            Path stagedFile,
            long sizeBytes,
            String sha256,
            HashAlgorithm verifiedAlgorithm,
            String verifiedHash
    ) {
    }

    public record ExtractionResult(
            List<ExtractedFile> extractedFiles,
            List<String> skippedPreservedPaths
    ) {
        public ExtractionResult {
            extractedFiles = List.copyOf(Objects.requireNonNull(extractedFiles, "extractedFiles"));
            skippedPreservedPaths = List.copyOf(Objects.requireNonNull(skippedPreservedPaths, "skippedPreservedPaths"));
        }
    }

    private final PathSafetyPolicy pathPolicy;
    private final long maxUncompressedBytes;
    private final int maxEntries;

    public BundleExtractor(PathSafetyPolicy pathPolicy) {
        this(pathPolicy, DEFAULT_MAX_UNCOMPRESSED_BYTES, DEFAULT_MAX_ENTRIES);
    }

    public BundleExtractor(PathSafetyPolicy pathPolicy, long maxUncompressedBytes, int maxEntries) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        if (maxUncompressedBytes <= 0L) {
            throw new IllegalArgumentException("maxUncompressedBytes must be positive");
        }
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        this.maxUncompressedBytes = maxUncompressedBytes;
        this.maxEntries = maxEntries;
    }

    public long maxUncompressedBytes() {
        return maxUncompressedBytes;
    }

    public int maxEntries() {
        return maxEntries;
    }

    /**
     * Verifies {@code bundleZipFile} against {@code bundleSpec.sha256()}, validates all archive entries
     * for Zip Slip / symlinks / Zip Bomb / {@link PathSafetyPolicy}, and extracts requested files into
     * {@code stagingFilesRoot} while honoring {@code preserve} and verifying per-file hashes.
     */
    public ExtractionResult verifyAndExtractSelected(
            Path bundleZipFile,
            BundleSpec bundleSpec,
            Path instanceRoot,
            Path stagingFilesRoot,
            List<RequestedEntry> requestedEntries
    ) throws IOException {
        Objects.requireNonNull(bundleZipFile, "bundleZipFile");
        Objects.requireNonNull(bundleSpec, "bundleSpec");
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(stagingFilesRoot, "stagingFilesRoot");
        Objects.requireNonNull(requestedEntries, "requestedEntries");

        // 1. Mandatory whole-bundle SHA-256 verification before opening ZIP
        String actualBundleSha = HashUtil.sha256Hex(bundleZipFile);
        if (!HashUtil.constantTimeEqualsHex(bundleSpec.sha256(), actualBundleSha)) {
            throw new IOException("Bundle archive SHA-256 mismatch for '" + bundleSpec.id()
                    + "': expected " + bundleSpec.sha256() + " but got " + actualBundleSha);
        }

        // 2. Reject any POSIX symlink entry recorded in ZIP Central Directory (cross-platform)
        //    and enforce Central Directory byte & entry count budgets BEFORE opening ZipFile.
        Set<String> symlinkEntries = detectCentralDirectorySymlinks(bundleZipFile, maxEntries);
        if (!symlinkEntries.isEmpty()) {
            String first = symlinkEntries.iterator().next();
            throw new SecurityPolicyException(
                    SecurityErrorCode.SYMLINK_DETECTED,
                    first,
                    "Bundle archive '" + bundleSpec.id() + "' contains forbidden symbolic link entry: " + first
            );
        }

        Path normalizedInstance = instanceRoot.toAbsolutePath().normalize();
        Path normalizedStaging = stagingFilesRoot.toAbsolutePath().normalize();
        pathPolicy.verifyDirectoryNotSymlink(normalizedStaging);
        Files.createDirectories(normalizedStaging);

        Map<String, RequestedEntry> requestedByLower = new LinkedHashMap<>();
        Map<String, String> seenRequestedLower = new LinkedHashMap<>();
        List<String> skippedPreserved = new ArrayList<>();
        for (RequestedEntry req : requestedEntries) {
            String nfcReq = Normalizer.normalize(req.targetRelativePath(), Normalizer.Form.NFC);
            String normReq = pathPolicy.validateManifestRelativePath(nfcReq);
            String lowerKey = normReq.toLowerCase(Locale.ROOT);
            String previous = seenRequestedLower.putIfAbsent(lowerKey, normReq);
            if (previous != null) {
                throw new IOException("Conflicting manifest target paths map to the same disk path: '"
                        + previous + "' and '" + normReq + "'");
            }
            Path liveTarget = pathPolicy.resolveManagedFile(normalizedInstance, normReq);
            if (req.preserve() && Files.exists(liveTarget, LinkOption.NOFOLLOW_LINKS)) {
                skippedPreserved.add(normReq);
                continue;
            }
            requestedByLower.put(lowerKey, new RequestedEntry(
                    normReq, req.expectedHashAlgorithm(), req.expectedHash(), req.preserve()
            ));
        }

        Map<String, BundleSpec.Entry> specByLower = bundleSpec.entriesByLowerPath();
        List<ExtractedFile> extracted = new ArrayList<>();
        Set<String> extractedLowerKeys = new LinkedHashSet<>();
        byte[] buffer = new byte[STREAM_BUFFER_BYTES];
        long totalExtractedBytes = 0L;
        int entryCount = 0;
        boolean completed = false;

        try (ZipFile zipFile = new ZipFile(bundleZipFile.toFile(), StandardCharsets.UTF_8)) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                entryCount++;
                if (entryCount > maxEntries) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.PATH_TOO_LONG,
                            entry.getName(),
                            "Bundle archive '" + bundleSpec.id() + "' exceeds maximum entry count of " + maxEntries
                    );
                }

                String rawName = entry.getName();
                validateRawEntryName(rawName);

                boolean isDir = entry.isDirectory() || rawName.endsWith("/");
                String trimmed = isDir ? stripTrailingSlashes(rawName) : rawName;
                if (trimmed.isEmpty()) {
                    continue;
                }
                String nfc = Normalizer.normalize(trimmed, Normalizer.Form.NFC);
                if (isDir) {
                    pathPolicy.validateManifestRelativePath(nfc);
                    continue;
                }

                // Every file entry in the bundle MUST pass PathSafetyPolicy (blocks saves/, options.txt, executables, traversal)
                String normalizedRel = pathPolicy.validateManifestRelativePath(nfc);
                pathPolicy.resolveManagedFile(normalizedInstance, normalizedRel);

                String lowerKey = normalizedRel.toLowerCase(Locale.ROOT);
                RequestedEntry req = requestedByLower.get(lowerKey);
                if (req == null) {
                    // Not requested (either up-to-date or skipped preserve) — still check declared uncompressed size cap
                    long declaredSize = entry.getSize();
                    if (declaredSize > maxUncompressedBytes) {
                        throw new IOException("Bundle entry '" + normalizedRel
                                + "' declares uncompressed size exceeding cap (" + maxUncompressedBytes + " bytes)");
                    }
                    continue;
                }

                BundleSpec.Entry declaredEntry = specByLower.get(lowerKey);
                if (declaredEntry == null) {
                    throw new IOException("Requested entry '" + normalizedRel
                            + "' is not declared in signed BundleSpec '" + bundleSpec.id() + "'");
                }
                if (!extractedLowerKeys.add(lowerKey)) {
                    throw new IOException("Duplicate entry '" + normalizedRel + "' in bundle '" + bundleSpec.id() + "'");
                }

                String canonicalTargetPath = req.targetRelativePath();
                Path stagedTarget = pathPolicy.resolveInsideTrustedDir(normalizedStaging, canonicalTargetPath);
                Path parent = stagedTarget.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }

                MessageDigest sha256 = HashUtil.newDigest(HashAlgorithm.SHA256);
                MessageDigest extraDigest = req.expectedHashAlgorithm() != HashAlgorithm.SHA256
                        ? HashUtil.newDigest(req.expectedHashAlgorithm())
                        : null;
                long fileBytes = 0L;
                boolean fileOk = false;
                try {
                    try (InputStream in = zipFile.getInputStream(entry);
                         OutputStream out = Files.newOutputStream(
                                 stagedTarget,
                                 StandardOpenOption.CREATE,
                                 StandardOpenOption.TRUNCATE_EXISTING,
                                 StandardOpenOption.WRITE
                         )) {
                        int read;
                        while ((read = in.read(buffer)) != -1) {
                            fileBytes += read;
                            totalExtractedBytes += read;
                            if (totalExtractedBytes > maxUncompressedBytes) {
                                throw new IOException("Bundle extraction exceeded max uncompressed cap ("
                                        + maxUncompressedBytes + " bytes) at entry '" + canonicalTargetPath + "'");
                            }
                            sha256.update(buffer, 0, read);
                            if (extraDigest != null) {
                                extraDigest.update(buffer, 0, read);
                            }
                            out.write(buffer, 0, read);
                        }
                        out.flush();
                    }

                    String actualSha256 = HashUtil.formatHex(sha256.digest());
                    if (!HashUtil.constantTimeEqualsHex(declaredEntry.sha256(), actualSha256)) {
                        throw new IOException("Extracted bundle entry '" + canonicalTargetPath
                                + "' SHA-256 mismatch with BundleSpec: expected " + declaredEntry.sha256()
                                + " but got " + actualSha256);
                    }
                    String actualReqHash = extraDigest != null
                            ? HashUtil.formatHex(extraDigest.digest())
                            : actualSha256;
                    if (!HashUtil.constantTimeEqualsHex(req.expectedHash(), actualReqHash)) {
                        throw new IOException("Extracted bundle entry '" + canonicalTargetPath
                                + "' hash mismatch with manifest: expected " + req.expectedHash()
                                + " but got " + actualReqHash);
                    }

                    extracted.add(new ExtractedFile(
                            canonicalTargetPath,
                            stagedTarget,
                            fileBytes,
                            actualSha256,
                            req.expectedHashAlgorithm(),
                            actualReqHash
                    ));
                    fileOk = true;
                } finally {
                    if (!fileOk) {
                        AtomicFileOps.deleteQuietly(stagedTarget);
                    }
                }
            }

            if (extractedLowerKeys.size() != requestedByLower.size()) {
                for (String reqLower : requestedByLower.keySet()) {
                    if (!extractedLowerKeys.contains(reqLower)) {
                        throw new IOException("Bundle '" + bundleSpec.id()
                                + "' is missing required entry '" + requestedByLower.get(reqLower).targetRelativePath() + "'");
                    }
                }
            }

            completed = true;
            return new ExtractionResult(extracted, skippedPreserved);
        } finally {
            if (!completed) {
                for (ExtractedFile f : extracted) {
                    AtomicFileOps.deleteQuietly(f.stagedFile());
                }
            }
        }
    }

    /**
     * Scans the ZIP Central Directory in pure Java to detect POSIX symlink entries ({@code S_IFLNK = 0120000})
     * across all platforms (including Windows, where JDK {@link ZipEntry} does not expose Unix mode bits).
     *
     * <p>Strictly fail-closed: rejects truncated/malformed EOCD or CEN headers, unsupported ZIP64/multi-disk
     * central directories, central directories exceeding byte/entry caps, and bad CEN signatures.
     */
    static Set<String> detectCentralDirectorySymlinks(Path zipPath) throws IOException {
        return detectCentralDirectorySymlinks(zipPath, DEFAULT_MAX_ENTRIES);
    }

    static Set<String> detectCentralDirectorySymlinks(Path zipPath, int maxEntryCount) throws IOException {
        Set<String> symlinks = new LinkedHashSet<>();
        try (FileChannel ch = FileChannel.open(zipPath, StandardOpenOption.READ)) {
            long fileSize = ch.size();
            if (fileSize < 22L) {
                throw new IOException("Invalid bundle ZIP archive: file size " + fileSize
                        + " is smaller than minimum EOCD size (22 bytes)");
            }
            int searchLen = (int) Math.min(fileSize, MAX_EOCD_SEARCH);
            long tailOffset = fileSize - searchLen;
            ByteBuffer tail = readFully(ch, tailOffset, searchLen);
            if (tail.limit() != searchLen) {
                throw new IOException("Short read while scanning ZIP EOCD record");
            }

            int eocdPos = -1;
            for (int i = searchLen - 22; i >= 0; i--) {
                if (tail.getInt(i) == EOCD_SIGNATURE) {
                    int commentLen = Short.toUnsignedInt(tail.getShort(i + 20));
                    if (i + 22 + commentLen == searchLen) {
                        eocdPos = i;
                        break;
                    }
                }
            }
            if (eocdPos < 0) {
                throw new IOException("Invalid bundle ZIP archive: End of Central Directory (EOCD) record not found");
            }

            int diskNumber = Short.toUnsignedInt(tail.getShort(eocdPos + 4));
            int cdDisk = Short.toUnsignedInt(tail.getShort(eocdPos + 6));
            int entriesOnDisk = Short.toUnsignedInt(tail.getShort(eocdPos + 8));
            int totalEntries = Short.toUnsignedInt(tail.getShort(eocdPos + 10));
            long cdSize = Integer.toUnsignedLong(tail.getInt(eocdPos + 12));
            long cdOffset = Integer.toUnsignedLong(tail.getInt(eocdPos + 16));

            if (diskNumber != 0 || cdDisk != 0 || entriesOnDisk != totalEntries) {
                throw new IOException("Unsupported multi-disk or inconsistent ZIP EOCD record");
            }
            if (totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
                throw new IOException("Unsupported ZIP64 or sentinel EOCD values in bundle archive");
            }
            if (totalEntries > maxEntryCount) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.PATH_TOO_LONG,
                        zipPath.getFileName() != null ? zipPath.getFileName().toString() : zipPath.toString(),
                        "Bundle archive declares " + totalEntries + " entries, exceeding maximum entry count of " + maxEntryCount
                );
            }
            long eocdAbsOffset = tailOffset + eocdPos;
            if (cdSize > MAX_CENTRAL_DIRECTORY_BYTES) {
                throw new IOException("Bundle ZIP Central Directory size " + cdSize
                        + " exceeds budget of " + MAX_CENTRAL_DIRECTORY_BYTES + " bytes");
            }
            if (cdOffset > eocdAbsOffset || cdSize > eocdAbsOffset - cdOffset) {
                throw new IOException("Invalid bundle ZIP Central Directory bounds (offset="
                        + cdOffset + ", size=" + cdSize + ", eocd=" + eocdAbsOffset + ")");
            }
            if (totalEntries == 0) {
                if (cdSize != 0L) {
                    throw new IOException("Inconsistent ZIP EOCD: totalEntries=0 but cdSize=" + cdSize);
                }
                return symlinks;
            }
            if (cdSize == 0L) {
                throw new IOException("Inconsistent ZIP EOCD: totalEntries=" + totalEntries + " but cdSize=0");
            }

            ByteBuffer cd = readFully(ch, cdOffset, (int) cdSize);
            if (cd.limit() != (int) cdSize) {
                throw new IOException("Short read while loading ZIP Central Directory");
            }

            int pos = 0;
            int seenEntries = 0;
            while (pos < cd.limit()) {
                if (pos + 46 > cd.limit()) {
                    throw new IOException("Truncated ZIP Central Directory header at offset " + pos);
                }
                if (cd.getInt(pos) != CEN_SIGNATURE) {
                    throw new IOException("Invalid ZIP Central Directory signature at offset " + pos);
                }
                seenEntries++;
                if (seenEntries > maxEntryCount) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.PATH_TOO_LONG,
                            zipPath.getFileName() != null ? zipPath.getFileName().toString() : zipPath.toString(),
                            "Bundle archive exceeds maximum entry count of " + maxEntryCount
                    );
                }
                int versionMadeBy = Short.toUnsignedInt(cd.getShort(pos + 4));
                int creatorOs = (versionMadeBy >>> 8) & 0xFF;
                int nameLen = Short.toUnsignedInt(cd.getShort(pos + 28));
                int extraLen = Short.toUnsignedInt(cd.getShort(pos + 30));
                int commentLen = Short.toUnsignedInt(cd.getShort(pos + 32));
                int externalAttrs = cd.getInt(pos + 38);

                int nextPos = pos + 46 + nameLen + extraLen + commentLen;
                if (nextPos < pos + 46 || nextPos > cd.limit()) {
                    throw new IOException("Truncated ZIP Central Directory record at offset " + pos);
                }

                int unixMode = (externalAttrs >>> 16) & 0xFFFF;
                if (creatorOs == UNIX_CREATOR_OS && (unixMode & POSIX_FILE_TYPE_MASK) == POSIX_SYMLINK_MODE) {
                    byte[] nameBytes = new byte[nameLen];
                    cd.position(pos + 46);
                    cd.get(nameBytes);
                    symlinks.add(new String(nameBytes, StandardCharsets.UTF_8));
                }
                pos = nextPos;
            }
            if (seenEntries != totalEntries) {
                throw new IOException("ZIP Central Directory entry count mismatch: expected "
                        + totalEntries + " but parsed " + seenEntries);
            }
        }
        return symlinks;
    }

    private static ByteBuffer readFully(FileChannel ch, long offset, int length) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN);
        long pos = offset;
        while (buf.hasRemaining()) {
            int n = ch.read(buf, pos);
            if (n < 0) {
                break;
            }
            pos += n;
        }
        buf.flip();
        return buf;
    }

    private static void validateRawEntryName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EMPTY_PATH,
                    rawName,
                    "Bundle ZIP entry name must not be empty"
            );
        }
        if (rawName.startsWith("/") || rawName.startsWith("\\") || rawName.contains("\\")) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    rawName,
                    "Bundle ZIP entry contains forbidden leading slash or backslash: " + rawName
            );
        }
        if (rawName.length() >= 2 && Character.isLetter(rawName.charAt(0)) && rawName.charAt(1) == ':') {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ABSOLUTE_PATH,
                    rawName,
                    "Bundle ZIP entry contains forbidden drive letter: " + rawName
            );
        }
    }

    private static String stripTrailingSlashes(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '/') {
            end--;
        }
        return s.substring(0, end);
    }
}
