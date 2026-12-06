package dev.chiffonupdater.core.mcef;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.SafeZipExtractor;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.security.McefRuntimeAllowance;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Pure Java 21 security-hardened extractor for MCEF native runtime archives ({@code .zip} and {@code .tar.gz}).
 *
 * <p>Enforces full parity security controls across both formats with zero third-party dependencies:
 * <ul>
 *   <li>Verifies the archive's SHA-256 digest BEFORE opening it</li>
 *   <li>Blocks Zip Slip / traversal ({@code ..}), absolute paths, backslashes, control chars, and Windows reserved names</li>
 *   <li>Strictly rejects symbolic links, hard links, and special device/FIFO entries</li>
 *   <li>Enforces entry-count and cumulative decompressed-byte caps against decompression bombs</li>
 *   <li>Verifies every entry in {@link McefRuntimeArtifact#requiredFiles()} matches its signed SHA-256 digest</li>
 *   <li>Cleans up all partial outputs on any error so zero polluted files survive</li>
 * </ul>
 */
public final class McefArchiveExtractor {
    public static final int DEFAULT_MAX_ENTRIES = SafeZipExtractor.DEFAULT_MAX_ENTRIES;
    public static final long DEFAULT_MAX_EXTRACTED_BYTES = 1024L * 1024L * 1024L; // 1 GiB
    private static final int TAR_BLOCK_SIZE = 512;
    private static final int IO_BUFFER_SIZE = 16 * 1024;
    private static final int MAX_METADATA_BYTES = 1024 * 1024;

    public record ExtractedRuntimeFile(
            String relativeSubpath,
            String targetRelativePath,
            Path stagedFile,
            long sizeBytes,
            String sha256,
            boolean posixExecutable
    ) {
    }

    public record ExtractionResult(
            List<ExtractedRuntimeFile> files,
            long totalExtractedBytes
    ) {
    }

    private final PathSafetyPolicy pathPolicy;
    private final int maxEntries;

    public McefArchiveExtractor(PathSafetyPolicy pathPolicy) {
        this(pathPolicy, DEFAULT_MAX_ENTRIES);
    }

    public McefArchiveExtractor(PathSafetyPolicy pathPolicy, int maxEntries) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        this.maxEntries = maxEntries;
    }

    public ExtractionResult verifyAndExtract(
            Path archiveFile,
            Path instanceRoot,
            Path stagingRuntimeDir,
            McefRuntimeArtifact artifact,
            long maxTotalExtractedBytes
    ) throws IOException {
        Objects.requireNonNull(archiveFile, "archiveFile");
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(stagingRuntimeDir, "stagingRuntimeDir");
        Objects.requireNonNull(artifact, "artifact");
        if (maxTotalExtractedBytes <= 0) {
            throw new IllegalArgumentException("maxTotalExtractedBytes must be positive");
        }

        // 1. Verify archive SHA-256 BEFORE opening the archive
        String actualArchiveHash = HashUtil.hashHex(HashAlgorithm.SHA256, archiveFile);
        if (!HashUtil.constantTimeEqualsHex(actualArchiveHash, artifact.archiveSha256())) {
            throw new IOException("MCEF runtime archive SHA-256 mismatch: expected "
                    + artifact.archiveSha256() + ", got " + actualArchiveHash);
        }

        String normalizedTargetDir = pathPolicy.validateMcefLibraryPath(artifact.targetDir());
        McefRuntimeAllowance allowance = new McefRuntimeAllowance(
                normalizedTargetDir,
                artifact.checksumFile(),
                artifact.archiveSha256(),
                artifact.requiredFiles()
        );

        Path normalizedStagingDir = stagingRuntimeDir.toAbsolutePath().normalize();
        Files.createDirectories(normalizedStagingDir);
        pathPolicy.verifyDirectoryNotSymlink(normalizedStagingDir);

        boolean isZip = isZipArchive(archiveFile, artifact.url().getPath());
        String wrapperCandidate = detectStrippableWrapperPrefix(archiveFile, isZip, normalizedTargetDir, artifact.requiredFiles());

        List<Path> createdFiles = new ArrayList<>();
        boolean success = false;
        try {
            ExtractionResult result = isZip
                    ? extractZip(archiveFile, instanceRoot, normalizedStagingDir, normalizedTargetDir, allowance, wrapperCandidate, maxTotalExtractedBytes, createdFiles)
                    : extractTarGz(archiveFile, instanceRoot, normalizedStagingDir, normalizedTargetDir, allowance, wrapperCandidate, maxTotalExtractedBytes, createdFiles);

            verifyRequiredFiles(result.files(), artifact.requiredFiles());
            success = true;
            return result;
        } finally {
            if (!success) {
                for (int i = createdFiles.size() - 1; i >= 0; i--) {
                    AtomicFileOps.deleteQuietly(createdFiles.get(i));
                }
                AtomicFileOps.deleteRecursivelyQuietly(normalizedStagingDir);
            }
        }
    }

    private ExtractionResult extractZip(
            Path archiveFile,
            Path instanceRoot,
            Path stagingDir,
            String normalizedTargetDir,
            McefRuntimeAllowance allowance,
            String wrapperPrefix,
            long maxTotalExtractedBytes,
            List<Path> createdFiles
    ) throws IOException {
        List<ExtractedRuntimeFile> extracted = new ArrayList<>();
        Set<String> seenFilesLower = new LinkedHashSet<>();
        long totalExtracted = 0L;
        int entryCount = 0;
        byte[] buffer = new byte[IO_BUFFER_SIZE];

        try (InputStream fis = Files.newInputStream(archiveFile);
             BufferedInputStream bis = new BufferedInputStream(fis);
             ZipInputStream zis = new ZipInputStream(bis)) {

            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > maxEntries) {
                    throw new IOException("MCEF ZIP archive exceeds maximum entry limit of " + maxEntries);
                }

                String rawName = entry.getName();
                String normalizedSubpath = normalizeAndValidateEntryName(rawName, entry.isDirectory(), wrapperPrefix);
                if (normalizedSubpath == null) {
                    zis.closeEntry();
                    continue;
                }

                // Reject empty or symlink-like directory/file conflicts and validate target path under allowance
                String targetRel = normalizedTargetDir + "/" + normalizedSubpath;
                if (entry.isDirectory()) {
                    pathPolicy.validateMcefLibraryPath(targetRel);
                    Path dirInStaging = pathPolicy.resolveInsideTrustedDir(stagingDir, normalizedSubpath);
                    Files.createDirectories(dirInStaging);
                    zis.closeEntry();
                    continue;
                }

                pathPolicy.resolveMcefRuntimeFile(instanceRoot, targetRel, allowance);
                String dedupKey = normalizedSubpath.toLowerCase(Locale.ROOT);
                if (!seenFilesLower.add(dedupKey)) {
                    throw new IOException("Duplicate MCEF archive entry: " + normalizedSubpath);
                }

                Path stagedFile = pathPolicy.resolveInsideTrustedDir(stagingDir, normalizedSubpath);
                Path parent = stagedFile.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                createdFiles.add(stagedFile);

                MessageDigest digest = HashUtil.newDigest(HashAlgorithm.SHA256);
                long entryBytes = 0L;
                try (OutputStream out = Files.newOutputStream(
                        stagedFile,
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE
                )) {
                    int read;
                    while ((read = zis.read(buffer)) != -1) {
                        entryBytes += read;
                        totalExtracted += read;
                        if (totalExtracted > maxTotalExtractedBytes) {
                            throw new IOException("MCEF ZIP extraction exceeds maximum total size limit of "
                                    + maxTotalExtractedBytes + " bytes");
                        }
                        digest.update(buffer, 0, read);
                        out.write(buffer, 0, read);
                    }
                    out.flush();
                }

                boolean posixExec = inferPosixExecutableFromName(normalizedSubpath);
                extracted.add(new ExtractedRuntimeFile(
                        normalizedSubpath,
                        targetRel,
                        stagedFile,
                        entryBytes,
                        HashUtil.formatHex(digest.digest()),
                        posixExec
                ));
                zis.closeEntry();
            }
        }

        return new ExtractionResult(extracted, totalExtracted);
    }

    private ExtractionResult extractTarGz(
            Path archiveFile,
            Path instanceRoot,
            Path stagingDir,
            String normalizedTargetDir,
            McefRuntimeAllowance allowance,
            String wrapperPrefix,
            long maxTotalExtractedBytes,
            List<Path> createdFiles
    ) throws IOException {
        List<ExtractedRuntimeFile> extracted = new ArrayList<>();
        Set<String> seenFilesLower = new LinkedHashSet<>();
        long totalProcessedBytes = 0L;
        int entryCount = 0;
        byte[] header = new byte[TAR_BLOCK_SIZE];
        byte[] buffer = new byte[IO_BUFFER_SIZE];

        String globalPaxPath = null;
        Long globalPaxSize = null;
        String pendingPaxPath = null;
        Long pendingPaxSize = null;
        String pendingGnuLongName = null;

        try (InputStream fis = Files.newInputStream(archiveFile);
             BufferedInputStream bis = new BufferedInputStream(fis);
             GZIPInputStream gis = new GZIPInputStream(bis)) {

            while (true) {
                int headerRead = readFullyOrEof(gis, header, TAR_BLOCK_SIZE);
                if (headerRead == 0 || isAllZero(header)) {
                    break;
                }
                if (headerRead < TAR_BLOCK_SIZE) {
                    throw new EOFException("Truncated TAR header in " + archiveFile);
                }

                entryCount++;
                if (entryCount > maxEntries) {
                    throw new IOException("MCEF TAR.GZ archive exceeds maximum entry limit of " + maxEntries);
                }

                byte typeFlag = header[156];
                long entrySize = parseTarSize(header, 124, 12);
                if (typeFlag != 'x' && typeFlag != 'g') {
                    if (pendingPaxSize != null) {
                        entrySize = pendingPaxSize;
                    } else if (globalPaxSize != null) {
                        entrySize = globalPaxSize;
                    }
                }
                if (entrySize < 0) {
                    throw new IOException("Negative TAR entry size in " + archiveFile);
                }

                String entryName = readTarName(header);
                if (pendingGnuLongName != null && typeFlag != 'L') {
                    entryName = pendingGnuLongName;
                }
                if (typeFlag != 'x' && typeFlag != 'g') {
                    if (pendingPaxPath != null) {
                        entryName = pendingPaxPath;
                    } else if (globalPaxPath != null) {
                        entryName = globalPaxPath;
                    }
                }

                if (typeFlag == 'L') {
                    totalProcessedBytes = addCheckedBytes(totalProcessedBytes, entrySize, maxTotalExtractedBytes);
                    byte[] nameBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    pendingGnuLongName = trimNulls(new String(nameBytes, StandardCharsets.UTF_8));
                    continue;
                }
                if (typeFlag == 'x') {
                    totalProcessedBytes = addCheckedBytes(totalProcessedBytes, entrySize, maxTotalExtractedBytes);
                    byte[] paxBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    PaxMeta pax = parsePaxRecords(paxBytes);
                    if (pax.path != null) {
                        pendingPaxPath = pax.path;
                    }
                    if (pax.size != null) {
                        pendingPaxSize = pax.size;
                    }
                    continue;
                }
                if (typeFlag == 'g') {
                    totalProcessedBytes = addCheckedBytes(totalProcessedBytes, entrySize, maxTotalExtractedBytes);
                    byte[] paxBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    PaxMeta pax = parsePaxRecords(paxBytes);
                    if (pax.path != null) {
                        globalPaxPath = pax.path;
                    }
                    if (pax.size != null) {
                        globalPaxSize = pax.size;
                    }
                    continue;
                }

                // Consume per-entry pending metadata
                pendingPaxPath = null;
                pendingPaxSize = null;
                pendingGnuLongName = null;

                // Strictly reject symlinks, hardlinks, device nodes, and FIFOs
                if (typeFlag == '1' || typeFlag == '2') {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.SYMLINK_DETECTED,
                            entryName,
                            "Symlink/hardlink TAR entry is forbidden in MCEF archive: " + entryName
                    );
                }
                if (typeFlag == '3' || typeFlag == '4' || typeFlag == '6') {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.ILLEGAL_PATH_CHAR,
                            entryName,
                            "Special device/FIFO TAR entry is forbidden in MCEF archive: " + entryName
                    );
                }

                boolean isDir = (typeFlag == '5');
                boolean isRegular = (typeFlag == 0 || typeFlag == '0');
                if (!isDir && !isRegular) {
                    // Reject unknown or non-regular entry types instead of silently trusting them
                    throw new IOException("Unsupported TAR entry type '" + (char) typeFlag + "' for entry: " + entryName);
                }

                String normalizedSubpath = normalizeAndValidateEntryName(entryName, isDir, wrapperPrefix);
                if (normalizedSubpath == null) {
                    totalProcessedBytes = addCheckedBytes(totalProcessedBytes, entrySize, maxTotalExtractedBytes);
                    skipExact(gis, entrySize);
                    skipPadding(gis, entrySize);
                    continue;
                }

                String targetRel = normalizedTargetDir + "/" + normalizedSubpath;
                if (isDir) {
                    pathPolicy.validateMcefLibraryPath(targetRel);
                    Path dirInStaging = pathPolicy.resolveInsideTrustedDir(stagingDir, normalizedSubpath);
                    Files.createDirectories(dirInStaging);
                    totalProcessedBytes = addCheckedBytes(totalProcessedBytes, entrySize, maxTotalExtractedBytes);
                    skipExact(gis, entrySize);
                    skipPadding(gis, entrySize);
                    continue;
                }

                pathPolicy.resolveMcefRuntimeFile(instanceRoot, targetRel, allowance);
                String dedupKey = normalizedSubpath.toLowerCase(Locale.ROOT);
                if (!seenFilesLower.add(dedupKey)) {
                    throw new IOException("Duplicate MCEF archive entry: " + normalizedSubpath);
                }

                totalProcessedBytes = addCheckedBytes(totalProcessedBytes, entrySize, maxTotalExtractedBytes);

                Path stagedFile = pathPolicy.resolveInsideTrustedDir(stagingDir, normalizedSubpath);
                Path parent = stagedFile.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                createdFiles.add(stagedFile);

                int tarMode = parseTarMode(header, 100, 8);
                boolean posixExec = ((tarMode & 0111) != 0) || inferPosixExecutableFromName(normalizedSubpath);

                MessageDigest digest = HashUtil.newDigest(HashAlgorithm.SHA256);
                long remaining = entrySize;
                try (OutputStream out = Files.newOutputStream(
                        stagedFile,
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE
                )) {
                    while (remaining > 0) {
                        int toRead = (int) Math.min(buffer.length, remaining);
                        int read = gis.read(buffer, 0, toRead);
                        if (read == -1) {
                            throw new EOFException("Unexpected EOF while extracting TAR entry '" + entryName + "'");
                        }
                        digest.update(buffer, 0, read);
                        out.write(buffer, 0, read);
                        remaining -= read;
                    }
                    out.flush();
                }
                skipPadding(gis, entrySize);

                extracted.add(new ExtractedRuntimeFile(
                        normalizedSubpath,
                        targetRel,
                        stagedFile,
                        entrySize,
                        HashUtil.formatHex(digest.digest()),
                        posixExec
                ));
            }
        }

        return new ExtractionResult(extracted, totalProcessedBytes);
    }

    private void verifyRequiredFiles(
            List<ExtractedRuntimeFile> extracted,
            Map<String, String> requiredFiles
    ) throws IOException {
        Map<String, ExtractedRuntimeFile> bySubpath = new LinkedHashMap<>(extracted.size());
        for (ExtractedRuntimeFile f : extracted) {
            bySubpath.put(f.relativeSubpath(), f);
        }
        for (Map.Entry<String, String> req : requiredFiles.entrySet()) {
            ExtractedRuntimeFile actual = bySubpath.get(req.getKey());
            if (actual == null) {
                throw new IOException("MCEF runtime archive is missing required file '" + req.getKey() + "'");
            }
            if (actual.sizeBytes() <= 0) {
                throw new IOException("MCEF runtime required file '" + req.getKey() + "' is empty (0 bytes)");
            }
            if (!HashUtil.constantTimeEqualsHex(actual.sha256(), req.getValue())) {
                throw new IOException("MCEF runtime required file '" + req.getKey()
                        + "' SHA-256 mismatch: expected " + req.getValue() + ", got " + actual.sha256());
            }
        }
    }

    /**
     * Checks whether every entry in the archive is wrapped inside a single top-level directory
     * matching the last segment of {@code normalizedTargetDir} (e.g. {@code windows_amd64/libcef.dll})
     * while {@code requiredFiles} declares flat relative keys (e.g. {@code libcef.dll}).
     */
    private String detectStrippableWrapperPrefix(
            Path archiveFile,
            boolean isZip,
            String normalizedTargetDir,
            Map<String, String> requiredFiles
    ) throws IOException {
        String platformDirName = McefPlatformSpec.lastSegment(normalizedTargetDir);
        String candidatePrefix = platformDirName + "/";
        for (String reqKey : requiredFiles.keySet()) {
            if (reqKey.toLowerCase(Locale.ROOT).startsWith(candidatePrefix.toLowerCase(Locale.ROOT))) {
                return null;
            }
        }

        List<String> rawNames = isZip ? scanZipEntryNames(archiveFile) : scanTarGzEntryNames(archiveFile);
        if (rawNames.isEmpty()) {
            return null;
        }
        boolean sawNonRootEntry = false;
        for (String raw : rawNames) {
            String trimmed = stripLeadingDotSlash(raw);
            if (trimmed.isEmpty() || ".".equals(trimmed)) {
                continue;
            }
            // Do not attempt stripping if the archive contains traversal/backslashes/absolute paths;
            // let the main extraction pass reject it explicitly.
            if (trimmed.startsWith("/") || trimmed.indexOf('\\') >= 0) {
                return null;
            }
            if (trimmed.endsWith("/")) {
                trimmed = trimmed.substring(0, trimmed.length() - 1);
            }
            if (trimmed.equalsIgnoreCase(platformDirName)) {
                sawNonRootEntry = true;
                continue;
            }
            if (!trimmed.toLowerCase(Locale.ROOT).startsWith(candidatePrefix.toLowerCase(Locale.ROOT))) {
                return null;
            }
            sawNonRootEntry = true;
        }
        return sawNonRootEntry ? candidatePrefix : null;
    }

    private List<String> scanZipEntryNames(Path archiveFile) throws IOException {
        List<String> names = new ArrayList<>();
        int count = 0;
        try (InputStream fis = Files.newInputStream(archiveFile);
             BufferedInputStream bis = new BufferedInputStream(fis);
             ZipInputStream zis = new ZipInputStream(bis)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                count++;
                if (count > maxEntries) {
                    throw new IOException("MCEF ZIP archive exceeds maximum entry limit of " + maxEntries);
                }
                names.add(entry.getName());
                zis.closeEntry();
            }
        }
        return names;
    }

    private List<String> scanTarGzEntryNames(Path archiveFile) throws IOException {
        List<String> names = new ArrayList<>();
        byte[] header = new byte[TAR_BLOCK_SIZE];
        int count = 0;
        String globalPaxPath = null;
        Long globalPaxSize = null;
        String pendingPaxPath = null;
        Long pendingPaxSize = null;
        String pendingGnuLongName = null;

        try (InputStream fis = Files.newInputStream(archiveFile);
             BufferedInputStream bis = new BufferedInputStream(fis);
             GZIPInputStream gis = new GZIPInputStream(bis)) {
            while (true) {
                int headerRead = readFullyOrEof(gis, header, TAR_BLOCK_SIZE);
                if (headerRead == 0 || isAllZero(header)) {
                    break;
                }
                if (headerRead < TAR_BLOCK_SIZE) {
                    throw new EOFException("Truncated TAR header in " + archiveFile);
                }
                count++;
                if (count > maxEntries) {
                    throw new IOException("MCEF TAR.GZ archive exceeds maximum entry limit of " + maxEntries);
                }
                byte typeFlag = header[156];
                long entrySize = parseTarSize(header, 124, 12);
                if (typeFlag != 'x' && typeFlag != 'g') {
                    if (pendingPaxSize != null) {
                        entrySize = pendingPaxSize;
                    } else if (globalPaxSize != null) {
                        entrySize = globalPaxSize;
                    }
                }
                if (entrySize < 0) {
                    throw new IOException("Negative TAR entry size in " + archiveFile);
                }
                String entryName = readTarName(header);
                if (pendingGnuLongName != null && typeFlag != 'L') {
                    entryName = pendingGnuLongName;
                }
                if (typeFlag != 'x' && typeFlag != 'g') {
                    if (pendingPaxPath != null) {
                        entryName = pendingPaxPath;
                    } else if (globalPaxPath != null) {
                        entryName = globalPaxPath;
                    }
                }
                if (typeFlag == 'L') {
                    byte[] nameBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    pendingGnuLongName = trimNulls(new String(nameBytes, StandardCharsets.UTF_8));
                    continue;
                }
                if (typeFlag == 'x') {
                    byte[] paxBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    PaxMeta pax = parsePaxRecords(paxBytes);
                    if (pax.path != null) {
                        pendingPaxPath = pax.path;
                    }
                    if (pax.size != null) {
                        pendingPaxSize = pax.size;
                    }
                    continue;
                }
                if (typeFlag == 'g') {
                    byte[] paxBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    PaxMeta pax = parsePaxRecords(paxBytes);
                    if (pax.path != null) {
                        globalPaxPath = pax.path;
                    }
                    if (pax.size != null) {
                        globalPaxSize = pax.size;
                    }
                    continue;
                }
                pendingPaxPath = null;
                pendingPaxSize = null;
                pendingGnuLongName = null;
                if (typeFlag == '1' || typeFlag == '2' || typeFlag == '3' || typeFlag == '4' || typeFlag == '6') {
                    // Stop scanning; main extraction pass will throw the structured SecurityPolicyException
                    return List.of();
                }
                names.add(entryName);
                skipExact(gis, entrySize);
                skipPadding(gis, entrySize);
            }
        }
        return names;
    }

    private String normalizeAndValidateEntryName(String rawName, boolean isDirectory, String wrapperPrefix) {
        if (rawName == null || rawName.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.EMPTY_PATH, rawName, "MCEF archive contains blank entry name");
        }
        if (rawName.startsWith("/") || rawName.startsWith("\\")) {
            throw new SecurityPolicyException(SecurityErrorCode.ABSOLUTE_PATH, rawName, "Absolute archive entry forbidden: " + rawName);
        }
        if (rawName.indexOf('\\') >= 0) {
            throw new SecurityPolicyException(SecurityErrorCode.ILLEGAL_PATH_CHAR, rawName, "Backslash forbidden in archive entry: " + rawName);
        }

        String cleaned = stripLeadingDotSlash(rawName);
        if (isDirectory && cleaned.endsWith("/")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        if (cleaned.isEmpty() || ".".equals(cleaned)) {
            if (isDirectory) {
                return null;
            }
            throw new SecurityPolicyException(SecurityErrorCode.EMPTY_PATH, rawName, "MCEF archive contains invalid root file entry: " + rawName);
        }

        // Validate BEFORE stripping wrapper prefix so traversal like "windows_amd64/../evil" is ALWAYS caught
        String validated = pathPolicy.validateMcefRelativeSubpath(cleaned);

        if (wrapperPrefix != null) {
            String wrapperDir = wrapperPrefix.substring(0, wrapperPrefix.length() - 1);
            if (isDirectory && validated.equalsIgnoreCase(wrapperDir)) {
                return null;
            }
            if (validated.toLowerCase(Locale.ROOT).startsWith(wrapperPrefix.toLowerCase(Locale.ROOT))) {
                validated = validated.substring(wrapperPrefix.length());
                if (validated.isEmpty()) {
                    return null;
                }
                validated = pathPolicy.validateMcefRelativeSubpath(validated);
            }
        }
        return validated;
    }

    private static String stripLeadingDotSlash(String raw) {
        String s = raw;
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        return s;
    }

    private static boolean isZipArchive(Path archiveFile, String urlPath) throws IOException {
        if (urlPath != null) {
            String lower = urlPath.toLowerCase(Locale.ROOT);
            if (lower.endsWith(".zip")) {
                return true;
            }
            if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) {
                return false;
            }
        }
        byte[] magic = new byte[2];
        try (InputStream in = Files.newInputStream(archiveFile)) {
            int n = in.read(magic);
            if (n == 2 && magic[0] == 0x50 && magic[1] == 0x4B) {
                return true;
            }
            if (n == 2 && (magic[0] & 0xFF) == 0x1F && (magic[1] & 0xFF) == 0x8B) {
                return false;
            }
        }
        throw new IOException("Unsupported MCEF archive format (expected .zip or .tar.gz): " + archiveFile.getFileName());
    }

    private static boolean inferPosixExecutableFromName(String relSubpath) {
        String lower = relSubpath.toLowerCase(Locale.ROOT);
        return lower.endsWith("jcef_helper")
                || lower.endsWith("chrome-sandbox")
                || lower.endsWith(".so")
                || lower.endsWith(".dylib")
                || lower.contains("/contents/macos/");
    }

    private static long addCheckedBytes(long current, long delta, long maxAllowed) throws IOException {
        if (delta < 0 || current > maxAllowed - delta) {
            throw new IOException("MCEF archive extraction exceeds maximum total size limit of " + maxAllowed + " bytes");
        }
        return current + delta;
    }

    private static String readTarName(byte[] header) {
        String name = readNullTerminatedUtf8(header, 0, 100);
        String prefix = readNullTerminatedUtf8(header, 345, 155);
        if (!prefix.isEmpty()) {
            return prefix + "/" + name;
        }
        return name;
    }

    private static String readNullTerminatedUtf8(byte[] buf, int offset, int maxLen) {
        int len = 0;
        while (len < maxLen && buf[offset + len] != 0) {
            len++;
        }
        return new String(buf, offset, len, StandardCharsets.UTF_8);
    }

    private static int parseTarMode(byte[] header, int offset, int length) {
        String raw = readNullTerminatedUtf8(header, offset, length).trim();
        if (raw.isEmpty()) {
            return 0;
        }
        try {
            return Integer.parseInt(raw, 8);
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static long parseTarSize(byte[] header, int offset, int length) throws IOException {
        if ((header[offset] & 0x80) != 0) {
            long val = 0;
            for (int i = 1; i < length; i++) {
                val = (val << 8) | (header[offset + i] & 0xFFL);
            }
            return val;
        }
        String raw = readNullTerminatedUtf8(header, offset, length).trim();
        if (raw.isEmpty()) {
            return 0L;
        }
        try {
            return Long.parseLong(raw, 8);
        } catch (NumberFormatException e) {
            throw new IOException("Invalid octal TAR size '" + raw + "'", e);
        }
    }

    private static boolean isAllZero(byte[] block) {
        for (byte b : block) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static int readFullyOrEof(InputStream in, byte[] buf, int length) throws IOException {
        int total = 0;
        while (total < length) {
            int read = in.read(buf, total, length - total);
            if (read == -1) {
                return total;
            }
            total += read;
        }
        return total;
    }

    private static byte[] readBoundedBytes(InputStream in, long size, int maxAllowed) throws IOException {
        if (size > maxAllowed) {
            throw new IOException("TAR metadata entry exceeds allowed size: " + size);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) size);
        byte[] buf = new byte[4096];
        long remaining = size;
        while (remaining > 0) {
            int read = in.read(buf, 0, (int) Math.min(buf.length, remaining));
            if (read == -1) {
                throw new EOFException("Unexpected EOF while reading TAR metadata");
            }
            out.write(buf, 0, read);
            remaining -= read;
        }
        return out.toByteArray();
    }

    private static void skipPadding(InputStream in, long entrySize) throws IOException {
        long remainder = entrySize % TAR_BLOCK_SIZE;
        if (remainder != 0) {
            skipExact(in, TAR_BLOCK_SIZE - remainder);
        }
    }

    private static void skipExact(InputStream in, long bytes) throws IOException {
        byte[] skipBuf = new byte[4096];
        long remaining = bytes;
        while (remaining > 0) {
            int read = in.read(skipBuf, 0, (int) Math.min(skipBuf.length, remaining));
            if (read == -1) {
                throw new EOFException("Unexpected EOF while skipping TAR entry");
            }
            remaining -= read;
        }
    }

    private static String trimNulls(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '\0') {
            end--;
        }
        return s.substring(0, end);
    }

    private record PaxMeta(String path, Long size) {
    }

    /**
     * Parses POSIX PAX extended header records honoring byte-length prefixes ({@code <len> <key>=<val>\n}).
     */
    private static PaxMeta parsePaxRecords(byte[] paxBytes) {
        String path = null;
        Long size = null;
        int pos = 0;
        while (pos < paxBytes.length) {
            int space = pos;
            while (space < paxBytes.length && paxBytes[space] != ' ') {
                space++;
            }
            if (space <= pos || space >= paxBytes.length) {
                break;
            }
            int recordLen;
            try {
                recordLen = Integer.parseInt(new String(paxBytes, pos, space - pos, StandardCharsets.US_ASCII).trim());
            } catch (NumberFormatException e) {
                break;
            }
            if (recordLen <= 0 || pos + recordLen > paxBytes.length) {
                break;
            }
            int kvStart = space + 1;
            int kvEnd = pos + recordLen;
            if (kvEnd > kvStart && paxBytes[kvEnd - 1] == '\n') {
                kvEnd--;
            }
            if (kvEnd > kvStart) {
                String kv = new String(paxBytes, kvStart, kvEnd - kvStart, StandardCharsets.UTF_8);
                int eq = kv.indexOf('=');
                if (eq > 0) {
                    String k = kv.substring(0, eq);
                    String v = kv.substring(eq + 1);
                    if ("path".equals(k)) {
                        path = v;
                    } else if ("size".equals(k)) {
                        try {
                            size = Long.parseLong(v);
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
            }
            pos += recordLen;
        }
        return new PaxMeta(path, size);
    }
}
