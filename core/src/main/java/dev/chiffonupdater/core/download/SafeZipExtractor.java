package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Verifies and extracts ZIP resource archives (such as TaCZ gun packs, D11) into a staging root
 * with full Zip Slip defense, {@link PathSafetyPolicy} validation, and cumulative byte cap (zip bomb defense).
 */
public final class SafeZipExtractor {
    private static final int BUFFER_SIZE = 16 * 1024;
    public static final int DEFAULT_MAX_ENTRIES = 10_000;

    public record ExtractedEntry(
            String targetRelativePath,
            Path stagedFile,
            long sizeBytes,
            String sha256
    ) {
    }

    private final PathSafetyPolicy pathPolicy;
    private final int maxEntries;

    public SafeZipExtractor(PathSafetyPolicy pathPolicy) {
        this(pathPolicy, DEFAULT_MAX_ENTRIES);
    }

    public SafeZipExtractor(PathSafetyPolicy pathPolicy, int maxEntries) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        this.maxEntries = maxEntries;
    }

    /**
     * Verifies {@code zipFile}'s hash against {@code (hashAlgorithm, expectedArchiveHash)}, then safely
     * extracts every file entry under {@code targetBaseRelativeDir} into {@code stagingFilesRoot}.
     *
     * <p>Every extracted entry path is validated against {@link PathSafetyPolicy#resolveManagedFile(Path, String)}
     * relative to {@code instanceRoot}, rejecting traversal, symlinks, disallowed directories, reserved names,
     * and executable extensions. On any failure, partially extracted files are deleted.
     */
    public List<ExtractedEntry> verifyAndExtract(
            Path zipFile,
            HashAlgorithm hashAlgorithm,
            String expectedArchiveHash,
            Path instanceRoot,
            Path stagingFilesRoot,
            String targetBaseRelativeDir,
            long maxTotalExtractedBytes
    ) throws IOException {
        Objects.requireNonNull(zipFile, "zipFile");
        Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
        Objects.requireNonNull(expectedArchiveHash, "expectedArchiveHash");
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(stagingFilesRoot, "stagingFilesRoot");
        Objects.requireNonNull(targetBaseRelativeDir, "targetBaseRelativeDir");
        if (maxTotalExtractedBytes <= 0) {
            throw new IllegalArgumentException("maxTotalExtractedBytes must be positive");
        }

        // Step 1: Verify archive hash before touching ZIP contents (D11)
        String actualArchiveHash = HashUtil.hashHex(hashAlgorithm, zipFile);
        if (!HashUtil.constantTimeEqualsHex(expectedArchiveHash, actualArchiveHash)) {
            throw new IOException("ZIP archive hash mismatch for " + zipFile
                    + ": expected " + expectedArchiveHash + " but got " + actualArchiveHash);
        }

        String normalizedBaseDir = pathPolicy.validateManifestRelativePath(targetBaseRelativeDir);
        Path normalizedStagingRoot = stagingFilesRoot.toAbsolutePath().normalize();
        pathPolicy.verifyDirectoryNotSymlink(normalizedStagingRoot);
        Files.createDirectories(normalizedStagingRoot);

        List<ExtractedEntry> extracted = new ArrayList<>();
        long totalExtractedBytes = 0L;
        int entryCount = 0;
        byte[] buffer = new byte[BUFFER_SIZE];
        boolean completed = false;

        try (InputStream fis = Files.newInputStream(zipFile);
             ZipInputStream zis = new ZipInputStream(fis)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > maxEntries) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.PATH_TOO_LONG,
                            entry.getName(),
                            "ZIP archive exceeds maximum allowed entry count of " + maxEntries
                    );
                }

                String rawName = entry.getName();
                if (rawName == null || rawName.isBlank()) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.EMPTY_PATH,
                            rawName,
                            "ZIP entry name must not be empty"
                    );
                }

                // Reject Zip Slip patterns immediately before normalization
                if (rawName.startsWith("/") || rawName.startsWith("\\") || rawName.contains("\\")) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.PATH_TRAVERSAL,
                            rawName,
                            "ZIP entry contains forbidden leading slash or backslash: " + rawName
                    );
                }

                boolean isDir = entry.isDirectory() || rawName.endsWith("/");
                String trimmedName = isDir ? stripTrailingSlashes(rawName) : rawName;
                if (trimmedName.isEmpty()) {
                    zis.closeEntry();
                    continue;
                }

                String combinedRel = normalizedBaseDir + "/" + Normalizer.normalize(trimmedName, Normalizer.Form.NFC);
                if (isDir) {
                    // Validate directory path segments against traversal & reserved names
                    pathPolicy.validateManifestRelativePath(combinedRel);
                    zis.closeEntry();
                    continue;
                }

                // Full managed-file validation (traversal, allowed dir, no executable ext, reserved names, length)
                String normalizedTargetRel = pathPolicy.validateManifestRelativePath(combinedRel);
                pathPolicy.resolveManagedFile(instanceRoot, normalizedTargetRel);

                Path stagedTarget = pathPolicy.resolveInsideTrustedDir(normalizedStagingRoot, normalizedTargetRel);
                Path parent = stagedTarget.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }

                MessageDigest sha256 = HashUtil.newDigest(HashAlgorithm.SHA256);
                long entryBytes = 0L;
                boolean entrySucceeded = false;
                try {
                    try (OutputStream out = Files.newOutputStream(
                            stagedTarget,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.TRUNCATE_EXISTING,
                            StandardOpenOption.WRITE
                    )) {
                        int read;
                        while ((read = zis.read(buffer)) != -1) {
                            totalExtractedBytes += read;
                            entryBytes += read;
                            if (totalExtractedBytes > maxTotalExtractedBytes) {
                                throw new IOException("ZIP extraction exceeded max allowed decompressed size of "
                                        + maxTotalExtractedBytes + " bytes at entry '" + rawName + "'");
                            }
                            sha256.update(buffer, 0, read);
                            out.write(buffer, 0, read);
                        }
                        out.flush();
                    }
                    entrySucceeded = true;
                } finally {
                    if (!entrySucceeded) {
                        AtomicFileOps.deleteQuietly(stagedTarget);
                    }
                }

                extracted.add(new ExtractedEntry(
                        normalizedTargetRel,
                        stagedTarget,
                        entryBytes,
                        HashUtil.formatHex(sha256.digest())
                ));
                zis.closeEntry();
            }
            completed = true;
            return List.copyOf(extracted);
        } finally {
            if (!completed) {
                for (ExtractedEntry item : extracted) {
                    AtomicFileOps.deleteQuietly(item.stagedFile());
                }
            }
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
