package dev.chiffonupdater.core.ffmpeg;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.FfmpegBinaryAllowance;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Runtime FFmpeg installer and upgrader enforcing dual SHA-256 verification (archive + extracted binary),
 * {@link FfmpegBinaryAllowance}, atomic replacement, and POSIX-only {@code 755} executable permissions
 * (FR-6.1~6.6, FR-7.6, A16, A17).
 */
public final class FfmpegInstaller {
    private static final int IO_BUFFER_SIZE = 16 * 1024;

    public record StagedFfmpeg(
            RuntimePlatform platform,
            String version,
            String targetRelativePath,
            Path stagedBinaryFile,
            String binarySha256,
            long sizeBytes
    ) {
    }

    private final DownloadEngine downloadEngine;
    private final PathSafetyPolicy pathPolicy;

    public FfmpegInstaller(DownloadEngine downloadEngine, PathSafetyPolicy pathPolicy) {
        this.downloadEngine = Objects.requireNonNull(downloadEngine, "downloadEngine");
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
    }

    /**
     * Resolves the signed {@link FfmpegArtifact} for {@code platform} from {@code release.json}'s {@code ffmpeg} map.
     */
    public static FfmpegArtifact selectArtifact(Map<String, FfmpegArtifact> manifestFfmpeg, RuntimePlatform platform)
            throws FfmpegInstallException {
        Objects.requireNonNull(manifestFfmpeg, "manifestFfmpeg");
        Objects.requireNonNull(platform, "platform");
        FfmpegArtifact artifact = manifestFfmpeg.get(platform.manifestKey());
        if (artifact == null) {
            throw new FfmpegInstallException(
                    FfmpegInstallException.ErrorCode.PLATFORM_NOT_IN_MANIFEST,
                    "Release manifest has no FFmpeg artifact for platform '" + platform.manifestKey() + "'"
            );
        }
        return artifact;
    }

    /**
     * Checks whether the local FFmpeg binary already exists and matches {@code artifact.binarySha256()} (FR-6.2).
     */
    public boolean isLocallyUpToDate(Path instanceRoot, RuntimePlatform platform, FfmpegArtifact artifact)
            throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(artifact, "artifact");
        String relPath = platform.ffmpegRelativePath();
        FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(relPath, artifact.binarySha256());
        Path target = pathPolicy.resolveFfmpegBinary(instanceRoot, relPath, allowance, artifact.binarySha256());
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        String actual = HashUtil.sha256Hex(target);
        return HashUtil.constantTimeEqualsHex(artifact.binarySha256(), actual);
    }

    /**
     * Downloads, double-hash verifies (archive + binary), and stages the FFmpeg binary into {@code stagingDir}.
     * Leaves zero residual files in {@code stagingDir} or {@code instanceRoot} on any error (FR-6.3, FR-6.6).
     */
    public StagedFfmpeg stage(
            Path instanceRoot,
            Path stagingDir,
            RuntimePlatform platform,
            FfmpegArtifact artifact,
            long maxFileBytes,
            ProgressTracker progress
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(stagingDir, "stagingDir");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(artifact, "artifact");

        String archiveFormat = detectArchiveFormat(artifact.url().getPath());
        Files.createDirectories(stagingDir);

        String uniqueId = UUID.randomUUID().toString();
        Path archiveFile = stagingDir.resolve(".ffmpeg-archive-" + uniqueId + "." + archiveFormat);
        Path extractedTemp = stagingDir.resolve(".ffmpeg-bin-" + uniqueId + ".tmp");
        String targetRelPath = platform.ffmpegRelativePath();
        Path stagedFinal = stagingDir.resolve(targetRelPath.replace('/', '_'));

        boolean staged = false;
        try {
            // Step 1: Download archive + verify archive_sha256 (FR-6.3)
            DownloadRequest downloadReq = new DownloadRequest(
                    "ffmpeg (" + platform.manifestKey() + " " + artifact.version() + ")",
                    artifact.url(),
                    List.of(),
                    archiveFile,
                    HashAlgorithm.SHA256,
                    artifact.archiveSha256(),
                    maxFileBytes
            );
            try {
                downloadEngine.download(downloadReq, progress);
            } catch (DownloadException e) {
                throw new FfmpegInstallException(
                        FfmpegInstallException.ErrorCode.ARCHIVE_DOWNLOAD_OR_HASH_FAILED,
                        "Failed to download or verify FFmpeg archive: " + e.getMessage(),
                        artifact.archiveSha256(),
                        e.actualHash(),
                        e
                );
            }

            // Step 2: Extract ONLY binary_path_in_archive (FR-6.3)
            ExtractedResult extracted = extractBinaryFromArchive(
                    archiveFile,
                    archiveFormat,
                    artifact.binaryPathInArchive(),
                    extractedTemp,
                    maxFileBytes
            );

            // Step 3: Verify binary_sha256 (FR-6.3)
            if (!HashUtil.constantTimeEqualsHex(artifact.binarySha256(), extracted.sha256())) {
                throw new FfmpegInstallException(
                        FfmpegInstallException.ErrorCode.BINARY_HASH_MISMATCH,
                        "FFmpeg binary SHA-256 mismatch: expected " + artifact.binarySha256()
                                + " but got " + extracted.sha256(),
                        artifact.binarySha256(),
                        extracted.sha256(),
                        null
                );
            }

            // Step 4: Validate target destination through PathSafetyPolicy + FfmpegBinaryAllowance (FR-3.9)
            try {
                FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(targetRelPath, artifact.binarySha256());
                pathPolicy.resolveFfmpegBinary(instanceRoot, targetRelPath, allowance, extracted.sha256());
            } catch (SecurityPolicyException spe) {
                throw new FfmpegInstallException(
                        FfmpegInstallException.ErrorCode.SECURITY_POLICY_REJECTED,
                        "FFmpeg destination rejected by path safety policy: " + spe.getMessage(),
                        artifact.binarySha256(),
                        extracted.sha256(),
                        spe
                );
            }

            AtomicFileOps.fsyncFile(extractedTemp);
            AtomicFileOps.moveAtomicallyWithFallback(extractedTemp, stagedFinal);
            staged = true;
            return new StagedFfmpeg(
                    platform,
                    artifact.version(),
                    targetRelPath,
                    stagedFinal,
                    extracted.sha256(),
                    extracted.sizeBytes()
            );
        } finally {
            AtomicFileOps.deleteQuietly(archiveFile);
            AtomicFileOps.deleteQuietly(extractedTemp);
            if (!staged) {
                AtomicFileOps.deleteQuietly(stagedFinal);
            }
        }
    }

    /**
     * Standalone install/upgrade flow (skips if local binary already matches; otherwise stages and atomically replaces).
     * Sets POSIX {@code 755} permissions ONLY on macOS/Linux and ONLY on the FFmpeg binary (FR-6.4, FR-6.5, A16, A17).
     */
    public FfmpegInstallResult installOrUpgrade(
            Path instanceRoot,
            RuntimePlatform platform,
            FfmpegArtifact artifact,
            long maxFileBytes,
            ProgressTracker progress
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(artifact, "artifact");

        String targetRelPath = platform.ffmpegRelativePath();
        FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(targetRelPath, artifact.binarySha256());
        Path finalTarget = pathPolicy.resolveFfmpegBinary(instanceRoot, targetRelPath, allowance, artifact.binarySha256());

        if (isLocallyUpToDate(instanceRoot, platform, artifact)) {
            if (platform.isPosix()) {
                AtomicFileOps.setPosixExecutable755(finalTarget);
            }
            return new FfmpegInstallResult(
                    platform,
                    artifact.version(),
                    targetRelPath,
                    finalTarget,
                    artifact.binarySha256(),
                    Files.size(finalTarget),
                    true
            );
        }

        Path tempStageDir = instanceRoot.toAbsolutePath().normalize()
                .resolve(".chiffon-staging")
                .resolve("ffmpeg-" + UUID.randomUUID());
        try {
            StagedFfmpeg staged = stage(instanceRoot, tempStageDir, platform, artifact, maxFileBytes, progress);
            AtomicFileOps.moveAtomicallyWithFallback(staged.stagedBinaryFile(), finalTarget);
            if (platform.isPosix()) {
                AtomicFileOps.setPosixExecutable755(finalTarget);
            }
            return new FfmpegInstallResult(
                    platform,
                    artifact.version(),
                    targetRelPath,
                    finalTarget,
                    staged.binarySha256(),
                    staged.sizeBytes(),
                    false
            );
        } finally {
            AtomicFileOps.deleteRecursivelyQuietly(tempStageDir);
        }
    }

    private ExtractedResult extractBinaryFromArchive(
            Path archiveFile,
            String archiveFormat,
            String binaryPathInArchive,
            Path extractedTemp,
            long maxBytes
    ) throws IOException {
        if ("tgz".equals(archiveFormat)) {
            try {
                TarGzExtractor.ExtractedBinary bin = TarGzExtractor.extractSingleEntry(
                        archiveFile,
                        binaryPathInArchive,
                        extractedTemp,
                        maxBytes
                );
                return new ExtractedResult(bin.sizeBytes(), bin.sha256());
            } catch (IOException e) {
                FfmpegInstallException.ErrorCode code = e.getMessage() != null
                        && e.getMessage().contains("does not contain required binary entry")
                        ? FfmpegInstallException.ErrorCode.BINARY_ENTRY_NOT_FOUND
                        : FfmpegInstallException.ErrorCode.EXTRACTION_FAILED;
                throw new FfmpegInstallException(code, "Failed to extract FFmpeg from .tgz: " + e.getMessage(), e);
            }
        }
        if ("zip".equals(archiveFormat)) {
            return extractBinaryFromZip(archiveFile, binaryPathInArchive, extractedTemp, maxBytes);
        }
        throw new FfmpegInstallException(
                FfmpegInstallException.ErrorCode.UNSUPPORTED_ARCHIVE_FORMAT,
                "Unsupported FFmpeg archive format: " + archiveFormat
        );
    }

    private ExtractedResult extractBinaryFromZip(
            Path zipFile,
            String expectedEntryPath,
            Path destinationFile,
            long maxBytes
    ) throws IOException {
        String normalizedTarget = TarGzExtractor.normalizeArchivePath(expectedEntryPath);
        byte[] buffer = new byte[IO_BUFFER_SIZE];

        try (InputStream fis = Files.newInputStream(zipFile);
             ZipInputStream zis = new ZipInputStream(fis)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String normalizedEntry = TarGzExtractor.normalizeArchivePath(entry.getName());
                if (normalizedTarget.equals(normalizedEntry)) {
                    MessageDigest sha256 = HashUtil.newDigest(HashAlgorithm.SHA256);
                    long total = 0L;
                    boolean ok = false;
                    try (OutputStream out = Files.newOutputStream(
                            destinationFile,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.TRUNCATE_EXISTING,
                            StandardOpenOption.WRITE
                    )) {
                        int read;
                        while ((read = zis.read(buffer)) != -1) {
                            total += read;
                            if (total > maxBytes) {
                                throw new FfmpegInstallException(
                                        FfmpegInstallException.ErrorCode.EXTRACTION_FAILED,
                                        "Extracted FFmpeg binary exceeds max_file_bytes limit of " + maxBytes
                                );
                            }
                            sha256.update(buffer, 0, read);
                            out.write(buffer, 0, read);
                        }
                        out.flush();
                        ok = true;
                        return new ExtractedResult(total, HashUtil.formatHex(sha256.digest()));
                    } finally {
                        if (!ok) {
                            AtomicFileOps.deleteQuietly(destinationFile);
                        }
                    }
                }
                zis.closeEntry();
            }
        } catch (FfmpegInstallException e) {
            throw e;
        } catch (IOException e) {
            throw new FfmpegInstallException(
                    FfmpegInstallException.ErrorCode.EXTRACTION_FAILED,
                    "Failed to extract FFmpeg from .zip: " + e.getMessage(),
                    e
            );
        }

        throw new FfmpegInstallException(
                FfmpegInstallException.ErrorCode.BINARY_ENTRY_NOT_FOUND,
                "ZIP archive does not contain required binary entry '" + expectedEntryPath + "'"
        );
    }

    private static String detectArchiveFormat(String path) throws FfmpegInstallException {
        if (path == null) {
            throw new FfmpegInstallException(
                    FfmpegInstallException.ErrorCode.UNSUPPORTED_ARCHIVE_FORMAT,
                    "FFmpeg URL path is empty"
            );
        }
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".tgz") || lower.endsWith(".tar.gz")) {
            return "tgz";
        }
        if (lower.endsWith(".zip")) {
            return "zip";
        }
        throw new FfmpegInstallException(
                FfmpegInstallException.ErrorCode.UNSUPPORTED_ARCHIVE_FORMAT,
                "FFmpeg archive URL must end with .tgz, .tar.gz, or .zip: " + path
        );
    }

    private record ExtractedResult(long sizeBytes, String sha256) {
    }
}
