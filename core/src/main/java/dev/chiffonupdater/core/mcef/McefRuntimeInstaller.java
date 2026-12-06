package dev.chiffonupdater.core.mcef;

import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.progress.SyncPhase;
import dev.chiffonupdater.core.security.McefRuntimeAllowance;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Downloads, verifies, and stages Chiffon-managed MCEF native runtime bundles using the standard
 * {@link DownloadEngine} (HTTPS, {@code allowed_hosts}, {@code SsrfGuard}, {@code /pack/auth},
 * bandwidth throttling, mirrors) and {@link McefArchiveExtractor}.
 */
public final class McefRuntimeInstaller {
    private static final long MIN_ARCHIVE_DOWNLOAD_CAP = 512L * 1024L * 1024L; // 512 MiB

    public record StagedMcefRuntime(
            RuntimePlatform platform,
            McefRuntimeArtifact artifact,
            Path stagedRuntimeDir,
            List<McefArchiveExtractor.ExtractedRuntimeFile> extractedFiles,
            long totalExtractedBytes,
            Path stagedChecksumFile,
            String checksumFileSha256,
            long checksumFileSize,
            Path stagedPropertiesFile,
            String propertiesFileSha256,
            long propertiesFileSize
    ) {
    }

    private final DownloadEngine downloadEngine;
    private final PathSafetyPolicy pathPolicy;
    private final McefArchiveExtractor archiveExtractor;

    public McefRuntimeInstaller(DownloadEngine downloadEngine, PathSafetyPolicy pathPolicy) {
        this.downloadEngine = Objects.requireNonNull(downloadEngine, "downloadEngine");
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        this.archiveExtractor = new McefArchiveExtractor(pathPolicy);
    }

    public static Optional<McefRuntimeArtifact> selectArtifact(
            Map<String, McefRuntimeArtifact> manifestMcef,
            RuntimePlatform platform
    ) {
        if (manifestMcef == null || manifestMcef.isEmpty() || platform == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(manifestMcef.get(platform.manifestKey()));
    }

    /**
     * Checks whether the locally installed Chiffon-managed MCEF runtime matches {@code artifact}
     * and has all required native files intact on disk.
     */
    public boolean isLocallyUpToDate(
            Path instanceRoot,
            RuntimePlatform platform,
            McefRuntimeArtifact artifact,
            Optional<InstalledMcefRuntimeRecord> stateRecord,
            boolean repairMode
    ) throws IOException {
        return isLocallyUpToDate(instanceRoot, pathPolicy, platform, artifact, stateRecord, repairMode);
    }

    public static boolean isLocallyUpToDate(
            Path instanceRoot,
            PathSafetyPolicy pathPolicy,
            RuntimePlatform platform,
            McefRuntimeArtifact artifact,
            Optional<InstalledMcefRuntimeRecord> stateRecord,
            boolean repairMode
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(pathPolicy, "pathPolicy");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(artifact, "artifact");
        if (repairMode || stateRecord == null || stateRecord.isEmpty()) {
            return false;
        }
        InstalledMcefRuntimeRecord rec = stateRecord.get();
        if (!platform.manifestKey().equals(rec.platform())
                || !artifact.version().equals(rec.version())
                || !HashUtil.constantTimeEqualsHex(rec.archiveSha256(), artifact.archiveSha256())
                || !artifact.targetDir().equals(rec.targetDir())
                || !Objects.equals(rec.checksumFile(), artifact.checksumFile().orElse(null))
                || !Objects.equals(rec.groupId(), artifact.group().orElse(null))
                || !rec.requiredFiles().equals(artifact.requiredFiles())) {
            return false;
        }

        McefRuntimeAllowance allowance = new McefRuntimeAllowance(
                artifact.targetDir(),
                artifact.checksumFile(),
                artifact.archiveSha256(),
                artifact.requiredFiles()
        );

        for (String relSubpath : artifact.requiredFiles().keySet()) {
            Path diskFile = pathPolicy.resolveMcefRuntimeFile(
                    instanceRoot,
                    artifact.targetDir() + "/" + relSubpath,
                    allowance
            );
            if (!Files.exists(diskFile, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isRegularFile(diskFile, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(diskFile) <= 0) {
                return false;
            }
        }

        if (artifact.checksumFile().isPresent()) {
            Path csPath = pathPolicy.resolveMcefRuntimeFile(instanceRoot, artifact.checksumFile().get(), allowance);
            if (!Files.exists(csPath, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isRegularFile(csPath, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(csPath) <= 0) {
                return false;
            }
        }

        if (artifact.manageMcefProperties()) {
            Path propsPath = pathPolicy.resolveMcefPropertiesFile(instanceRoot);
            if (!McefPropertiesEditor.matchesManagedState(propsPath, artifact.fallbackMirror())) {
                return false;
            }
        }

        return true;
    }

    /**
     * Downloads, verifies, and extracts the MCEF runtime archive into {@code mcefStagingDir},
     * then prepares the staged {@code checksum_file} and optional {@code config/mcef/mcef.properties}.
     */
    public StagedMcefRuntime stage(
            Path instanceRoot,
            Path mcefStagingDir,
            RuntimePlatform platform,
            McefRuntimeArtifact artifact,
            long maxFileBytes,
            ProgressTracker progress
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(mcefStagingDir, "mcefStagingDir");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(artifact, "artifact");

        Path normalizedStaging = mcefStagingDir.toAbsolutePath().normalize();
        Files.createDirectories(normalizedStaging);
        pathPolicy.verifyDirectoryNotSymlink(normalizedStaging);

        String urlPath = artifact.url().getPath();
        String archiveExt = (urlPath != null && urlPath.toLowerCase(java.util.Locale.ROOT).endsWith(".zip"))
                ? ".zip"
                : ".tar.gz";
        Path archiveTemp = normalizedStaging.resolve("mcef-runtime-" + platform.manifestKey() + archiveExt);
        Path stagedRuntimeDir = normalizedStaging.resolve("runtime");

        if (progress != null) {
            progress.setPhase(SyncPhase.PREPARING_MCEF, "Downloading MCEF runtime " + artifact.version());
        }

        long downloadCap = Math.max(maxFileBytes, MIN_ARCHIVE_DOWNLOAD_CAP);
        if (artifact.archiveBytes().isPresent()) {
            downloadCap = Math.max(downloadCap, artifact.archiveBytes().getAsLong() + 1024L * 1024L);
        }

        String authPathKey = deriveAuthPathKey(artifact);
        long expectedArchiveSize = artifact.archiveBytes().isPresent() ? artifact.archiveBytes().getAsLong() : -1L;

        try {
            DownloadRequest request = new DownloadRequest(
                    "mcef-runtime-" + platform.manifestKey(),
                    artifact.url(),
                    List.of(),
                    archiveTemp,
                    HashAlgorithm.SHA256,
                    artifact.archiveSha256(),
                    downloadCap,
                    authPathKey,
                    expectedArchiveSize
            );
            downloadEngine.download(request, progress);

            if (progress != null) {
                progress.setPhase(SyncPhase.PREPARING_MCEF, "Verifying MCEF runtime " + artifact.version());
            }

            long extractCap = McefArchiveExtractor.DEFAULT_MAX_EXTRACTED_BYTES;
            if (artifact.uncompressedBytes().isPresent()) {
                extractCap = Math.max(extractCap, artifact.uncompressedBytes().getAsLong() + (64L * 1024L * 1024L));
            }

            McefArchiveExtractor.ExtractionResult extracted = archiveExtractor.verifyAndExtract(
                    archiveTemp,
                    instanceRoot,
                    stagedRuntimeDir,
                    artifact,
                    extractCap
            );

            // Only create checksum_file AFTER all required_files passed SHA-256 verification
            Path stagedChecksum = null;
            String checksumSha256 = null;
            long checksumSize = 0L;
            if (artifact.checksumFile().isPresent()) {
                byte[] csBytes = artifact.effectiveChecksumContent().getBytes(StandardCharsets.UTF_8);
                stagedChecksum = normalizedStaging.resolve("checksum.sha256");
                AtomicFileOps.writeAtomically(stagedChecksum, csBytes);
                checksumSha256 = HashUtil.hashHex(HashAlgorithm.SHA256, csBytes);
                checksumSize = csBytes.length;
            }

            Path stagedProps = null;
            String propsSha256 = null;
            long propsSize = 0L;
            if (artifact.manageMcefProperties()) {
                Path liveProps = pathPolicy.resolveMcefPropertiesFile(instanceRoot);
                byte[] propBytes = McefPropertiesEditor.renderManagedInstallBytes(liveProps, artifact.fallbackMirror());
                stagedProps = normalizedStaging.resolve("mcef.properties");
                AtomicFileOps.writeAtomically(stagedProps, propBytes);
                propsSha256 = HashUtil.hashHex(HashAlgorithm.SHA256, propBytes);
                propsSize = propBytes.length;
            }

            return new StagedMcefRuntime(
                    platform,
                    artifact,
                    stagedRuntimeDir,
                    extracted.files(),
                    extracted.totalExtractedBytes(),
                    stagedChecksum,
                    checksumSha256,
                    checksumSize,
                    stagedProps,
                    propsSha256,
                    propsSize
            );
        } finally {
            AtomicFileOps.deleteQuietly(archiveTemp);
        }
    }

    private static String deriveAuthPathKey(McefRuntimeArtifact artifact) {
        String rawPath = artifact.url().getPath();
        if (rawPath != null && !rawPath.isBlank()) {
            String trimmed = rawPath.startsWith("/") ? rawPath.substring(1) : rawPath;
            if (!trimmed.isBlank()) {
                return AuthorizationGrant.normalizePathKey(trimmed);
            }
        }
        return AuthorizationGrant.normalizePathKey(artifact.targetDir());
    }
}
