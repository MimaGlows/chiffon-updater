package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.bundle.BundleExtractor;
import dev.chiffonupdater.core.bundle.BundleSelectionPlanner;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.download.SafeZipExtractor;
import dev.chiffonupdater.core.ffmpeg.FfmpegInstaller;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.mcef.McefArchiveExtractor;
import dev.chiffonupdater.core.mcef.McefPlatformSpec;
import dev.chiffonupdater.core.mcef.McefPropertiesEditor;
import dev.chiffonupdater.core.mcef.McefRuntimeInstaller;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.progress.SyncPhase;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.InstalledFfmpegRecord;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;

import java.io.IOException;
import java.net.URI;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Phase 2 ({@code stage}) of the two-phase update transaction (FR-5.1~5.6).
 *
 * <p>Downloads, verifies, extracts ZIP resources, and stages FFmpeg into {@code <instance>/.chiffon-staging/<version>/}
 * on the same filesystem as the instance root. Any error aborts the entire transaction, cleans up the staging
 * directory, and leaves the live instance completely untouched (FR-5.2).
 * Only after every single artifact passes verification is {@code .chiffon-journal.json} written with {@code fsync}.
 */
public final class TransactionStager {
    public static final String STAGING_ROOT_DIR = ".chiffon-staging";
    private static final Set<String> SHARED_STANDARD_ROOT_DIRS = Set.of(
            "mods", "config", "defaultconfigs", "resourcepacks", "shaderpacks"
    );

    private final DownloadEngine downloadEngine;
    private final SafeZipExtractor zipExtractor;
    private final BundleExtractor bundleExtractor;
    private final FfmpegInstaller ffmpegInstaller;
    private final McefRuntimeInstaller mcefInstaller;
    private final PathSafetyPolicy pathPolicy;
    private final LocalIntegrityChecker integrityChecker;
    private final DiskSpaceChecker diskSpaceChecker;

    public TransactionStager(
            DownloadEngine downloadEngine,
            SafeZipExtractor zipExtractor,
            FfmpegInstaller ffmpegInstaller,
            PathSafetyPolicy pathPolicy,
            LocalIntegrityChecker integrityChecker
    ) {
        this(downloadEngine, zipExtractor, ffmpegInstaller, pathPolicy, integrityChecker, new DiskSpaceChecker());
    }

    public TransactionStager(
            DownloadEngine downloadEngine,
            SafeZipExtractor zipExtractor,
            FfmpegInstaller ffmpegInstaller,
            PathSafetyPolicy pathPolicy,
            LocalIntegrityChecker integrityChecker,
            DiskSpaceChecker diskSpaceChecker
    ) {
        this.downloadEngine = Objects.requireNonNull(downloadEngine, "downloadEngine");
        this.zipExtractor = Objects.requireNonNull(zipExtractor, "zipExtractor");
        this.bundleExtractor = new BundleExtractor(Objects.requireNonNull(pathPolicy, "pathPolicy"));
        this.ffmpegInstaller = Objects.requireNonNull(ffmpegInstaller, "ffmpegInstaller");
        this.pathPolicy = pathPolicy;
        this.mcefInstaller = new McefRuntimeInstaller(downloadEngine, pathPolicy);
        this.integrityChecker = Objects.requireNonNull(integrityChecker, "integrityChecker");
        this.diskSpaceChecker = Objects.requireNonNull(diskSpaceChecker, "diskSpaceChecker");
    }

    public StagedTransaction stage(
            Path instanceRoot,
            SyncPlan plan,
            LocalState previousState,
            long maxFileBytes,
            ProgressTracker progress
    ) throws IOException {
        return stage(instanceRoot, plan, previousState, maxFileBytes, progress, previousState != null ? previousState.sourceId() : null);
    }

    public StagedTransaction stage(
            Path instanceRoot,
            SyncPlan plan,
            LocalState previousState,
            long maxFileBytes,
            ProgressTracker progress,
            String sourceId
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(plan, "plan");
        Objects.requireNonNull(previousState, "previousState");

        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        if (JournalStore.exists(normalizedRoot)) {
            throw new IOException("Cannot stage a new transaction while an unfinished .chiffon-journal.json exists (FR-5.3)");
        }

        String transactionId = UUID.randomUUID().toString();
        String sanitizedVersion = sanitizeVersionSegment(plan.targetVersion());
        String stagingRelDir = STAGING_ROOT_DIR + "/" + sanitizedVersion + "-" + transactionId;
        Path stagingDir = pathPolicy.resolveInsideTrustedDir(normalizedRoot, stagingRelDir);
        Path stagingFilesDir = pathPolicy.resolveInsideTrustedDir(stagingDir, "files");
        Path stagingArchivesDir = pathPolicy.resolveInsideTrustedDir(stagingDir, "archives");
        Path stagingFfmpegDir = pathPolicy.resolveInsideTrustedDir(stagingDir, "ffmpeg");
        Path stagingMcefDir = pathPolicy.resolveInsideTrustedDir(stagingDir, "mcef");

        // Each transaction owns an isolated staging directory keyed by transactionId so concurrent
        // cleanups never delete another transaction's artifacts.
        cleanNonResumableStagingFiles(stagingDir);
        Files.createDirectories(stagingFilesDir);
        verifySameFileStore(normalizedRoot, stagingDir);

        List<PlannedOperation> directDownloads = new ArrayList<>();
        List<PlannedOperation> zipOps = new ArrayList<>();
        List<PlannedOperation> deleteOps = new ArrayList<>();
        PlannedOperation ffmpegOp = null;
        PlannedOperation mcefInstallOp = null;
        PlannedOperation mcefRemoveOp = null;

        long estimatedKnownDownloadBytes = 0L;
        long estimatedRequiredDiskBytes = 0L;
        for (PlannedOperation op : plan.operations()) {
            switch (op.type()) {
                case ADD, UPDATE -> {
                    directDownloads.add(op);
                    if (op.packFileSpec().sizeBytes() > 0) {
                        estimatedKnownDownloadBytes += op.packFileSpec().sizeBytes();
                        estimatedRequiredDiskBytes += op.packFileSpec().sizeBytes();
                    }
                }
                case EXTRACT_ZIP -> {
                    zipOps.add(op);
                    if (op.packFileSpec().sizeBytes() > 0) {
                        estimatedKnownDownloadBytes += op.packFileSpec().sizeBytes();
                        estimatedRequiredDiskBytes += op.packFileSpec().sizeBytes();
                    }
                }
                case DELETE -> deleteOps.add(op);
                case INSTALL_FFMPEG -> ffmpegOp = op;
                case INSTALL_MCEF_RUNTIME -> {
                    mcefInstallOp = op;
                    McefRuntimeArtifact art = op.mcefRuntimeArtifact();
                    if (art != null) {
                        if (art.archiveBytes().isPresent() && art.archiveBytes().getAsLong() > 0L) {
                            estimatedKnownDownloadBytes += art.archiveBytes().getAsLong();
                            estimatedRequiredDiskBytes += art.archiveBytes().getAsLong();
                        }
                        if (art.uncompressedBytes().isPresent() && art.uncompressedBytes().getAsLong() > 0L) {
                            estimatedRequiredDiskBytes += art.uncompressedBytes().getAsLong();
                        }
                    }
                }
                case REMOVE_MCEF_RUNTIME -> mcefRemoveOp = op;
            }
        }

        // FR-9.7: Pre-flight disk space check with 1.2x safety margin before launching downloads
        if (estimatedRequiredDiskBytes > 0L) {
            diskSpaceChecker.verifySufficientSpace(stagingDir, estimatedRequiredDiskBytes);
        }

        int totalTransferItems = directDownloads.size() + zipOps.size()
                + (ffmpegOp != null ? 1 : 0)
                + (mcefInstallOp != null ? 1 : 0);
        if (progress != null) {
            progress.resetTransferCounters(totalTransferItems, estimatedKnownDownloadBytes > 0L ? estimatedKnownDownloadBytes : -1L);
            progress.setPhase(SyncPhase.STAGING_DOWNLOADS, "Staging downloads for " + plan.targetVersion());
        }

        boolean committedJournal = false;
        try {
            List<JournalOperation> journalOps = new ArrayList<>();
            long totalStagedBytes = 0L;

            // 1a. Generic sharded bundle download & verified extraction with transparent single-file fallback
            BundleSelectionPlanner.BundleDownloadPlan bundlePlan = BundleSelectionPlanner.plan(
                    directDownloads,
                    plan.availableBundles()
            );
            List<PlannedOperation> effectiveDirectDownloads = new ArrayList<>(bundlePlan.individualOperations());
            if (bundlePlan.usesAnyBundle()) {
                Path stagingBundlesDir = pathPolicy.resolveInsideTrustedDir(stagingDir, "bundles");
                pathPolicy.verifyDirectoryNotSymlink(stagingBundlesDir);
                Files.createDirectories(stagingBundlesDir);

                for (BundleSelectionPlanner.SelectedBundle selected : bundlePlan.selectedBundles()) {
                    BundleSpec bundle = selected.bundle();
                    Path bundleArchiveDest = pathPolicy.resolveInsideTrustedDir(stagingBundlesDir, bundle.id() + ".zip");
                    List<URI> bundleMirrors = resolveMirrorUrls(plan.mirrorBaseUris(), bundle.path());
                    String authPath = HandshakeDownloadAuthorizer.extractFilesObjectPath(bundle.url());
                    DownloadRequest bundleReq = new DownloadRequest(
                            bundle.path(),
                            bundle.url(),
                            bundleMirrors,
                            bundleArchiveDest,
                            HashAlgorithm.SHA256,
                            bundle.sha256(),
                            Math.max(maxFileBytes, bundle.sizeBytes()),
                            authPath != null ? authPath : bundle.path(),
                            bundle.sizeBytes()
                    );

                    boolean bundleSucceeded = false;
                    try {
                        DownloadResult bundleRes = downloadEngine.download(bundleReq, progress);
                        List<BundleExtractor.RequestedEntry> reqEntries = new ArrayList<>(selected.matchedOperations().size());
                        for (PlannedOperation op : selected.matchedOperations()) {
                            reqEntries.add(new BundleExtractor.RequestedEntry(
                                    op.targetRelativePath(),
                                    op.hashAlgorithm(),
                                    op.expectedHash(),
                                    op.packFileSpec().preserve()
                            ));
                        }
                        BundleExtractor.ExtractionResult extracted = bundleExtractor.verifyAndExtractSelected(
                                bundleRes.destination(),
                                bundle,
                                normalizedRoot,
                                stagingFilesDir,
                                reqEntries
                        );
                        totalStagedBytes += bundleRes.bytesDownloaded();
                        for (BundleExtractor.ExtractedFile ef : extracted.extractedFiles()) {
                            String stagedRel = toRelativePosix(normalizedRoot, ef.stagedFile());
                            journalOps.add(new JournalOperation(
                                    JournalOperation.Type.REPLACE,
                                    ef.targetRelativePath(),
                                    stagedRel,
                                    ef.verifiedAlgorithm(),
                                    ef.verifiedHash(),
                                    ef.sizeBytes(),
                                    null
                            ));
                        }
                        bundleSucceeded = true;
                    } catch (SecurityPolicyException spe) {
                        // Never silently swallow path traversal / symlink / protected-path violations!
                        throw spe;
                    } catch (IOException | RuntimeException bundleFailure) {
                        // Corrupt or unavailable bundle archive: transparently fall back to individual verified downloads
                        effectiveDirectDownloads.addAll(selected.matchedOperations());
                    } finally {
                        AtomicFileOps.deleteQuietly(bundleArchiveDest);
                    }
                    if (!bundleSucceeded) {
                        // Fallback operations already appended to effectiveDirectDownloads
                    }
                }
            }

            // 1b. Concurrent download of remaining direct files + dense zip archives
            List<DownloadRequest> requests = new ArrayList<>(effectiveDirectDownloads.size() + zipOps.size());
            Map<String, PlannedOperation> directOpByLabel = new LinkedHashMap<>();
            for (PlannedOperation op : effectiveDirectDownloads) {
                Path stagedDest = pathPolicy.resolveInsideTrustedDir(stagingFilesDir, op.targetRelativePath());
                String authPath = HandshakeDownloadAuthorizer.extractFilesObjectPath(op.packFileSpec().primaryUrl());
                requests.add(new DownloadRequest(
                        op.targetRelativePath(),
                        op.packFileSpec().primaryUrl(),
                        op.packFileSpec().mirrorUrls(),
                        stagedDest,
                        op.hashAlgorithm(),
                        op.expectedHash(),
                        maxFileBytes,
                        authPath != null ? authPath : op.targetRelativePath(),
                        op.packFileSpec().sizeBytes()
                ));
                directOpByLabel.put(op.targetRelativePath(), op);
            }

            Map<String, Path> archiveFileByLabel = new LinkedHashMap<>();
            Map<String, PlannedOperation> zipOpByLabel = new LinkedHashMap<>();
            for (int i = 0; i < zipOps.size(); i++) {
                PlannedOperation op = zipOps.get(i);
                pathPolicy.verifyDirectoryNotSymlink(stagingArchivesDir);
                Files.createDirectories(stagingArchivesDir);
                Path archiveDest = pathPolicy.resolveInsideTrustedDir(stagingArchivesDir, "archive-" + i + ".zip");
                String authPath = HandshakeDownloadAuthorizer.extractFilesObjectPath(op.packFileSpec().primaryUrl());
                requests.add(new DownloadRequest(
                        op.targetRelativePath(),
                        op.packFileSpec().primaryUrl(),
                        op.packFileSpec().mirrorUrls(),
                        archiveDest,
                        op.hashAlgorithm(),
                        op.expectedHash(),
                        maxFileBytes,
                        authPath != null ? authPath : op.targetRelativePath(),
                        op.packFileSpec().sizeBytes()
                ));
                archiveFileByLabel.put(op.targetRelativePath(), archiveDest);
                zipOpByLabel.put(op.targetRelativePath(), op);
            }

            List<DownloadResult> downloadResults = downloadEngine.downloadAll(requests, progress);
            if (downloadResults.size() != requests.size()) {
                throw new IOException("下载结果数量不完整（期望 " + requests.size() + "，实际 " + downloadResults.size() + "），请重试");
            }
            Map<String, DownloadResult> resultByLabel = new LinkedHashMap<>();
            for (DownloadResult res : downloadResults) {
                if (res == null) {
                    throw new IOException("下载阶段返回空结果，暂存不完整，请重试");
                }
                resultByLabel.put(res.label(), res);
                totalStagedBytes += res.bytesDownloaded();
            }

            // Add REPLACE journal entries for direct files
            for (PlannedOperation op : effectiveDirectDownloads) {
                DownloadResult res = resultByLabel.get(op.targetRelativePath());
                if (res == null || res.destination() == null || !Files.isRegularFile(res.destination(), LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("文件 " + op.targetRelativePath() + " 下载不完整（暂存文件缺失），请重试");
                }
                String stagedRel = toRelativePosix(normalizedRoot, res.destination());
                journalOps.add(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        op.targetRelativePath(),
                        stagedRel,
                        op.hashAlgorithm(),
                        op.expectedHash(),
                        res.bytesDownloaded(),
                        null
                ));
            }

            // 2. Verify & safely extract ZIP resources into stagingFilesDir (D11)
            if (!zipOps.isEmpty()) {
                if (progress != null) {
                    progress.setPhase(SyncPhase.EXTRACTING_ARCHIVES, "Extracting verified ZIP archives");
                }
                Set<String> perFileExtractedPaths = new HashSet<>();
                Set<String> perFileTouchedExtractDirs = new HashSet<>();
                Path stagingExtractManifestsDir = pathPolicy.resolveInsideTrustedDir(stagingDir, "extract-manifests");

                for (int zipIdx = 0; zipIdx < zipOps.size(); zipIdx++) {
                    PlannedOperation op = zipOps.get(zipIdx);
                    DownloadResult archiveRes = resultByLabel.get(op.targetRelativePath());
                    Path archiveFile = archiveFileByLabel.get(op.targetRelativePath());
                    if (archiveRes == null || archiveFile == null || !Files.isRegularFile(archiveFile, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("归档文件 " + op.targetRelativePath() + " 下载不完整（暂存文件缺失），请重试");
                    }
                    String extractDir = op.packFileSpec().extractDir();
                    boolean useDirCommit = canUseDirectoryLevelCommit(extractDir, zipOps, zipIdx, directDownloads, deleteOps);

                    if (useDirCommit) {
                        Path stagedExtractRoot = pathPolicy.resolveInsideTrustedDir(stagingDir, "extract-" + zipIdx);
                        List<SafeZipExtractor.ExtractedEntry> extractedEntries = zipExtractor.verifyAndExtract(
                                archiveFile,
                                op.hashAlgorithm(),
                                op.expectedHash(),
                                normalizedRoot,
                                stagedExtractRoot,
                                extractDir,
                                maxFileBytes
                        );
                        Path stagedExtractDir = pathPolicy.resolveInsideTrustedDir(stagedExtractRoot, extractDir);
                        Files.createDirectories(stagedExtractDir);

                        List<ExtractDirManifest.FileEntry> manifestEntries = new ArrayList<>(extractedEntries.size());
                        long extractedTotalBytes = 0L;
                        for (SafeZipExtractor.ExtractedEntry entry : extractedEntries) {
                            manifestEntries.add(new ExtractDirManifest.FileEntry(
                                    entry.targetRelativePath(),
                                    entry.sha256(),
                                    entry.sizeBytes()
                            ));
                            extractedTotalBytes += entry.sizeBytes();
                        }

                        Map<String, ExtractDirManifest.PreviousHash> prevManagedUnderDir = new LinkedHashMap<>();
                        if (plan.stateWasValid()) {
                            String dirPrefix = extractDir + "/";
                            for (Map.Entry<String, ManagedFileRecord> prev : previousState.managedFiles().entrySet()) {
                                if (prev.getKey().startsWith(dirPrefix)) {
                                    prevManagedUnderDir.put(
                                            prev.getKey(),
                                            new ExtractDirManifest.PreviousHash(prev.getValue().hashFormat(), prev.getValue().hash())
                                    );
                                }
                            }
                        }

                        ExtractDirManifest dirManifest = new ExtractDirManifest(
                                extractDir,
                                plan.stateWasValid(),
                                manifestEntries,
                                prevManagedUnderDir
                        );
                        byte[] manifestBytes = dirManifest.toJsonBytes();
                        String manifestSha256 = HashUtil.sha256Hex(manifestBytes);
                        Files.createDirectories(stagingExtractManifestsDir);
                        Path manifestFile = pathPolicy.resolveInsideTrustedDir(stagingExtractManifestsDir, "dir-" + zipIdx + ".json");
                        AtomicFileOps.writeAtomically(manifestFile, manifestBytes);

                        journalOps.add(new JournalOperation(
                                JournalOperation.Type.REPLACE_DIR,
                                extractDir,
                                toRelativePosix(normalizedRoot, stagedExtractDir),
                                HashAlgorithm.SHA256,
                                manifestSha256,
                                extractedTotalBytes,
                                null,
                                toRelativePosix(normalizedRoot, manifestFile)
                        ));
                    } else {
                        perFileTouchedExtractDirs.add(extractDir);
                        List<SafeZipExtractor.ExtractedEntry> extractedEntries = zipExtractor.verifyAndExtract(
                                archiveFile,
                                op.hashAlgorithm(),
                                op.expectedHash(),
                                normalizedRoot,
                                stagingFilesDir,
                                extractDir,
                                maxFileBytes
                        );
                        for (SafeZipExtractor.ExtractedEntry entry : extractedEntries) {
                            perFileExtractedPaths.add(entry.targetRelativePath());
                            String stagedRel = toRelativePosix(normalizedRoot, entry.stagedFile());
                            journalOps.add(new JournalOperation(
                                    JournalOperation.Type.REPLACE,
                                    entry.targetRelativePath(),
                                    stagedRel,
                                    HashAlgorithm.SHA256,
                                    entry.sha256(),
                                    entry.sizeBytes(),
                                    null
                            ));
                        }
                    }
                    AtomicFileOps.deleteQuietly(archiveFile);
                }

                // Safe cleanup for stale files previously extracted inside per-file touchedExtractDirs (FR-9.5, FR-9.6)
                if (plan.stateWasValid() && !perFileTouchedExtractDirs.isEmpty()) {
                    for (Map.Entry<String, ManagedFileRecord> prev : previousState.managedFiles().entrySet()) {
                        String oldPath = prev.getKey();
                        if (perFileExtractedPaths.contains(oldPath)) {
                            continue;
                        }
                        if (isUnderAnyDir(oldPath, perFileTouchedExtractDirs)) {
                            Path localFile = pathPolicy.resolveManagedFile(normalizedRoot, oldPath);
                            if (Files.exists(localFile, LinkOption.NOFOLLOW_LINKS)
                                    && integrityChecker.matchesRecordedHashOnDisk(localFile, prev.getValue())) {
                                journalOps.add(new JournalOperation(
                                        JournalOperation.Type.DELETE,
                                        oldPath,
                                        null,
                                        prev.getValue().hashFormat(),
                                        prev.getValue().hash(),
                                        0L,
                                        null
                                ));
                            }
                        }
                    }
                }
            }

            // 3. Stage FFmpeg runtime binary if needed (FR-6.1~6.6)
            Optional<InstalledFfmpegRecord> retainedFfmpeg = previousState.ffmpeg();
            if (ffmpegOp != null) {
                if (progress != null) {
                    progress.setPhase(SyncPhase.PREPARING_FFMPEG, "Preparing FFmpeg runtime");
                }
                FfmpegInstaller.StagedFfmpeg stagedFfmpeg = ffmpegInstaller.stage(
                        normalizedRoot,
                        stagingFfmpegDir,
                        plan.platform(),
                        ffmpegOp.ffmpegArtifact(),
                        maxFileBytes,
                        progress
                );
                totalStagedBytes += stagedFfmpeg.sizeBytes();
                String stagedRel = toRelativePosix(normalizedRoot, stagedFfmpeg.stagedBinaryFile());
                journalOps.add(new JournalOperation(
                        JournalOperation.Type.REPLACE_EXECUTABLE,
                        stagedFfmpeg.targetRelativePath(),
                        stagedRel,
                        HashAlgorithm.SHA256,
                        stagedFfmpeg.binarySha256(),
                        stagedFfmpeg.sizeBytes(),
                        stagedFfmpeg.version()
                ));
                retainedFfmpeg = Optional.empty();
            }

            // 3b. Stage MCEF runtime install or safe transactional removal
            Optional<InstalledMcefRuntimeRecord> retainedMcefRuntime = previousState.mcefRuntime();
            if (mcefInstallOp != null) {
                McefRuntimeArtifact artifact = mcefInstallOp.mcefRuntimeArtifact();
                McefRuntimeInstaller.StagedMcefRuntime stagedMcef = mcefInstaller.stage(
                        normalizedRoot,
                        stagingMcefDir,
                        plan.platform(),
                        artifact,
                        maxFileBytes,
                        progress
                );
                totalStagedBytes += stagedMcef.totalExtractedBytes();

                List<McefRuntimeCommitManifest.FileEntry> manifestEntries = new ArrayList<>(stagedMcef.extractedFiles().size());
                for (McefArchiveExtractor.ExtractedRuntimeFile ef : stagedMcef.extractedFiles()) {
                    manifestEntries.add(new McefRuntimeCommitManifest.FileEntry(
                            ef.relativeSubpath(),
                            ef.targetRelativePath(),
                            ef.sha256(),
                            ef.sizeBytes(),
                            ef.posixExecutable()
                    ));
                }

                String stagedChecksumRel = stagedMcef.stagedChecksumFile() != null
                        ? toRelativePosix(normalizedRoot, stagedMcef.stagedChecksumFile())
                        : null;
                McefRuntimeCommitManifest commitManifest = new McefRuntimeCommitManifest(
                        McefRuntimeCommitManifest.Action.INSTALL,
                        artifact.version(),
                        plan.platform().manifestKey(),
                        artifact.group().orElse(null),
                        artifact.targetDir(),
                        artifact.checksumFile().orElse(null),
                        stagedChecksumRel,
                        stagedMcef.checksumFileSha256(),
                        artifact.archiveSha256(),
                        artifact.requiredFiles(),
                        manifestEntries,
                        List.of(),
                        artifact.manageMcefProperties(),
                        artifact.fallbackMirror().map(Object::toString).orElse(null)
                );
                byte[] manifestBytes = commitManifest.toJsonBytes();
                String manifestSha256 = HashUtil.sha256Hex(manifestBytes);
                Path manifestFile = pathPolicy.resolveInsideTrustedDir(stagingMcefDir, "commit-manifest.json");
                AtomicFileOps.writeAtomically(manifestFile, manifestBytes);

                journalOps.add(new JournalOperation(
                        JournalOperation.Type.REPLACE_MCEF_DIR,
                        artifact.targetDir(),
                        toRelativePosix(normalizedRoot, stagedMcef.stagedRuntimeDir()),
                        HashAlgorithm.SHA256,
                        manifestSha256,
                        stagedMcef.totalExtractedBytes(),
                        null,
                        toRelativePosix(normalizedRoot, manifestFile)
                ));

                if (stagedMcef.stagedPropertiesFile() != null) {
                    journalOps.add(new JournalOperation(
                            JournalOperation.Type.UPDATE_MCEF_PROPERTIES,
                            McefPlatformSpec.MCEF_PROPERTIES_PATH,
                            toRelativePosix(normalizedRoot, stagedMcef.stagedPropertiesFile()),
                            HashAlgorithm.SHA256,
                            stagedMcef.propertiesFileSha256(),
                            stagedMcef.propertiesFileSize(),
                            null
                    ));
                }
                retainedMcefRuntime = Optional.empty();
            } else if (mcefRemoveOp != null) {
                InstalledMcefRuntimeRecord existing = mcefRemoveOp.mcefRuntimeToRemove();
                Files.createDirectories(stagingMcefDir);
                pathPolicy.verifyDirectoryNotSymlink(stagingMcefDir);

                McefRuntimeCommitManifest removeManifest = new McefRuntimeCommitManifest(
                        McefRuntimeCommitManifest.Action.REMOVE,
                        existing.version(),
                        existing.platform(),
                        existing.groupId(),
                        existing.targetDir(),
                        existing.checksumFile(),
                        null,
                        null,
                        existing.archiveSha256(),
                        existing.requiredFiles(),
                        List.of(),
                        existing.managedFiles(),
                        existing.managedProperties(),
                        existing.fallbackMirror()
                );
                byte[] manifestBytes = removeManifest.toJsonBytes();
                String manifestSha256 = HashUtil.sha256Hex(manifestBytes);
                Path manifestFile = pathPolicy.resolveInsideTrustedDir(stagingMcefDir, "remove-manifest.json");
                AtomicFileOps.writeAtomically(manifestFile, manifestBytes);

                journalOps.add(new JournalOperation(
                        JournalOperation.Type.DELETE_MCEF_RUNTIME,
                        existing.targetDir(),
                        null,
                        HashAlgorithm.SHA256,
                        manifestSha256,
                        0L,
                        null,
                        toRelativePosix(normalizedRoot, manifestFile)
                ));

                if (existing.managedProperties()) {
                    Path liveProps = pathPolicy.resolveMcefPropertiesFile(normalizedRoot);
                    Optional<java.net.URI> fallbackUri = Optional.empty();
                    if (existing.fallbackMirror() != null && !existing.fallbackMirror().isBlank()) {
                        try {
                            fallbackUri = Optional.of(java.net.URI.create(existing.fallbackMirror()));
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                    Optional<byte[]> resetBytes = McefPropertiesEditor.renderResetSkipDownloadBytes(liveProps, fallbackUri);
                    if (resetBytes.isPresent()) {
                        Path stagedProps = pathPolicy.resolveInsideTrustedDir(stagingMcefDir, "mcef-reset.properties");
                        AtomicFileOps.writeAtomically(stagedProps, resetBytes.get());
                        journalOps.add(new JournalOperation(
                                JournalOperation.Type.UPDATE_MCEF_PROPERTIES,
                                McefPlatformSpec.MCEF_PROPERTIES_PATH,
                                toRelativePosix(normalizedRoot, stagedProps),
                                HashAlgorithm.SHA256,
                                HashUtil.sha256Hex(resetBytes.get()),
                                resetBytes.get().length,
                                null
                        ));
                    }
                }
                retainedMcefRuntime = Optional.empty();
            }

            // 4. Append planned safe DELETE operations
            for (PlannedOperation del : deleteOps) {
                journalOps.add(new JournalOperation(
                        JournalOperation.Type.DELETE,
                        del.targetRelativePath(),
                        null,
                        del.hashAlgorithm(),
                        del.expectedHash(),
                        0L,
                        null
                ));
            }

            // 5. Mandatory pre-journal staging completeness & hash verification gate (P0-1)
            // Guarantee EVERY staged file exists and matches its expected cryptographic hash BEFORE
            // writing .chiffon-journal.json. If anything is missing/corrupted, abort cleanly without writing journal.
            verifyAllStagedOperationsBeforeJournal(normalizedRoot, journalOps);

            // 6. Persist durable journal with fsync (FR-5.6)
            if (progress != null) {
                progress.setPhase(SyncPhase.WRITING_JOURNAL, "Writing transaction journal");
            }
            TransactionJournal journal = new TransactionJournal(
                    TransactionJournal.CURRENT_SCHEMA_VERSION,
                    transactionId,
                    plan.targetVersion(),
                    plan.platform().manifestKey(),
                    plan.indexHash(),
                    plan.keyId(),
                    Instant.now(),
                    0,
                    stagingRelDir,
                    journalOps,
                    plan.retainedManagedFiles(),
                    retainedFfmpeg,
                    sourceId,
                    plan.backupMoves(),
                    retainedMcefRuntime
            );
            JournalStore.save(normalizedRoot, journal);
            committedJournal = true;

            ChangeSummary updatedSummary = plan.summary().withTotalBytes(totalStagedBytes);
            if (progress != null) {
                progress.setChangeSummary(updatedSummary);
            }
            return new StagedTransaction(
                    journal,
                    JournalStore.journalFilePath(normalizedRoot),
                    stagingDir,
                    updatedSummary,
                    totalStagedBytes
            );
        } finally {
            if (!committedJournal) {
                // FR-5.2 & FR-9.4 / A7: abort cleanly and leave live instance untouched,
                // keeping only valid resumable .chiffon-resume-*.part files for large-file Range resume
                cleanNonResumableStagingFiles(stagingDir);
                deleteEmptyDirectoriesQuietly(stagingDir);
            }
        }
    }

    private static List<URI> resolveMirrorUrls(List<URI> mirrorBaseUris, String relativePath) {
        if (mirrorBaseUris == null || mirrorBaseUris.isEmpty()) {
            return List.of();
        }
        List<URI> mirrors = new ArrayList<>(mirrorBaseUris.size());
        for (URI base : mirrorBaseUris) {
            mirrors.add(PackUrlEncoder.resolveRelative(base, relativePath));
        }
        return mirrors;
    }

    private static void cleanNonResumableStagingFiles(Path stagingDir) {
        if (Files.notExists(stagingDir)) {
            return;
        }
        try (var stream = Files.walk(stagingDir)) {
            List<Path> paths = stream.sorted(java.util.Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                if (p.equals(stagingDir)) {
                    continue;
                }
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    String name = p.getFileName().toString();
                    if (name.startsWith(".chiffon-resume-") && name.endsWith(".part")) {
                        continue;
                    }
                    AtomicFileOps.deleteQuietly(p);
                } else if (Files.isSymbolicLink(p)) {
                    AtomicFileOps.deleteQuietly(p);
                } else if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                    try (var dirStream = Files.list(p)) {
                        if (dirStream.findAny().isEmpty()) {
                            AtomicFileOps.deleteQuietly(p);
                        }
                    } catch (IOException ignored) {
                    }
                }
            }
        } catch (IOException ignored) {
        }
    }

    private static void deleteEmptyDirectoriesQuietly(Path dir) {
        if (Files.notExists(dir)) {
            return;
        }
        try (var dirStream = Files.list(dir)) {
            if (dirStream.findAny().isEmpty()) {
                AtomicFileOps.deleteQuietly(dir);
            }
        } catch (IOException ignored) {
        }
    }

    private static void verifySameFileStore(Path instanceRoot, Path stagingDir) throws IOException {
        try {
            FileStore rootStore = Files.getFileStore(instanceRoot);
            FileStore stagingStore = Files.getFileStore(stagingDir);
            if (!rootStore.equals(stagingStore)) {
                throw new IOException("Staging directory " + stagingDir
                        + " is not on the same filesystem/volume as instance root " + instanceRoot + " (FR-5.1)");
            }
        } catch (UnsupportedOperationException | SecurityException ignored) {
            // Some virtual filesystems do not support FileStore comparison; stagingDir is already inside instanceRoot
        }
    }

    private static String toRelativePosix(Path root, Path child) {
        Path rel = root.relativize(child.toAbsolutePath().normalize());
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rel.getNameCount(); i++) {
            if (i > 0) {
                sb.append('/');
            }
            sb.append(rel.getName(i));
        }
        return sb.toString();
    }

    private static String sanitizeVersionSegment(String version) {
        StringBuilder sb = new StringBuilder(version.length());
        for (int i = 0; i < version.length(); i++) {
            char ch = version.charAt(i);
            boolean safe = (ch >= 'a' && ch <= 'z')
                    || (ch >= 'A' && ch <= 'Z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '.' || ch == '-' || ch == '_';
            sb.append(safe ? ch : '_');
        }
        String sanitized = sb.toString();
        if (sanitized.isEmpty() || ".".equals(sanitized) || "..".equals(sanitized)) {
            return "staged";
        }
        return sanitized;
    }

    private void verifyAllStagedOperationsBeforeJournal(Path normalizedRoot, List<JournalOperation> journalOps)
            throws IOException {
        for (JournalOperation op : journalOps) {
            if (op.type() == JournalOperation.Type.DELETE) {
                continue;
            }
            if (op.type() == JournalOperation.Type.DELETE_MCEF_RUNTIME) {
                Path manifestFile = pathPolicy.resolveInsideTrustedDir(normalizedRoot, op.manifestRelativePath());
                if (!Files.isRegularFile(manifestFile, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("MCEF 运行时卸载清单缺失（" + op.targetRelativePath() + "），请重试");
                }
                McefRuntimeCommitManifest.loadAndVerify(manifestFile, op.expectedHash());
                continue;
            }
            if (op.type() == JournalOperation.Type.REPLACE_MCEF_DIR) {
                Path stagedDir = pathPolicy.resolveInsideTrustedDir(normalizedRoot, op.stagedRelativePath());
                Path manifestFile = pathPolicy.resolveInsideTrustedDir(normalizedRoot, op.manifestRelativePath());
                if (!Files.isDirectory(stagedDir, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("MCEF 暂存目录缺失（" + op.targetRelativePath() + "），请重试");
                }
                if (!Files.isRegularFile(manifestFile, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("MCEF 暂存清单缺失（" + op.targetRelativePath() + "），请重试");
                }
                McefRuntimeCommitManifest manifest = McefRuntimeCommitManifest.loadAndVerify(manifestFile, op.expectedHash());
                for (McefRuntimeCommitManifest.FileEntry entry : manifest.entries()) {
                    Path stagedFile = pathPolicy.resolveInsideTrustedDir(stagedDir, entry.relativeSubpath());
                    if (!Files.isRegularFile(stagedFile, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("MCEF 运行时文件 " + entry.targetRelativePath() + " 暂存缺失，请重试");
                    }
                    String actual = HashUtil.sha256Hex(stagedFile);
                    if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                        throw new IOException("MCEF 运行时文件 " + entry.targetRelativePath()
                                + " 暂存校验失败（expected=" + entry.sha256() + ", actual=" + actual + "），请重试");
                    }
                }
                if (manifest.stagedChecksumPath() != null && manifest.checksumFileSha256() != null) {
                    Path stagedCs = pathPolicy.resolveInsideTrustedDir(normalizedRoot, manifest.stagedChecksumPath());
                    if (!Files.isRegularFile(stagedCs, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("MCEF 校验标记暂存文件缺失，请重试");
                    }
                    String actualCs = HashUtil.sha256Hex(stagedCs);
                    if (!HashUtil.constantTimeEqualsHex(manifest.checksumFileSha256(), actualCs)) {
                        throw new IOException("MCEF 校验标记暂存哈希不匹配，请重试");
                    }
                }
                continue;
            }
            if (op.type() == JournalOperation.Type.REPLACE_DIR) {
                Path stagedDir = pathPolicy.resolveInsideTrustedDir(normalizedRoot, op.stagedRelativePath());
                Path manifestFile = pathPolicy.resolveInsideTrustedDir(normalizedRoot, op.manifestRelativePath());
                if (!Files.isDirectory(stagedDir, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("暂存目录缺失（" + op.targetRelativePath() + "），请重试");
                }
                if (!Files.isRegularFile(manifestFile, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("暂存目录清单缺失（" + op.targetRelativePath() + "），请重试");
                }
                ExtractDirManifest manifest = ExtractDirManifest.loadAndVerify(manifestFile, op.expectedHash());
                String prefix = manifest.extractDir() + "/";
                for (ExtractDirManifest.FileEntry entry : manifest.entries()) {
                    if (!entry.targetRelativePath().startsWith(prefix)) {
                        throw new IOException("暂存目录条目越界（" + entry.targetRelativePath() + "），请重试");
                    }
                    String subRel = entry.targetRelativePath().substring(prefix.length());
                    Path stagedFile = pathPolicy.resolveInsideTrustedDir(stagedDir, subRel);
                    if (!Files.isRegularFile(stagedFile, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("文件 " + entry.targetRelativePath() + " 解压不完整（暂存文件缺失），请重试");
                    }
                    String actual = HashUtil.sha256Hex(stagedFile);
                    if (!HashUtil.constantTimeEqualsHex(entry.sha256(), actual)) {
                        throw new IOException("文件 " + entry.targetRelativePath()
                                + " 暂存校验失败（expected=" + entry.sha256() + ", actual=" + actual + "），请重试");
                    }
                }
                continue;
            }
            Path stagedFile = pathPolicy.resolveInsideTrustedDir(normalizedRoot, op.stagedRelativePath());
            if (!Files.isRegularFile(stagedFile, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("文件 " + op.targetRelativePath() + " 下载不完整（暂存文件缺失），请重试");
            }
            String actualHash = HashUtil.hashHex(op.hashFormat(), stagedFile);
            if (!HashUtil.constantTimeEqualsHex(op.expectedHash(), actualHash)) {
                throw new IOException("文件 " + op.targetRelativePath()
                        + " 暂存校验失败（expected=" + op.expectedHash() + ", actual=" + actualHash + "），请重试");
            }
        }
    }

    private static boolean canUseDirectoryLevelCommit(
            String extractDir,
            List<PlannedOperation> allZipOps,
            int currentZipIndex,
            List<PlannedOperation> directDownloads,
            List<PlannedOperation> deleteOps
    ) {
        if (extractDir == null || extractDir.isBlank()) {
            return false;
        }
        String normDir = extractDir.replace('\\', '/');
        String lowerDir = normDir.toLowerCase(java.util.Locale.ROOT);
        if (SHARED_STANDARD_ROOT_DIRS.contains(lowerDir)) {
            return false;
        }
        String prefix = normDir + "/";
        for (int j = 0; j < allZipOps.size(); j++) {
            if (j == currentZipIndex) {
                continue;
            }
            String other = allZipOps.get(j).packFileSpec().extractDir();
            if (other == null) {
                continue;
            }
            String otherNorm = other.replace('\\', '/');
            if (otherNorm.equalsIgnoreCase(normDir)
                    || otherNorm.toLowerCase(java.util.Locale.ROOT).startsWith(lowerDir + "/")
                    || lowerDir.startsWith(otherNorm.toLowerCase(java.util.Locale.ROOT) + "/")) {
                return false;
            }
        }
        for (PlannedOperation direct : directDownloads) {
            if (direct.targetRelativePath().equalsIgnoreCase(normDir)
                    || direct.targetRelativePath().toLowerCase(java.util.Locale.ROOT).startsWith(lowerDir + "/")) {
                return false;
            }
        }
        for (PlannedOperation del : deleteOps) {
            if (del.targetRelativePath().equalsIgnoreCase(normDir)
                    || del.targetRelativePath().toLowerCase(java.util.Locale.ROOT).startsWith(lowerDir + "/")) {
                return false;
            }
        }
        return true;
    }

    private static boolean isUnderAnyDir(String relPath, Set<String> dirs) {
        for (String dir : dirs) {
            if (relPath.startsWith(dir + "/")) {
                return true;
            }
        }
        return false;
    }
}
