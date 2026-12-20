package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.mcef.McefRuntimeInstaller;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.security.FfmpegBinaryAllowance;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.InstalledFfmpegRecord;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.StateLoadResult;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Phase 1 ({@code plan}) of the two-phase update transaction (FR-5.1, FR-9.3, FR-9.5, FR-9.6, FR-9.10, FR-9.13).
 *
 * <p>Computes an immutable {@link SyncPlan} with a {@link ChangeSummary} and detailed operations list
 * without mutating any file on disk. Safe cleanup strictly deletes ONLY files recorded as managed by this
 * updater whose local hash is unchanged; corrupt/missing state disables all deletions (FR-9.6).
 */
public final class SyncPlanner {
    private final PathSafetyPolicy pathPolicy;
    private final LocalIntegrityChecker integrityChecker;

    public SyncPlanner(PathSafetyPolicy pathPolicy, LocalIntegrityChecker integrityChecker) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        this.integrityChecker = Objects.requireNonNull(integrityChecker, "integrityChecker");
    }

    public SyncPlan plan(
            Path instanceRoot,
            String targetVersion,
            RuntimePlatform platform,
            String indexHash,
            String keyId,
            List<PackFileSpec> desiredFiles,
            Optional<FfmpegArtifact> ffmpegArtifact,
            StateLoadResult stateLoadResult,
            boolean repairMode
    ) throws IOException {
        return plan(
                instanceRoot,
                targetVersion,
                platform,
                indexHash,
                keyId,
                desiredFiles,
                ffmpegArtifact,
                stateLoadResult,
                repairMode,
                Optional.empty()
        );
    }

    public SyncPlan plan(
            Path instanceRoot,
            String targetVersion,
            RuntimePlatform platform,
            String indexHash,
            String keyId,
            List<PackFileSpec> desiredFiles,
            Optional<FfmpegArtifact> ffmpegArtifact,
            StateLoadResult stateLoadResult,
            boolean repairMode,
            Optional<McefRuntimeArtifact> mcefRuntimeArtifact
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(targetVersion, "targetVersion");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(indexHash, "indexHash");
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(desiredFiles, "desiredFiles");
        Objects.requireNonNull(ffmpegArtifact, "ffmpegArtifact");
        Objects.requireNonNull(stateLoadResult, "stateLoadResult");
        mcefRuntimeArtifact = Objects.requireNonNullElse(mcefRuntimeArtifact, Optional.empty());

        LocalState state = stateLoadResult.state();
        List<PlannedOperation> operations = new ArrayList<>();
        Map<String, ManagedFileRecord> retainedManagedFiles = new LinkedHashMap<>();

        int addedCount = 0;
        int updatedCount = 0;
        int removedCount = 0;
        int preservedCount = 0;
        int upToDateCount = 0;
        int skippedUserModifiedCount = 0;
        boolean ffmpegChanged = false;

        Set<String> desiredDirectPaths = new HashSet<>();
        Map<String, String> desiredDirectByFoldedPath = new HashMap<>();
        Set<String> activeExtractDirs = new HashSet<>();

        for (PackFileSpec spec : desiredFiles) {
            if (spec.extractZip()) {
                pathPolicy.enforceNotProtectedPath(spec.relativePath());
                String extractDir = spec.extractDir();
                if (extractDir != null) {
                    pathPolicy.enforceNotProtectedPath(extractDir);
                }
                activeExtractDirs.add(extractDir);
                boolean needsExtract = evaluateExtractZip(
                        instanceRoot,
                        spec,
                        indexHash,
                        state,
                        repairMode,
                        retainedManagedFiles
                );
                if (needsExtract) {
                    boolean hadAnyPrevious = hasAnyManagedUnderPrefix(state, extractDir + "/");
                    operations.add(hadAnyPrevious
                            ? PlannedOperation.update(spec, "Extractable ZIP archive updated or modified")
                            : PlannedOperation.add(spec, "Extractable ZIP archive missing"));
                    if (hadAnyPrevious) {
                        updatedCount++;
                    } else {
                        addedCount++;
                    }
                } else {
                    upToDateCount++;
                }
                continue;
            }

            String foldedDirect = Normalizer.normalize(spec.relativePath(), Normalizer.Form.NFC).toLowerCase(Locale.ROOT);
            String conflictingDirect = desiredDirectByFoldedPath.putIfAbsent(foldedDirect, spec.relativePath());
            if (conflictingDirect != null) {
                throw new IllegalArgumentException(
                        "Conflicting manifest target paths map to the same disk path: '"
                                + conflictingDirect + "' and '" + spec.relativePath() + "'");
            }
            desiredDirectPaths.add(spec.relativePath());
            Path localFile = pathPolicy.resolveManagedFile(instanceRoot, spec.relativePath());
            ManagedFileRecord cached = state.managedFiles().get(spec.relativePath());

            LocalIntegrityChecker.CheckResult check = integrityChecker.checkManagedFile(
                    localFile,
                    spec.hashFormat(),
                    spec.expectedHash(),
                    spec.preserve(),
                    cached,
                    repairMode
            );

            switch (check.verdict()) {
                case MISSING -> {
                    operations.add(PlannedOperation.add(spec, "File missing locally"));
                    addedCount++;
                }
                case HASH_MISMATCH -> {
                    operations.add(PlannedOperation.update(spec, "Local file differs from signed manifest hash"));
                    updatedCount++;
                }
                case PRESERVED -> {
                    preservedCount++;
                    if (cached != null) {
                        retainedManagedFiles.put(spec.relativePath(), cached);
                    }
                }
                case CACHE_HIT, HASH_MATCH -> {
                    upToDateCount++;
                    if (check.refreshedRecord() != null) {
                        retainedManagedFiles.put(spec.relativePath(), check.refreshedRecord());
                    }
                }
            }
        }

        // Evaluate FFmpeg runtime binary (FR-6.1~6.5, A16, A17)
        if (ffmpegArtifact.isPresent()) {
            FfmpegArtifact artifact = ffmpegArtifact.get();
            String ffmpegRelPath = platform.ffmpegRelativePath();
            FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance(ffmpegRelPath, artifact.binarySha256());
            Path ffmpegTarget = pathPolicy.resolveFfmpegBinary(instanceRoot, ffmpegRelPath, allowance, artifact.binarySha256());
            boolean upToDate = isFfmpegUpToDate(ffmpegTarget, platform, artifact, state, repairMode);
            if (!upToDate) {
                operations.add(PlannedOperation.installFfmpeg(
                        ffmpegRelPath,
                        artifact,
                        Files.exists(ffmpegTarget, LinkOption.NOFOLLOW_LINKS)
                                ? "FFmpeg version/hash changed"
                                : "FFmpeg binary missing"
                ));
                ffmpegChanged = true;
            }
        }

        // Evaluate managed MCEF native runtime (install/upgrade when desired, safe uninstall when disabled/removed)
        if (mcefRuntimeArtifact.isPresent()) {
            McefRuntimeArtifact mcef = mcefRuntimeArtifact.get();
            boolean mcefUpToDate = McefRuntimeInstaller.isLocallyUpToDate(
                    instanceRoot,
                    pathPolicy,
                    platform,
                    mcef,
                    state.mcefRuntime(),
                    repairMode
            );
            if (!mcefUpToDate) {
                boolean hadExisting = state.mcefRuntime().isPresent();
                operations.add(PlannedOperation.installMcefRuntime(
                        mcef,
                        hadExisting ? "MCEF runtime version/hash/integrity changed" : "MCEF runtime missing"
                ));
                if (hadExisting) {
                    updatedCount++;
                } else {
                    addedCount++;
                }
            } else {
                upToDateCount++;
            }
        } else if (stateLoadResult.canTrustForCleanup() && state.mcefRuntime().isPresent()) {
            operations.add(PlannedOperation.removeMcefRuntime(
                    state.mcefRuntime().get(),
                    "MCEF runtime optional group disabled or removed from manifest"
            ));
            removedCount++;
        }

        // Safe cleanup (FR-9.5, FR-9.6, A10):
        // ONLY runs when .chiffon-state.json was validly loaded (never on missing/corrupt state!)
        if (stateLoadResult.canTrustForCleanup()) {
            for (Map.Entry<String, ManagedFileRecord> entry : state.managedFiles().entrySet()) {
                String oldPath = entry.getKey();
                if (desiredDirectPaths.contains(oldPath)) {
                    continue;
                }
                if (isUnderAnyDirectory(oldPath, activeExtractDirs)) {
                    // Files under an active extract-dir are reconciled during staging/extraction
                    continue;
                }
                Path localPath = pathPolicy.resolveManagedFile(instanceRoot, oldPath);
                if (!Files.exists(localPath, LinkOption.NOFOLLOW_LINKS)) {
                    // Already gone from disk; simply drop from managed_files
                    continue;
                }
                ManagedFileRecord recorded = entry.getValue();
                if (integrityChecker.matchesRecordedHashOnDisk(localPath, recorded)) {
                    operations.add(PlannedOperation.delete(oldPath, recorded.hashFormat(), recorded.hash()));
                    removedCount++;
                } else {
                    // User modified this previously managed file -> preserve it, do not delete (FR-9.5)
                    skippedUserModifiedCount++;
                }
            }
        }

        long knownPlannedBytes = 0L;
        int unknownSizeCount = 0;
        for (PlannedOperation op : operations) {
            switch (op.type()) {
                case ADD, UPDATE, EXTRACT_ZIP -> {
                    long sz = op.packFileSpec() != null ? op.packFileSpec().sizeBytes() : -1L;
                    if (sz >= 0L) {
                        knownPlannedBytes += sz;
                    } else {
                        unknownSizeCount++;
                    }
                }
                case INSTALL_FFMPEG -> unknownSizeCount++;
                case INSTALL_MCEF_RUNTIME -> {
                    if (op.mcefRuntimeArtifact() != null && op.mcefRuntimeArtifact().archiveBytes().isPresent()) {
                        knownPlannedBytes += op.mcefRuntimeArtifact().archiveBytes().getAsLong();
                    } else {
                        unknownSizeCount++;
                    }
                }
                case DELETE, REMOVE_MCEF_RUNTIME -> {
                }
            }
        }
        long summaryBytes = (knownPlannedBytes > 0L || unknownSizeCount == 0) ? knownPlannedBytes : -1L;

        ChangeSummary summary = new ChangeSummary(
                addedCount,
                updatedCount,
                removedCount,
                preservedCount,
                upToDateCount,
                skippedUserModifiedCount,
                ffmpegChanged,
                summaryBytes,
                unknownSizeCount
        );

        return new SyncPlan(
                targetVersion,
                platform,
                indexHash,
                keyId,
                summary,
                operations,
                retainedManagedFiles,
                stateLoadResult.canTrustForCleanup()
        );
    }

    private boolean evaluateExtractZip(
            Path instanceRoot,
            PackFileSpec spec,
            String newIndexHash,
            LocalState state,
            boolean repairMode,
            Map<String, ManagedFileRecord> retainedManagedFiles
    ) throws IOException {
        String prefix = spec.extractDir() + "/";
        if (repairMode || state.indexHash() == null || !state.indexHash().equalsIgnoreCase(newIndexHash)) {
            return true;
        }
        List<Map.Entry<String, ManagedFileRecord>> prevExtracted = new ArrayList<>();
        for (Map.Entry<String, ManagedFileRecord> e : state.managedFiles().entrySet()) {
            if (e.getKey().startsWith(prefix)) {
                prevExtracted.add(e);
            }
        }
        if (prevExtracted.isEmpty()) {
            return true;
        }
        for (Map.Entry<String, ManagedFileRecord> e : prevExtracted) {
            Path localFile = pathPolicy.resolveManagedFile(instanceRoot, e.getKey());
            ManagedFileRecord rec = e.getValue();
            LocalIntegrityChecker.CheckResult check = integrityChecker.checkManagedFile(
                    localFile,
                    rec.hashFormat(),
                    rec.hash(),
                    false,
                    rec,
                    false
            );
            if (check.needsDownload()) {
                return true;
            }
        }
        for (Map.Entry<String, ManagedFileRecord> e : prevExtracted) {
            retainedManagedFiles.put(e.getKey(), e.getValue());
        }
        return false;
    }

    private boolean isFfmpegUpToDate(
            Path ffmpegTarget,
            RuntimePlatform platform,
            FfmpegArtifact artifact,
            LocalState state,
            boolean repairMode
    ) throws IOException {
        if (!Files.exists(ffmpegTarget, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        BasicFileAttributes attrs = Files.readAttributes(ffmpegTarget, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile()) {
            return false;
        }
        if (!repairMode && state.ffmpeg().isPresent()) {
            InstalledFfmpegRecord rec = state.ffmpeg().get();
            if (rec.platform().equals(platform.manifestKey())
                    && rec.version().equals(artifact.version())
                    && HashUtil.constantTimeEqualsHex(rec.binarySha256(), artifact.binarySha256())
                    && rec.matchesStat(attrs)) {
                return true;
            }
        }
        String actual = HashUtil.sha256Hex(ffmpegTarget);
        return HashUtil.constantTimeEqualsHex(artifact.binarySha256(), actual);
    }

    private static boolean hasAnyManagedUnderPrefix(LocalState state, String prefix) {
        for (String key : state.managedFiles().keySet()) {
            if (key.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isUnderAnyDirectory(String relPath, Set<String> dirs) {
        for (String dir : dirs) {
            if (relPath.startsWith(dir + "/")) {
                return true;
            }
        }
        return false;
    }
}
