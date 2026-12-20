package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.SafeZipExtractor;
import dev.chiffonupdater.core.ffmpeg.FfmpegInstaller;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.mcef.McefRuntimeInstaller;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.core.options.OptionalGroupSelection;
import dev.chiffonupdater.core.options.OptionalGroupStore;
import dev.chiffonupdater.core.options.OptionalItemResolver;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackwizMetaFetcher;
import dev.chiffonupdater.core.packwiz.PackwizResolver;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.progress.SyncPhase;
import dev.chiffonupdater.core.saves.OptionalSaveInstaller;
import dev.chiffonupdater.core.saves.SaveArchiveInspector;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.TofuKeyGuard;
import dev.chiffonupdater.core.security.VersionGuard;
import dev.chiffonupdater.core.state.InstalledFfmpegRecord;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.SameVersionLoopRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * High-level synchronization orchestrator combining:
 * <ol>
 *   <li>Unfinished {@code .chiffon-journal.json} recovery (FR-5.3, FR-5.4)</li>
 *   <li>Anti-downgrade &amp; TOFU verification against local state (FR-3.5, FR-3.6)</li>
 *   <li>Packwiz resolution ({@code index.toml} + {@code .pw.toml}, FR-9.3)</li>
 *   <li>Two-phase transaction: {@code plan -> stage -> commit} (FR-5.1~5.7, FR-9.5, FR-9.10, FR-9.13)</li>
 *   <li>Platform-aware commit path: POSIX in-process commit vs Windows {@code helper} handoff (FR-7.9, FR-7.10)</li>
 *   <li>Restart loop circuit breaker (FR-5.8~5.11)</li>
 * </ol>
 */
public final class SyncEngine {
    private static final long MAX_PW_TOML_BYTES = 2L * 1024 * 1024;

    /**
     * Optional hook invoked after manifest resolution (and optional group filtering) but BEFORE any file download
     * or staging write begins.
     *
     * <p>Return {@link Optional#empty()} to abort the sync cleanly with {@link SyncResult.Status#CANCELLED}
     * (zero downloads, zero local modifications), or {@link Optional#of(List)} containing any confirmed
     * {@link BackupMove}s to include in the commit transaction.
     */
    @FunctionalInterface
    public interface PreDownloadHook {
        Optional<List<BackupMove>> beforeDownload(
                List<PackFileSpec> allResolvedFiles,
                List<PackFileSpec> desiredFiles
        ) throws IOException;
    }

    public record SyncOptions(
            boolean repairMode,
            boolean keyChangeConfirmed,
            boolean forceInProcessCommit,
            String activeSourceId,
            boolean sourceSwitchConfirmed,
            List<BackupMove> backupMoves,
            PreDownloadHook preDownloadHook
    ) {
        public SyncOptions(
                boolean repairMode,
                boolean keyChangeConfirmed,
                boolean forceInProcessCommit,
                String activeSourceId,
                boolean sourceSwitchConfirmed
        ) {
            this(repairMode, keyChangeConfirmed, forceInProcessCommit, activeSourceId, sourceSwitchConfirmed, List.of(), null);
        }

        public SyncOptions(
                boolean repairMode,
                boolean keyChangeConfirmed,
                boolean forceInProcessCommit
        ) {
            this(repairMode, keyChangeConfirmed, forceInProcessCommit, null, false, List.of(), null);
        }

        public SyncOptions {
            backupMoves = List.copyOf(Objects.requireNonNullElse(backupMoves, List.of()));
        }

        public static SyncOptions normal() {
            return new SyncOptions(false, false, false, null, false, List.of(), null);
        }

        public static SyncOptions repair() {
            return new SyncOptions(true, false, false, null, false, List.of(), null);
        }
    }

    private final PathSafetyPolicy pathPolicy;
    private final LocalIntegrityChecker integrityChecker;
    private final DownloadEngine downloadEngine;
    private final PackwizResolver packwizResolver;
    private final SyncPlanner planner;
    private final TransactionStager stager;
    private final TransactionCommitter committer;
    private final RuntimePlatform platform;

    public SyncEngine(DownloadEngine downloadEngine) {
        this(
                downloadEngine,
                new PathSafetyPolicy(),
                new LocalIntegrityChecker(),
                new TransactionCommitter(),
                PlatformDetector.detectCurrent()
        );
    }

    public SyncEngine(
            DownloadEngine downloadEngine,
            PathSafetyPolicy pathPolicy,
            LocalIntegrityChecker integrityChecker,
            TransactionCommitter committer,
            RuntimePlatform platform
    ) {
        this(downloadEngine, pathPolicy, integrityChecker, committer, platform, new DiskSpaceChecker());
    }

    public SyncEngine(
            DownloadEngine downloadEngine,
            PathSafetyPolicy pathPolicy,
            LocalIntegrityChecker integrityChecker,
            TransactionCommitter committer,
            RuntimePlatform platform,
            DiskSpaceChecker diskSpaceChecker
    ) {
        this.downloadEngine = Objects.requireNonNull(downloadEngine, "downloadEngine");
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        this.integrityChecker = Objects.requireNonNull(integrityChecker, "integrityChecker");
        this.committer = Objects.requireNonNull(committer, "committer");
        this.platform = Objects.requireNonNull(platform, "platform");
        this.packwizResolver = new PackwizResolver(pathPolicy);
        this.planner = new SyncPlanner(pathPolicy, integrityChecker);
        this.stager = new TransactionStager(
                downloadEngine,
                new SafeZipExtractor(pathPolicy),
                new FfmpegInstaller(downloadEngine, pathPolicy),
                pathPolicy,
                integrityChecker,
                Objects.requireNonNull(diskSpaceChecker, "diskSpaceChecker")
        );
    }

    public SyncPlanner planner() {
        return planner;
    }

    public TransactionStager stager() {
        return stager;
    }

    public TransactionCommitter committer() {
        return committer;
    }

    /**
     * Checks for an unfinished {@code .chiffon-journal.json} left by a crash or killed helper (FR-5.4).
     * If present and not circuit-broken, resumes commit directly without re-downloading.
     */
    public Optional<SyncResult> recoverPendingJournal(Path instanceRoot, ProgressTracker progress) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        if (progress != null) {
            progress.setPhase(SyncPhase.CHECKING_RECOVERY, "Checking for unfinished update transaction");
        }
        Optional<TransactionJournal> pendingOpt = JournalStore.load(instanceRoot);
        if (pendingOpt.isEmpty()) {
            return Optional.empty();
        }

        TransactionJournal pending = pendingOpt.get();
        StateLoadResult stateLoad = StateStore.load(instanceRoot);
        RestartLoopGuard.RestartDecision guardCheck = RestartLoopGuard.evaluate(stateLoad.state(), pending.targetVersion());
        if (guardCheck.circuitBroken()) {
            if (progress != null) {
                progress.setPhase(SyncPhase.CIRCUIT_BROKEN, "Restart loop guard tripped for " + pending.targetVersion());
            }
            return Optional.of(new SyncResult(
                    SyncResult.Status.CIRCUIT_BROKEN,
                    pending.targetVersion(),
                    null,
                    stateLoad.state(),
                    JournalStore.journalFilePath(instanceRoot),
                    guardCheck.lastFailure(),
                    guardCheck,
                    true
            ));
        }

        TransactionCommitter.StagingVerificationResult stagingCheck = committer.verifyStagingIntegrity(instanceRoot, pending);
        if (!stagingCheck.valid()) {
            if (committer.hasCommittedOrRollbackState(instanceRoot, pending)) {
                return Optional.of(handleInterruptedCommitWithBrokenStaging(instanceRoot, pending, stagingCheck.firstFailure()));
            }
            discardIncompletePendingJournal(instanceRoot, pending);
            return Optional.empty();
        }

        return Optional.of(executeCommitAndRecordGuard(instanceRoot, pending, null, progress, true));
    }

    /**
     * Executes the complete sync flow after the offline signature chain has already been verified (FR-9.1).
     */
    public SyncResult sync(
            Path instanceRoot,
            UpdaterConfig config,
            VerifiedSignatureChain verifiedChain,
            SyncOptions options,
            ProgressTracker progress
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(verifiedChain, "verifiedChain");
        SyncOptions opts = options != null ? options : SyncOptions.normal();

        ReleaseManifest manifest = verifiedChain.release().manifest();
        String targetVersion = manifest.version();

        // 1. Check unfinished journal before opening any new transaction (FR-5.3, FR-5.4)
        Optional<TransactionJournal> existingJournal = JournalStore.load(instanceRoot);
        if (existingJournal.isPresent()) {
            TransactionJournal pending = existingJournal.get();
            StateLoadResult preState = StateStore.load(instanceRoot);
            RestartLoopGuard.RestartDecision preDecision = RestartLoopGuard.evaluate(preState.state(), pending.targetVersion());
            if (preDecision.circuitBroken()) {
                if (progress != null) {
                    progress.setPhase(SyncPhase.CIRCUIT_BROKEN, "Circuit breaker active for " + pending.targetVersion());
                }
                return new SyncResult(
                        SyncResult.Status.CIRCUIT_BROKEN,
                        pending.targetVersion(),
                        null,
                        preState.state(),
                        JournalStore.journalFilePath(instanceRoot),
                        preDecision.lastFailure(),
                        preDecision,
                        true
                );
            }

            // Verify all staged artifacts before reusing journal (P0-2):
            // if commit already started or rollback/ backups exist, NEVER delete staging/rollback/journal;
            // attempt rollback recovery or preserve for retry instead.
            TransactionCommitter.StagingVerificationResult stagingCheck = committer.verifyStagingIntegrity(instanceRoot, pending);
            if (!stagingCheck.valid()) {
                if (committer.hasCommittedOrRollbackState(instanceRoot, pending)) {
                    SyncResult recovery = handleInterruptedCommitWithBrokenStaging(instanceRoot, pending, stagingCheck.firstFailure());
                    if (recovery.pendingJournalPath() != null || recovery.status() == SyncResult.Status.CIRCUIT_BROKEN) {
                        return recovery;
                    }
                    // Backups were cleanly restored and the interrupted journal was quarantined;
                    // continue with a fresh plan -> stage.
                } else {
                    discardIncompletePendingJournal(instanceRoot, pending);
                }
            } else {
                // Same version -> resume directly without re-downloading (FR-5.4)
                // Different version -> finish old transaction first before opening a new one (FR-5.3)
                SyncResult recovery = executeCommitAndRecordGuard(instanceRoot, pending, null, progress, true);
                if (recovery.status() != SyncResult.Status.COMMITTED_IN_PROCESS) {
                    return recovery;
                }
                if (pending.targetVersion().equals(targetVersion) && !opts.repairMode()) {
                    return recovery;
                }
            }
        }

        // 2. Load local state (corrupt/missing -> first install, never delete, FR-9.6)
        StateLoadResult stateLoad = StateStore.load(instanceRoot);
        LocalState currentState = stateLoad.state();

        if (progress != null) {
            progress.setVersions(currentState.installedVersion(), targetVersion);
        }

        // 3. Enforce restart loop guard for this target version (FR-5.8~5.11)
        RestartLoopGuard.RestartDecision existingGuard = RestartLoopGuard.evaluate(currentState, targetVersion);
        if (existingGuard.circuitBroken()) {
            if (progress != null) {
                progress.setPhase(SyncPhase.CIRCUIT_BROKEN, "Restart loop guard tripped for " + targetVersion);
            }
            return new SyncResult(
                    SyncResult.Status.CIRCUIT_BROKEN,
                    targetVersion,
                    null,
                    currentState,
                    JournalStore.exists(instanceRoot) ? JournalStore.journalFilePath(instanceRoot) : null,
                    existingGuard.lastFailure(),
                    existingGuard,
                    false
            );
        }

        // 4. Anti-downgrade & TOFU key guards (FR-3.5, FR-3.6)
        // Baseline reset is permitted ONLY when the user explicitly confirmed switching to a different source_id.
        String effectiveSourceId = opts.activeSourceId() != null && !opts.activeSourceId().isBlank()
                ? opts.activeSourceId()
                : currentState.sourceId();
        boolean confirmedSourceSwitch = opts.sourceSwitchConfirmed()
                && opts.activeSourceId() != null
                && !opts.activeSourceId().isBlank()
                && !Objects.equals(currentState.sourceId(), opts.activeSourceId());

        if (!confirmedSourceSwitch) {
            VersionGuard.check(currentState.installedVersion(), targetVersion);
            TofuKeyGuard.enforce(
                    currentState.lastKeyId(),
                    manifest.keyId(),
                    config.trustedKeyRing(),
                    opts.keyChangeConfirmed()
            );
        }

        // 5. Parse index.toml and resolve .pw.toml metafiles (FR-9.3)
        if (progress != null) {
            progress.setPhase(SyncPhase.RESOLVING_MANIFEST, "Resolving Packwiz manifest");
        }
        IndexToml indexToml = IndexTomlParser.parse(verifiedChain.indexToml().rawBytes(), pathPolicy);
        long maxFileBytes = downloadEngine.config().resolveEffectiveMaxFileBytes(manifest.maxFileBytes());
        PackwizMetaFetcher metaFetcher = (primaryUrl, mirrorUrls, algo, expectedHash) ->
                downloadEngine.fetchVerifiedBytes(
                        primaryUrl.getPath(),
                        primaryUrl,
                        mirrorUrls,
                        algo,
                        expectedHash,
                        Math.min(MAX_PW_TOML_BYTES, maxFileBytes)
                );

        List<PackFileSpec> allResolvedFiles = packwizResolver.resolve(
                instanceRoot,
                manifest.pack().url(),
                config.mirrors(),
                indexToml,
                metaFetcher
        );

        // Apply optional content selection (§4.4, §12.4, A13, Stage 11, v0.2.1 UX-OPT-001)
        // Prefers per-item optional_items[] when declared, with lossless migration from optional_group_selections
        // and full backward compatibility for legacy optional_groups[]-only manifests.
        List<PackFileSpec> desiredFiles = allResolvedFiles;
        Set<String> enabledGroups = Set.of();
        Set<String> enabledItems = Set.of();
        List<OptionalItemSpec> desiredSaveItems = List.of();
        if (manifest.hasOptionalContent()) {
            UserPreferences userPrefs = UserPreferencesStore.load(instanceRoot).preferences();
            Optional<OptionalGroupSelection> legacyOptions = Files.exists(OptionalGroupStore.optionsFilePath(instanceRoot))
                    ? Optional.of(OptionalGroupStore.load(instanceRoot))
                    : Optional.empty();
            if (!manifest.optionalGroups().isEmpty()) {
                enabledGroups = OptionalGroupResolver.resolveEnabledGroupIds(
                        manifest.optionalGroups(),
                        userPrefs.optionalGroupSelections(),
                        legacyOptions
                );
            }
            if (!manifest.optionalItems().isEmpty()) {
                enabledItems = OptionalItemResolver.resolveEnabledItemIds(
                        manifest.optionalItems(),
                        manifest.optionalGroups(),
                        userPrefs.optionalItemSelections(),
                        userPrefs.optionalGroupSelections(),
                        legacyOptions
                );
                desiredFiles = OptionalItemResolver.filterDesiredFiles(
                        allResolvedFiles,
                        manifest.optionalItems(),
                        manifest.optionalGroups(),
                        enabledItems,
                        enabledGroups
                );
                desiredSaveItems = OptionalItemResolver.selectDesiredSaveItems(
                        manifest.optionalItems(),
                        enabledItems
                );
            } else if (!manifest.optionalGroups().isEmpty()) {
                desiredFiles = OptionalGroupResolver.filterDesiredFiles(
                        allResolvedFiles,
                        manifest.optionalGroups(),
                        enabledGroups
                );
            }
        }

        OptionalSaveInstaller saveInstaller = new OptionalSaveInstaller(
                pathPolicy,
                SaveArchiveInspector.DEFAULT_MAX_UNCOMPRESSED_BYTES,
                SaveArchiveInspector.DEFAULT_MAX_ENTRIES
        );
        List<OptionalItemSpec> missingSaveItems = new ArrayList<>();
        for (OptionalItemSpec saveItem : desiredSaveItems) {
            if (saveInstaller.findInstalledSave(instanceRoot, saveItem.id()).isEmpty()) {
                missingSaveItems.add(saveItem);
            }
        }

        // Optional pre-download confirmation hook (e.g. legacy unmanaged mods backup confirmation before any download)
        List<BackupMove> effectiveBackupMoves = opts.backupMoves();
        if (opts.preDownloadHook() != null) {
            Optional<List<BackupMove>> hookResult = opts.preDownloadHook().beforeDownload(allResolvedFiles, desiredFiles);
            if (hookResult.isEmpty()) {
                return new SyncResult(
                        SyncResult.Status.CANCELLED,
                        targetVersion,
                        null,
                        currentState,
                        null,
                        null,
                        existingGuard,
                        false
                );
            }
            if (!hookResult.get().isEmpty()) {
                java.util.List<BackupMove> combined = new java.util.ArrayList<>(effectiveBackupMoves);
                combined.addAll(hookResult.get());
                effectiveBackupMoves = List.copyOf(combined);
            }
        }

        Optional<FfmpegArtifact> platformFfmpeg = Optional.ofNullable(manifest.ffmpeg().get(platform.manifestKey()));
        Optional<McefRuntimeArtifact> desiredMcefRuntime = resolveDesiredMcefRuntime(
                manifest,
                platform,
                enabledGroups,
                enabledItems
        );

        // 6. Phase 1: plan (FR-9.5, FR-9.10, FR-9.13)
        if (progress != null) {
            progress.setPhase(SyncPhase.PLANNING, "Planning incremental update");
        }
        SyncPlan plan = planner.plan(
                instanceRoot,
                targetVersion,
                platform,
                verifiedChain.indexToml().indexSha256(),
                manifest.keyId(),
                desiredFiles,
                platformFfmpeg,
                stateLoad,
                opts.repairMode(),
                desiredMcefRuntime
        ).withBackupMoves(effectiveBackupMoves)
                .withBundles(manifest.bundles(), config.mirrors());
        if (progress != null) {
            progress.setChangeSummary(plan.summary());
        }

        // Fast no-op exit (A39): refresh state if metadata/version changed (e.g. first run of a complete pack)
        if (plan.isNoOp() && missingSaveItems.isEmpty()) {
            LocalState refreshedState = refreshNoOpStateIfNeeded(
                    instanceRoot,
                    currentState,
                    stateLoad,
                    plan,
                    platformFfmpeg,
                    effectiveSourceId
            );
            if (progress != null) {
                progress.setPhase(SyncPhase.COMPLETED, "Instance is up to date");
            }
            return new SyncResult(
                    SyncResult.Status.UP_TO_DATE,
                    targetVersion,
                    plan.summary().withTotalBytes(0L),
                    refreshedState,
                    null,
                    null,
                    existingGuard,
                    false
            );
        }

        // Dedicated save-only fast path: install missing optional client saves immediately (no restart needed)
        if (plan.isNoOp() && !missingSaveItems.isEmpty()) {
            long saveBytes = installMissingOptionalSaves(instanceRoot, missingSaveItems, maxFileBytes, saveInstaller, progress);
            LocalState refreshedState = refreshNoOpStateIfNeeded(
                    instanceRoot,
                    currentState,
                    stateLoad,
                    plan,
                    platformFfmpeg,
                    effectiveSourceId
            );
            if (progress != null) {
                progress.setPhase(SyncPhase.COMPLETED, "Installed optional client saves: " + missingSaveItems.size());
            }
            ChangeSummary saveSummary = new ChangeSummary(
                    missingSaveItems.size(),
                    0,
                    0,
                    plan.summary().preservedCount(),
                    plan.summary().upToDateCount(),
                    plan.summary().skippedUserModifiedCount(),
                    false,
                    saveBytes,
                    0
            );
            return new SyncResult(
                    SyncResult.Status.COMMITTED_IN_PROCESS,
                    targetVersion,
                    saveSummary,
                    refreshedState,
                    null,
                    null,
                    existingGuard,
                    false,
                    ApplyMode.IMMEDIATE
            );
        }

        // Guard against infinite same-version update loops when a mod rewrites a managed config file on startup
        if (!opts.repairMode() && Objects.equals(targetVersion, currentState.installedVersion())) {
            Optional<SameVersionLoopRecord> loopOpt = currentState.sameVersionLoop();
            if (loopOpt.isPresent() && loopOpt.get().isTrippedFor(targetVersion, Instant.now())) {
                SameVersionLoopRecord loop = loopOpt.get();
                java.util.LinkedHashSet<String> uniqueCurrent = new java.util.LinkedHashSet<>();
                for (PlannedOperation op : plan.operations()) {
                    if (op.type() != OperationType.DELETE
                            && op.type() != OperationType.REMOVE_MCEF_RUNTIME
                            && op.targetRelativePath() != null
                            && !op.targetRelativePath().isBlank()) {
                        uniqueCurrent.add(op.targetRelativePath());
                    }
                }
                List<String> offending;
                int totalOffendingCount;
                if (!uniqueCurrent.isEmpty()) {
                    totalOffendingCount = uniqueCurrent.size();
                    offending = uniqueCurrent.stream()
                            .limit(SameVersionLoopRecord.MAX_RECORDED_PATHS)
                            .toList();
                } else {
                    offending = loop.offendingPaths().stream()
                            .limit(SameVersionLoopRecord.MAX_RECORDED_PATHS)
                            .toList();
                    totalOffendingCount = Math.max(loop.totalOffendingCount(), offending.size());
                }
                int omittedCount = Math.max(0, totalOffendingCount - offending.size());
                String joinedPaths = offending.isEmpty() ? "<unknown>" : String.join(", ", offending);
                String zhOverflow = omittedCount > 0
                        ? " ...（其余 " + omittedCount + " 项已省略，共 " + totalOffendingCount + " 项）"
                        : "";
                String enOverflow = omittedCount > 0
                        ? " ... (+" + omittedCount + " more, total " + totalOffendingCount + ")"
                        : "";
                int repeatedCycles = loop.cycles();
                CommitFailure loopFailure = new CommitFailure(
                        CommitFailureCategory.SAME_VERSION_UPDATE_LOOP,
                        joinedPaths + enOverflow,
                        "更新后文件被游戏改写，疑似托管了会被对应 Mod 自动重写的配置：" + joinedPaths + zhOverflow
                                + "（同版本 " + targetVersion + " 已连续重复更新 " + repeatedCycles + " 次；"
                                + "建议服主在构建规则中将这些路径设为 preserve）",
                        "Managed file(s) appear to be rewritten by the game/mod on startup: " + joinedPaths + enOverflow
                                + " (same version " + targetVersion + " repeated " + repeatedCycles + " times; "
                                + "admins should mark mod-rewritten configs as preserve)",
                        "version=" + targetVersion + ", cycles=" + repeatedCycles
                                + ", totalRewritten=" + totalOffendingCount
                                + ", paths=" + joinedPaths + enOverflow,
                        offending,
                        totalOffendingCount
                );
                RestartLoopGuard.RestartDecision loopDecision = new RestartLoopGuard.RestartDecision(
                        true,
                        targetVersion,
                        repeatedCycles,
                        SameVersionLoopRecord.MAX_CYCLES,
                        loopFailure
                );
                if (progress != null) {
                    progress.setPhase(SyncPhase.CIRCUIT_BROKEN, loopFailure.messageZhCn());
                }
                return new SyncResult(
                        SyncResult.Status.CIRCUIT_BROKEN,
                        targetVersion,
                        plan.summary(),
                        currentState,
                        null,
                        loopFailure,
                        loopDecision,
                        false
                );
            }
        }

        // 7. Phase 2: stage into <instance>/.chiffon-staging/<version>/ + fsync journal (FR-5.1~5.6)
        ApplyMode effectiveApplyMode = resolveEffectiveApplyMode(plan, manifest.optionalGroups(), manifest.optionalItems());
        StagedTransaction staged = stager.stage(instanceRoot, plan, currentState, maxFileBytes, progress, effectiveSourceId);

        // Install any newly enabled client-side optional saves via dedicated safe channel (never touches index/managedFiles)
        if (!missingSaveItems.isEmpty()) {
            installMissingOptionalSaves(instanceRoot, missingSaveItems, maxFileBytes, saveInstaller, progress);
        }

        // 8. Phase 3: commit
        // On Windows (unless forceInProcessCommit is set):
        // - Changes touching mods/config/ffmpeg always hand off to standalone helper + restart (FR-7.9).
        // - Hot-reloadable changes (e.g. resourcepacks/ or shaderpacks/ only, OPT-001) attempt in-process
        //   commit first for instant apply without restarting; if Windows holds a file lock on an active pack,
        //   transparently fall back to the helper + restart path without losing staged files.
        if (platform.isWindows() && !opts.forceInProcessCommit()) {
            if (!effectiveApplyMode.requiresRestart()) {
                CommitResult hotCommit = committer.commit(instanceRoot, staged.journal(), progress);
                if (hotCommit.succeeded()) {
                    if (progress != null) {
                        progress.setPhase(SyncPhase.COMPLETED, "Hot-applied update without restart: " + targetVersion);
                    }
                    return new SyncResult(
                            SyncResult.Status.COMMITTED_IN_PROCESS,
                            targetVersion,
                            staged.updatedSummary(),
                            hotCommit.updatedState(),
                            null,
                            null,
                            new RestartLoopGuard.RestartDecision(
                                    false,
                                    targetVersion,
                                    0,
                                    RestartLoopGuard.MAX_CONSECUTIVE_ATTEMPTS,
                                    null
                            ),
                            false,
                            effectiveApplyMode
                    );
                }
                if (hotCommit.failure() != null
                        && hotCommit.failure().category() == CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED) {
                    // Active resource/shader zip is locked by Minecraft -> hand off to helper on exit
                    if (progress != null) {
                        progress.setPhase(SyncPhase.PENDING_HELPER_COMMIT, "Resource locked; handing off to Windows helper");
                    }
                    return new SyncResult(
                            SyncResult.Status.PENDING_HELPER_COMMIT,
                            targetVersion,
                            staged.updatedSummary(),
                            currentState,
                            staged.journalPath(),
                            null,
                            existingGuard,
                            false,
                            ApplyMode.RESTART
                    );
                }
                return recordCommitFailure(instanceRoot, staged.journal(), staged.updatedSummary(), hotCommit, progress, false);
            }

            if (progress != null) {
                progress.setPhase(SyncPhase.PENDING_HELPER_COMMIT, "Staged for Windows helper commit");
            }
            return new SyncResult(
                    SyncResult.Status.PENDING_HELPER_COMMIT,
                    targetVersion,
                    staged.updatedSummary(),
                    currentState,
                    staged.journalPath(),
                    null,
                    existingGuard,
                    false,
                    ApplyMode.RESTART
            );
        }

        return executeCommitAndRecordGuard(
                instanceRoot,
                staged.journal(),
                staged.updatedSummary(),
                progress,
                false,
                effectiveApplyMode
        );
    }

    private long installMissingOptionalSaves(
            Path instanceRoot,
            List<OptionalItemSpec> missingSaveItems,
            long maxFileBytes,
            OptionalSaveInstaller saveInstaller,
            ProgressTracker progress
    ) throws IOException {
        if (missingSaveItems == null || missingSaveItems.isEmpty()) {
            return 0L;
        }
        Path stagingSavesDir = instanceRoot.toAbsolutePath().normalize()
                .resolve(".chiffon-staging")
                .resolve("saves-dl");
        Files.createDirectories(stagingSavesDir);
        pathPolicy.verifyDirectoryNotSymlink(stagingSavesDir);

        long effectiveSaveCap = Math.max(maxFileBytes, 512L * 1024L * 1024L);
        List<DownloadRequest> requests = new ArrayList<>(missingSaveItems.size());
        List<Path> tempZips = new ArrayList<>(missingSaveItems.size());
        long totalBytes = 0L;
        try {
            if (progress != null) {
                progress.setPhase(SyncPhase.STAGING_DOWNLOADS, "Downloading optional client saves (" + missingSaveItems.size() + ")");
            }
            for (OptionalItemSpec saveItem : missingSaveItems) {
                Path tmpZip = stagingSavesDir.resolve("save-" + UUID.randomUUID() + ".zip");
                tempZips.add(tmpZip);
                String authKey = saveItem.downloadUrl().getPath();
                requests.add(new DownloadRequest(
                        saveItem.targetRelPath(),
                        saveItem.downloadUrl(),
                        List.of(),
                        tmpZip,
                        HashAlgorithm.SHA256,
                        saveItem.sha256(),
                        effectiveSaveCap,
                        authKey,
                        saveItem.sizeBytes()
                ));
                if (saveItem.sizeBytes() > 0L) {
                    totalBytes += saveItem.sizeBytes();
                }
            }
            downloadEngine.downloadAll(requests, progress);

            for (int i = 0; i < missingSaveItems.size(); i++) {
                OptionalItemSpec saveItem = missingSaveItems.get(i);
                Path tmpZip = tempZips.get(i);
                saveInstaller.installSaveArchive(instanceRoot, saveItem, tmpZip);
            }
            return totalBytes;
        } finally {
            for (Path tmpZip : tempZips) {
                AtomicFileOps.deleteQuietly(tmpZip);
            }
        }
    }

    private static ApplyMode resolveEffectiveApplyMode(
            SyncPlan plan,
            List<OptionalGroupSpec> optionalGroups,
            List<OptionalItemSpec> optionalItems
    ) {
        if (!plan.backupMoves().isEmpty()) {
            // Moving legacy JARs out of mods/ always requires restart (and Windows helper commit after JVM exit)
            return ApplyMode.RESTART;
        }
        if (plan.operations().isEmpty()) {
            return ApplyMode.IMMEDIATE;
        }
        ApplyMode overall = ApplyMode.IMMEDIATE;
        for (PlannedOperation op : plan.operations()) {
            if (op.type() == OperationType.INSTALL_FFMPEG
                    || op.type() == OperationType.INSTALL_MCEF_RUNTIME
                    || op.type() == OperationType.REMOVE_MCEF_RUNTIME) {
                return ApplyMode.RESTART;
            }
            ApplyMode pathFloor = ApplyMode.inferFromPath(op.targetRelativePath());
            if (pathFloor == ApplyMode.RESTART) {
                return ApplyMode.RESTART;
            }
            ApplyMode matchedMode = null;
            String opItemId = op.packFileSpec() != null ? op.packFileSpec().optionalItemId() : null;
            if (optionalItems != null) {
                String lowerTarget = op.targetRelativePath().toLowerCase(Locale.ROOT);
                for (OptionalItemSpec item : optionalItems) {
                    if ((opItemId != null && opItemId.equals(item.id()))
                            || lowerTarget.equals(item.targetRelPath().toLowerCase(Locale.ROOT))) {
                        matchedMode = ApplyMode.stricter(matchedMode, item.applyMode());
                    }
                }
            }
            String opGroupId = op.packFileSpec() != null ? op.packFileSpec().group() : null;
            if (optionalGroups != null) {
                for (OptionalGroupSpec group : optionalGroups) {
                    if (opGroupId != null && opGroupId.equals(group.id())) {
                        matchedMode = ApplyMode.stricter(matchedMode, group.applyMode());
                        continue;
                    }
                    for (String prefix : group.pathPrefixes()) {
                        String normPrefix = prefix.replace('\\', '/');
                        if (!normPrefix.endsWith("/")) {
                            normPrefix = normPrefix + "/";
                        }
                        if (op.targetRelativePath().equals(prefix) || op.targetRelativePath().startsWith(normPrefix)) {
                            matchedMode = ApplyMode.stricter(matchedMode, group.applyMode());
                            break;
                        }
                    }
                }
            }
            ApplyMode effectiveForOp = matchedMode != null
                    ? ApplyMode.stricter(matchedMode, pathFloor == ApplyMode.RESTART ? ApplyMode.RESTART : matchedMode)
                    : pathFloor;
            overall = ApplyMode.stricter(overall, effectiveForOp);
            if (overall == ApplyMode.RESTART) {
                return ApplyMode.RESTART;
            }
        }
        return overall;
    }

    private SyncResult executeCommitAndRecordGuard(
            Path instanceRoot,
            TransactionJournal journal,
            ChangeSummary summary,
            ProgressTracker progress,
            boolean recovered
    ) throws IOException {
        return executeCommitAndRecordGuard(instanceRoot, journal, summary, progress, recovered, ApplyMode.RESTART);
    }

    private SyncResult executeCommitAndRecordGuard(
            Path instanceRoot,
            TransactionJournal journal,
            ChangeSummary summary,
            ProgressTracker progress,
            boolean recovered,
            ApplyMode applyMode
    ) throws IOException {
        CommitResult commitResult = committer.commit(instanceRoot, journal, progress);
        if (commitResult.succeeded()) {
            if (progress != null) {
                progress.setPhase(SyncPhase.COMPLETED, "Update committed: " + journal.targetVersion());
            }
            return new SyncResult(
                    SyncResult.Status.COMMITTED_IN_PROCESS,
                    journal.targetVersion(),
                    summary,
                    commitResult.updatedState(),
                    null,
                    null,
                    new RestartLoopGuard.RestartDecision(
                            false,
                            journal.targetVersion(),
                            0,
                            RestartLoopGuard.MAX_CONSECUTIVE_ATTEMPTS,
                            null
                    ),
                    recovered,
                    applyMode
            );
        }

        return recordCommitFailure(instanceRoot, journal, summary, commitResult, progress, recovered);
    }

    private SyncResult recordCommitFailure(
            Path instanceRoot,
            TransactionJournal journal,
            ChangeSummary summary,
            CommitResult commitResult,
            ProgressTracker progress,
            boolean recovered
    ) throws IOException {
        RestartLoopGuard.RestartDecision decision = RestartLoopGuard.recordFailure(
                instanceRoot,
                journal.targetVersion(),
                commitResult.failure(),
                Instant.now()
        );
        SyncResult.Status status = decision.circuitBroken()
                ? SyncResult.Status.CIRCUIT_BROKEN
                : SyncResult.Status.COMMIT_FAILED_RETRYABLE;
        if (progress != null) {
            progress.setPhase(
                    decision.circuitBroken() ? SyncPhase.CIRCUIT_BROKEN : SyncPhase.FAILED,
                    commitResult.failure().messageZhCn()
            );
        }
        return new SyncResult(
                status,
                journal.targetVersion(),
                summary,
                StateStore.load(instanceRoot).state(),
                JournalStore.journalFilePath(instanceRoot),
                commitResult.failure(),
                decision,
                recovered,
                ApplyMode.RESTART
        );
    }

    private LocalState refreshNoOpStateIfNeeded(
            Path instanceRoot,
            LocalState currentState,
            StateLoadResult stateLoad,
            SyncPlan plan,
            Optional<FfmpegArtifact> platformFfmpeg,
            String effectiveSourceId
    ) throws IOException {
        boolean needsSave = !stateLoad.canTrustForCleanup()
                || !Objects.equals(currentState.installedVersion(), plan.targetVersion())
                || !Objects.equals(currentState.indexHash(), plan.indexHash())
                || !Objects.equals(currentState.lastKeyId(), plan.keyId())
                || !Objects.equals(currentState.platform(), plan.platform().manifestKey())
                || !Objects.equals(currentState.sourceId(), effectiveSourceId)
                || !currentState.managedFiles().equals(plan.retainedManagedFiles())
                || currentState.sameVersionLoop().isPresent();

        Optional<InstalledFfmpegRecord> ffmpegRecord = currentState.ffmpeg();
        if (platformFfmpeg.isPresent()) {
            FfmpegArtifact artifact = platformFfmpeg.get();
            boolean ffChanged = ffmpegRecord.isEmpty()
                    || !ffmpegRecord.get().version().equals(artifact.version())
                    || !ffmpegRecord.get().binarySha256().equalsIgnoreCase(artifact.binarySha256());
            if (ffChanged) {
                Path ffPath = instanceRoot.toAbsolutePath().normalize().resolve(plan.platform().ffmpegRelativePath());
                if (Files.isRegularFile(ffPath, LinkOption.NOFOLLOW_LINKS)) {
                    BasicFileAttributes attrs = Files.readAttributes(ffPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    ffmpegRecord = Optional.of(InstalledFfmpegRecord.fromAttributes(
                            plan.platform().manifestKey(),
                            artifact.version(),
                            plan.platform().ffmpegRelativePath(),
                            attrs,
                            artifact.binarySha256()
                    ));
                    needsSave = true;
                }
            }
        }

        if (!needsSave) {
            return currentState;
        }

        String preservedAgreement = Objects.equals(effectiveSourceId, currentState.sourceId())
                ? currentState.acceptedAgreementSha256()
                : null;
        LocalState updated = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                plan.targetVersion(),
                plan.platform().manifestKey(),
                plan.indexHash(),
                plan.keyId(),
                plan.retainedManagedFiles(),
                ffmpegRecord,
                Optional.empty(),
                Optional.empty(),
                effectiveSourceId,
                preservedAgreement,
                currentState.mcefRuntime()
        );
        StateStore.save(instanceRoot, updated);
        return updated;
    }

    private static Optional<McefRuntimeArtifact> resolveDesiredMcefRuntime(
            ReleaseManifest manifest,
            RuntimePlatform platform,
            Set<String> enabledGroups,
            Set<String> enabledItems
    ) {
        Optional<McefRuntimeArtifact> candidate = McefRuntimeInstaller.selectArtifact(manifest.mcefRuntime(), platform);
        if (candidate.isEmpty()) {
            return Optional.empty();
        }
        McefRuntimeArtifact artifact = candidate.get();
        if (artifact.group().isPresent()
                && !OptionalItemResolver.isMcefBindingEnabled(
                artifact.group().get(),
                manifest.optionalItems(),
                enabledItems,
                enabledGroups
        )) {
            return Optional.empty();
        }
        return Optional.of(artifact);
    }

    private SyncResult handleInterruptedCommitWithBrokenStaging(
            Path instanceRoot,
            TransactionJournal pending,
            CommitFailure stagingFailure
    ) throws IOException {
        TransactionCommitter.InterruptedRecoveryResult recovery =
                committer.recoverOrPreserveInterruptedCommit(instanceRoot, pending, stagingFailure);
        RestartLoopGuard.RestartDecision decision = RestartLoopGuard.recordFailure(
                instanceRoot,
                pending.targetVersion(),
                recovery.failure(),
                Instant.now()
        );
        LocalState updatedState = StateStore.load(instanceRoot).state();
        Path remainingJournal = recovery.journalPreservedForRetry() && JournalStore.exists(instanceRoot)
                ? JournalStore.journalFilePath(instanceRoot)
                : null;
        return new SyncResult(
                decision.circuitBroken() ? SyncResult.Status.CIRCUIT_BROKEN : SyncResult.Status.COMMIT_FAILED_RETRYABLE,
                pending.targetVersion(),
                null,
                updatedState,
                remainingJournal,
                recovery.failure(),
                decision,
                true
        );
    }

    private void discardIncompletePendingJournal(Path instanceRoot, TransactionJournal pending) throws IOException {
        // Defense-in-depth: NEVER discard staging/journal once commit has started or rollback/ backups exist.
        if (committer.hasCommittedOrRollbackState(instanceRoot, pending)) {
            throw new IOException("Refusing to discard pending journal with active commit/rollback state: " + pending.transactionId());
        }
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        JournalStore.delete(normalizedRoot);
        try {
            Path stagingDir = pathPolicy.resolveInsideTrustedDir(normalizedRoot, pending.stagingRelativeDir());
            AtomicFileOps.deleteRecursivelyQuietly(stagingDir);
        } catch (RuntimeException ignored) {
        }
    }
}
