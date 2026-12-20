package dev.chiffonupdater.client.runtime;

import dev.chiffonupdater.client.platform.HelperDispatcher;
import dev.chiffonupdater.client.platform.ProcessRelauncher;
import dev.chiffonupdater.client.port.ClientLogger;
import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.client.port.UiScheduler;
import dev.chiffonupdater.client.ui.SourceTrustGateLogic;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.auth.NoOpDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.PasscodePromptContext;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.EffectiveConfigResolver;
import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.SourceOverrideConfig;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRuntimeControl;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.EnvironmentChecker;
import dev.chiffonupdater.core.env.RuntimeEnvironment;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeVerificationResult;
import dev.chiffonupdater.core.handshake.LiveNotice;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.launcher.LauncherBypassPolicy;
import dev.chiffonupdater.core.manifest.AgreementManifest;
import dev.chiffonupdater.core.manifest.AnnouncementContent;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.migration.LegacyModDetector;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.core.options.OptionalGroupSelection;
import dev.chiffonupdater.core.options.OptionalGroupStore;
import dev.chiffonupdater.core.options.OptionalItemInstallStatusChecker;
import dev.chiffonupdater.core.options.OptionalItemResolver;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.packwiz.PackwizResolver;
import dev.chiffonupdater.core.packwiz.PwTomlMeta;
import dev.chiffonupdater.core.packwiz.PwTomlParser;
import dev.chiffonupdater.core.progress.ProgressSnapshot;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.progress.SyncPhase;
import dev.chiffonupdater.core.saves.OptionalSaveInstaller;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.OfflineFallbackPolicy;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.trust.SourceTrustEvaluator;
import dev.chiffonupdater.core.tx.BackupMove;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.RestartLoopGuard;
import dev.chiffonupdater.core.tx.SyncEngine;
import dev.chiffonupdater.core.tx.SyncResult;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.tx.TransactionStager;

import java.io.IOException;
import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Client-only startup update coordinator managing the background worker thread, immutable UI state snapshots,
 * crash recovery, restart loop circuit breaker, passcode prompt handoff, and cross-platform restart dispatch.
 *
 * <p>All network I/O, hashing, extraction, and disk transactions run strictly on the background worker thread
 * (NFR-4); the Minecraft render thread polls {@link #uiState()} and {@link #progressSnapshot()} lock-free.
 */
public final class UpdateSessionController {
    public enum GateStatus {
        IDLE,
        SETUP_WIZARD_REQUIRED,
        RUNNING,
        MAINTENANCE,
        ENVIRONMENT_MISMATCH,
        SOURCE_TRUST_CONFIRMATION,
        AGREEMENT_REQUIRED,
        OPTIONAL_GROUPS_PROMPT,
        LEGACY_MIGRATION_PROMPT,
        PASSCODE_PROMPT,
        UP_TO_DATE,
        RESTARTING,
        READY_TO_APPLY_EXIT,
        MANUAL_RESTART_REQUIRED,
        ERROR
    }

    public enum StartupDisposition {
        RUN_UPDATER,
        SHOW_SETUP_WIZARD,
        SKIP_UNCONFIGURED,
        BYPASS_MANAGED_BY_LAUNCHER
    }

    public record UiState(
            GateStatus gateStatus,
            String packName,
            int accentArgb,
            boolean firstInstall,
            String currentVersion,
            String targetVersion,
            String verifiedKeyFingerprint,
            String verifiedPublishedRaw,
            AnnouncementContent announcement,
            String liveNoticeTitle,
            String liveNoticeBody,
            PasscodePromptContext passcodePrompt,
            boolean passcodeSubmitting,
            UpdaterDiagnosticFormatter.ErrorReport errorReport,
            String statusNoteKey,
            EnvironmentChecker.CheckResult environmentCheckResult,
            MaintenanceStatus maintenanceStatus,
            boolean signedHttpMode,
            boolean offlineFallbackAvailable,
            String offlineFallbackVersion
    ) {
        public UiState(
                GateStatus gateStatus,
                String packName,
                int accentArgb,
                boolean firstInstall,
                String currentVersion,
                String targetVersion,
                String verifiedKeyFingerprint,
                String verifiedPublishedRaw,
                AnnouncementContent announcement,
                String liveNoticeTitle,
                String liveNoticeBody,
                PasscodePromptContext passcodePrompt,
                boolean passcodeSubmitting,
                UpdaterDiagnosticFormatter.ErrorReport errorReport,
                String statusNoteKey,
                EnvironmentChecker.CheckResult environmentCheckResult,
                MaintenanceStatus maintenanceStatus
        ) {
            this(
                    gateStatus, packName, accentArgb, firstInstall, currentVersion, targetVersion,
                    verifiedKeyFingerprint, verifiedPublishedRaw, announcement, liveNoticeTitle, liveNoticeBody,
                    passcodePrompt, passcodeSubmitting, errorReport, statusNoteKey, environmentCheckResult,
                    maintenanceStatus, false, false, null
            );
        }

        public UiState(
                GateStatus gateStatus,
                String packName,
                int accentArgb,
                boolean firstInstall,
                String currentVersion,
                String targetVersion,
                String verifiedKeyFingerprint,
                String verifiedPublishedRaw,
                AnnouncementContent announcement,
                String liveNoticeTitle,
                String liveNoticeBody,
                PasscodePromptContext passcodePrompt,
                boolean passcodeSubmitting,
                UpdaterDiagnosticFormatter.ErrorReport errorReport,
                String statusNoteKey,
                EnvironmentChecker.CheckResult environmentCheckResult
        ) {
            this(
                    gateStatus, packName, accentArgb, firstInstall, currentVersion, targetVersion,
                    verifiedKeyFingerprint, verifiedPublishedRaw, announcement, liveNoticeTitle, liveNoticeBody,
                    passcodePrompt, passcodeSubmitting, errorReport, statusNoteKey, environmentCheckResult, null,
                    false, false, null
            );
        }

        public UiState(
                GateStatus gateStatus,
                String packName,
                int accentArgb,
                boolean firstInstall,
                String currentVersion,
                String targetVersion,
                String verifiedKeyFingerprint,
                String verifiedPublishedRaw,
                AnnouncementContent announcement,
                String liveNoticeTitle,
                String liveNoticeBody,
                PasscodePromptContext passcodePrompt,
                boolean passcodeSubmitting,
                UpdaterDiagnosticFormatter.ErrorReport errorReport,
                String statusNoteKey
        ) {
            this(
                    gateStatus, packName, accentArgb, firstInstall, currentVersion, targetVersion,
                    verifiedKeyFingerprint, verifiedPublishedRaw, announcement, liveNoticeTitle, liveNoticeBody,
                    passcodePrompt, passcodeSubmitting, errorReport, statusNoteKey, null, null,
                    false, false, null
            );
        }

        public static UiState initial() {
            return new UiState(
                    GateStatus.IDLE,
                    "Chiffon Updater",
                    parseHexRgb(ThemeConfig.DEFAULT_ACCENT),
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    false,
                    null,
                    null,
                    null,
                    null,
                    false,
                    false,
                    null
            );
        }
    }

    private static final String CONFIG_RELATIVE_PATH = "config/chiffon-updater.json";

    private final PlatformEnvironment platform;
    private final UiScheduler uiScheduler;
    private final Path instanceRoot;
    private final String modVersion;
    private final UpdaterFileLogger logger;
    private final ProgressTracker progressTracker;
    private final AtomicReference<UiState> uiState = new AtomicReference<>(UiState.initial());
    private final AtomicBoolean workerRunning = new AtomicBoolean(false);
    private final AtomicBoolean gateCleared = new AtomicBoolean(false);
    private final AtomicReference<CompletableFuture<Optional<String>>> pendingPasscodeFuture = new AtomicReference<>();
    private final AtomicReference<CompletableFuture<Boolean>> pendingSourceTrustFuture = new AtomicReference<>();
    private final AtomicReference<CompletableFuture<Boolean>> pendingAgreementFuture = new AtomicReference<>();
    private final AtomicReference<CompletableFuture<Optional<Map<String, Boolean>>>> pendingOptionalGroupsFuture = new AtomicReference<>();
    private final AtomicReference<CompletableFuture<Boolean>> pendingLegacyMigrationFuture = new AtomicReference<>();
    private final AtomicReference<String> pendingTitleToastKey = new AtomicReference<>();

    private volatile SourceTrustGateLogic.SourceTrustPrompt pendingSourceTrustPrompt;

    private volatile DownloadAuthorizer customAuthorizer;
    private volatile String activeTrustedFingerprint = "";
    private volatile boolean optionalGroupsEnabled = false;
    private volatile List<OptionalGroupSpec> availableOptionalGroups = List.of();
    private volatile List<OptionalGroupResolver.GroupSummary> optionalGroupSummaries = List.of();
    private volatile Set<String> undecidedOptionalGroupIds = Set.of();
    private volatile List<OptionalItemSpec> availableOptionalItems = List.of();
    private volatile List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> availableOptionalCategories = List.of();
    private volatile Set<String> undecidedOptionalItemIds = Set.of();
    private final OptionalItemInstallStatusChecker installStatusChecker = new OptionalItemInstallStatusChecker();
    private final OptionalSaveInstaller optionalSaveInstaller = new OptionalSaveInstaller();
    private volatile LegacyModDetector.DetectionResult pendingLegacyDetection = LegacyModDetector.DetectionResult.EMPTY;
    private volatile boolean lastRunWasRepair = false;
    private volatile boolean lastRunWasUserTriggered = false;
    private volatile UpdaterConfig bundledConfig;
    private volatile UserPreferences currentUserPrefs = UserPreferences.defaults();
    private volatile boolean usingSourceOverride = false;
    private volatile DownloadRuntimeControl activeDownloadControl;
    private volatile Path pendingCommitJournalPath;
    private volatile boolean pendingCommitIsWindows = false;
    private volatile AgreementManifest currentAgreement;
    private volatile String currentAgreementMarkdown = "";
    private volatile boolean agreementAcceptedOrNotRequired = false;
    private volatile boolean startupOptionalGroupsPending = false;
    @FunctionalInterface
    public interface ManifestBytesFetcher {
        byte[] fetchBytes(URI uri, boolean noCache, long maxBytes) throws java.io.IOException;
    }

    private volatile Supplier<RuntimeEnvironment> runtimeEnvironmentSupplier;
    private volatile Supplier<Path> selfModJarPathSupplier;
    private volatile Function<HostPolicy, ManifestBytesFetcher> manifestFetcherFactory =
            hostPolicy -> new ManifestHttpFetcher(hostPolicy)::fetchBytes;
    private volatile boolean customManifestFetcherFactorySet = false;
    private volatile BiFunction<dev.chiffonupdater.core.config.VerifyConfig, VerifiedRelease, HandshakeVerificationResult> handshakeVerifier = null;
    private volatile UrlValidator releaseUrlValidatorOverride = null;
    private volatile long helperLockWaitTimeoutMs = 30_000L;
    private volatile long helperLockPollMs = 500L;

    public static final String HELPER_LOCK_FILENAME = "update.lock";

    /**
     * Structured result of probing {@code <instance>/.chiffon-staging/update.lock} without ever
     * creating or deleting the lock file.
     */
    public enum HelperLockProbeStatus {
        /** Lock file is absent or an exclusive lock was acquired and immediately released. */
        FREE,
        /** An active process currently holds the exclusive commit lock. */
        HELD,
        /** Unable to probe lock state due to I/O, permission, or unexpected path type error. */
        UNCERTAIN
    }

    public void setHelperLockWaitTimingForTesting(long timeoutMs, long pollMs) {
        this.helperLockWaitTimeoutMs = Math.max(0L, timeoutMs);
        this.helperLockPollMs = Math.max(10L, pollMs);
    }

    /**
     * Non-blocking structured probe for {@code <instance>/.chiffon-staging/update.lock}.
     * Distinguishes active lock contention ({@link HelperLockProbeStatus#HELD}) from I/O or permission
     * probe failures ({@link HelperLockProbeStatus#UNCERTAIN}). Never creates or deletes the lock file.
     */
    public static HelperLockProbeStatus probeHelperLock(Path instanceRoot) {
        Path lockFile = instanceRoot.toAbsolutePath().normalize()
                .resolve(TransactionStager.STAGING_ROOT_DIR)
                .resolve(HELPER_LOCK_FILENAME);
        if (!Files.exists(lockFile, LinkOption.NOFOLLOW_LINKS)) {
            return HelperLockProbeStatus.FREE;
        }
        if (!Files.isRegularFile(lockFile, LinkOption.NOFOLLOW_LINKS)) {
            return HelperLockProbeStatus.UNCERTAIN;
        }
        try (FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.WRITE)) {
            try (FileLock lock = ch.tryLock()) {
                return lock == null ? HelperLockProbeStatus.HELD : HelperLockProbeStatus.FREE;
            } catch (OverlappingFileLockException e) {
                return HelperLockProbeStatus.HELD;
            }
        } catch (IOException e) {
            if (isSharingViolation(e)) {
                return HelperLockProbeStatus.HELD;
            }
            return HelperLockProbeStatus.UNCERTAIN;
        }
    }

    private static boolean isSharingViolation(IOException e) {
        if (!(e instanceof FileSystemException fse)) {
            return false;
        }
        String msg = fse.getMessage();
        if (msg == null) {
            return false;
        }
        String lower = msg.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("being used by another process")
                || lower.contains("another process has locked")
                || lower.contains("sharing violation");
    }

    /**
     * Non-blocking probe for whether a background commit helper currently holds
     * {@code <instance>/.chiffon-staging/update.lock}. Never creates or deletes the lock file.
     */
    public static boolean isHelperLockHeld(Path instanceRoot) {
        return probeHelperLock(instanceRoot) == HelperLockProbeStatus.HELD;
    }

    public UpdateSessionController(PlatformEnvironment platform, UiScheduler uiScheduler, ClientLogger platformLogger) {
        this.platform = java.util.Objects.requireNonNull(platform, "platform");
        this.uiScheduler = uiScheduler != null ? uiScheduler : UiScheduler.direct();
        this.instanceRoot = this.platform.gameDirectory().toAbsolutePath().normalize();
        String mv = this.platform.modVersion();
        this.modVersion = (mv == null || mv.isBlank()) ? "dev" : mv.trim();
        this.logger = new UpdaterFileLogger(this.instanceRoot, platformLogger);
        this.progressTracker = new ProgressTracker();
        this.runtimeEnvironmentSupplier = this.platform::detectRuntimeEnvironment;
        this.selfModJarPathSupplier = () -> this.platform.locateSelfModJar().orElse(null);
    }

    public UpdateSessionController(PlatformEnvironment platform, UiScheduler uiScheduler) {
        this(platform, uiScheduler, null);
    }

    public UpdateSessionController(PlatformEnvironment platform) {
        this(platform, UiScheduler.direct(), null);
    }

    public UpdateSessionController(Path instanceRoot) {
        this(PlatformEnvironment.forHeadlessTest(instanceRoot, "dev"), UiScheduler.direct(), null);
    }

    public UpdateSessionController(Path instanceRoot, String modVersion) {
        this(PlatformEnvironment.forHeadlessTest(instanceRoot, modVersion), UiScheduler.direct(), null);
    }

    public PlatformEnvironment platform() {
        return platform;
    }

    public UiScheduler uiScheduler() {
        return uiScheduler;
    }

    public String modVersion() {
        return modVersion;
    }

    public BackgroundConfig backgroundConfig() {
        UpdaterConfig cfg = loadBundledConfigQuietly();
        return cfg != null ? cfg.background() : BackgroundConfig.EMPTY;
    }

    public BrandingConfig brandingConfig() {
        UpdaterConfig cfg = loadBundledConfigQuietly();
        return cfg != null ? cfg.branding() : BrandingConfig.EMPTY;
    }

    public HostPolicy hostPolicy() {
        UpdaterConfig cfg = loadBundledConfigQuietly();
        return cfg != null ? cfg.hostPolicy() : null;
    }

    public boolean isAgreementAcceptedOrNotRequired() {
        return agreementAcceptedOrNotRequired;
    }

    public boolean hasAgreement() {
        return currentAgreement != null;
    }

    public AgreementManifest currentAgreement() {
        return currentAgreement;
    }

    public String currentAgreementMarkdown() {
        return currentAgreementMarkdown;
    }

    public void acceptAgreement() {
        CompletableFuture<Boolean> f = pendingAgreementFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Boolean.TRUE);
        }
    }

    public void declineAgreementAndExit() {
        CompletableFuture<Boolean> f = pendingAgreementFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Boolean.FALSE);
        }
        requestClientShutdownSafe();
    }

    public SourceTrustGateLogic.SourceTrustPrompt pendingSourceTrustPrompt() {
        return pendingSourceTrustPrompt;
    }

    /**
     * Completes the mandatory first-use / Key-A-changed source trust gate ONLY when the player
     * explicitly checked confirmation ({@code userExplicitlyConfirmed == true}).
     */
    public void confirmSourceTrustAndContinue(boolean userExplicitlyConfirmed) {
        if (!userExplicitlyConfirmed) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.TRUST_CONFIRMATION_REQUIRED,
                    pendingSourceTrustPrompt != null ? pendingSourceTrustPrompt.evaluation().sourceId() : "unknown",
                    "Cannot confirm source trust without explicit player confirmation (userExplicitlyConfirmed=true)"
            );
        }
        CompletableFuture<Boolean> f = pendingSourceTrustFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Boolean.TRUE);
        }
    }

    /**
     * Cancels the mandatory source trust gate cleanly with ZERO trust record writes, ZERO state
     * writes, and ZERO file downloads.
     */
    public void declineSourceTrustAndExit() {
        CompletableFuture<Boolean> f = pendingSourceTrustFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Boolean.FALSE);
        }
        requestClientShutdownSafe();
    }

    public boolean isManagedByLauncher() {
        return LauncherBypassPolicy.isManagedByLauncher();
    }

    /**
     * Releases the startup gate silently when launched by Chiffon Launcher
     * ({@code -Dchiffon.managedByLauncher=true}), emitting one clear diagnostic log line and
     * performing zero network I/O or file mutations.
     */
    public void bypassForLauncher() {
        logger.info(LauncherBypassPolicy.bypassLogMessage());
        gateCleared.set(true);
        updateUi(prev -> new UiState(
                GateStatus.UP_TO_DATE,
                prev.packName(),
                prev.accentArgb(),
                false,
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                null
        ));
    }

    public Path instanceRoot() {
        return instanceRoot;
    }

    public Path configDir() {
        return instanceRoot.resolve("config");
    }

    public Path configFilePath() {
        return instanceRoot.resolve(CONFIG_RELATIVE_PATH);
    }

    public boolean hasConfigFile() {
        return Files.exists(configFilePath());
    }

    public void setRuntimeEnvironmentSupplier(Supplier<RuntimeEnvironment> supplier) {
        this.runtimeEnvironmentSupplier = supplier != null
                ? supplier
                : this::detectCurrentRuntimeEnvironment;
    }

    public void setManifestFetcherFactory(Function<HostPolicy, ManifestBytesFetcher> factory) {
        this.customManifestFetcherFactorySet = (factory != null);
        this.manifestFetcherFactory = factory != null
                ? factory
                : hostPolicy -> new ManifestHttpFetcher(hostPolicy)::fetchBytes;
    }

    /**
     * Resolves the i18n key for line 4 of the loading screen header, distinguishing standard HTTPS
     * verification from constrained signed-HTTP direct transport.
     */
    public static String verifiedSignatureTranslationKey(boolean signedHttpMode) {
        return signedHttpMode
                ? "chiffon_updater.signature.verified_signed_http"
                : "chiffon_updater.signature.verified";
    }

    /**
     * Releases the startup gate using the previously verified local installation when
     * {@code allow_offline_fallback = true} and the update server is unreachable.
     * Refuses if offline fallback was not authorized for the current failure.
     */
    public boolean proceedOfflineWithLocalVersion() {
        UiState current = uiState.get();
        if (!current.offlineFallbackAvailable() || current.offlineFallbackVersion() == null
                || current.offlineFallbackVersion().isBlank()) {
            logger.warn("Rejected offline fallback request: not eligible for current error state");
            return false;
        }
        String localVersion = current.offlineFallbackVersion();
        logger.warn("Player entered game via offline fallback with local installed version " + localVersion);
        pendingTitleToastKey.set("chiffon_updater.toast.offline_mode_entered");
        gateCleared.set(true);
        updateUi(prev -> new UiState(
                GateStatus.UP_TO_DATE,
                prev.packName(),
                prev.accentArgb(),
                false,
                localVersion,
                localVersion,
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                null,
                null,
                null,
                prev.signedHttpMode(),
                false,
                null
        ));
        return true;
    }

    public void setHandshakeVerifier(
            BiFunction<dev.chiffonupdater.core.config.VerifyConfig, VerifiedRelease, HandshakeVerificationResult> verifier
    ) {
        this.handshakeVerifier = verifier;
    }

    /**
     * Optional override for the URL validator used while verifying the release manifest.
     * Headless tests whose fixture hostnames do not exist in DNS can inject a validator built
     * with {@link UrlValidator#fromHostPolicy(dev.chiffonupdater.core.security.HostPolicy, boolean,
     * dev.chiffonupdater.core.bootstrap.SsrfGuard.DnsResolver)}. Pass {@code null} to restore the
     * configuration-derived validator, which is the production default and keeps DNS/SSRF checks on.
     */
    public void setReleaseUrlValidator(UrlValidator urlValidator) {
        this.releaseUrlValidatorOverride = urlValidator;
    }

    public void recheckFromMaintenance() {
        gateCleared.set(false);
        retryFromError(true);
    }

    /**
     * Evaluates effective auto-restart preference uniformly across Windows and POSIX (P1-7):
     * auto-restart runs ONLY when both user preference and bundled {@code restart_after_update} are {@code true}.
     */
    public static boolean shouldAutoRestart(UserPreferences prefs, UpdaterConfig config) {
        boolean userAllows = prefs != null ? prefs.autoRestartAfterUpdate() : UserPreferences.DEFAULT_AUTO_RESTART;
        boolean configAllows = config == null || config.restartAfterUpdate();
        return userAllows && configAllows;
    }

    /**
     * Evaluates whether the client startup gate should open the First-Run Setup Wizard,
     * skip cleanly (when previously dismissed without config), or run the standard updater.
     */
    public StartupDisposition evaluateStartupDisposition() {
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            return StartupDisposition.BYPASS_MANAGED_BY_LAUNCHER;
        }
        UserPreferences prefs = loadCurrentUserPreferences();
        return decideStartupDisposition(hasConfigFile(), prefs, false);
    }

    public static StartupDisposition decideStartupDisposition(boolean configExists, UserPreferences prefs) {
        return decideStartupDisposition(configExists, prefs, LauncherBypassPolicy.isManagedByLauncher());
    }

    public static StartupDisposition decideStartupDisposition(
            boolean configExists,
            UserPreferences prefs,
            boolean managedByLauncher
    ) {
        if (managedByLauncher) {
            return StartupDisposition.BYPASS_MANAGED_BY_LAUNCHER;
        }
        UserPreferences effective = prefs != null ? prefs : UserPreferences.defaults();
        if (configExists || effective.sourceOverride().enabled()) {
            return StartupDisposition.RUN_UPDATER;
        }
        if (effective.dismissSetupWizard()) {
            return StartupDisposition.SKIP_UNCONFIGURED;
        }
        return StartupDisposition.SHOW_SETUP_WIZARD;
    }

    /**
     * Releases the startup gate when the player chooses to skip setup (and optionally persists
     * {@code dismiss_setup_wizard: true} in {@code config/chiffon-updater-user.json}).
     */
    public void skipSetupWizardAndEnterGame(boolean dismissForever) {
        if (dismissForever) {
            try {
                UserPreferences current = loadCurrentUserPreferences();
                if (!current.dismissSetupWizard()) {
                    UserPreferences updated = current.withDismissSetupWizard(true);
                    UserPreferencesStore.save(instanceRoot, updated);
                    this.currentUserPrefs = updated;
                    logger.info("Persisted dismiss_setup_wizard=true to config/chiffon-updater-user.json");
                }
            } catch (java.io.IOException e) {
                logger.warn("Failed to persist dismiss_setup_wizard: " + e.getMessage());
            }
        }
        gateCleared.set(true);
        updateUi(prev -> new UiState(
                GateStatus.UP_TO_DATE,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                null
        ));
    }

    /**
     * Atomically writes an initial {@code config/chiffon-updater.json} after explicit human confirmation
     * in {@code ChiffonSetupWizardScreen}, without touching {@code config/chiffon-updater-user.json},
     * then immediately starts the standard update check.
     */
    public void importConfirmedConfigAndStart(UpdaterConfig confirmedConfig) throws java.io.IOException {
        UpdaterConfigWriter.writeAtomically(configFilePath(), confirmedConfig);
        this.bundledConfig = confirmedConfig;
        logger.info("Imported confirmed bootstrap configuration for '" + confirmedConfig.packName()
                + "' -> " + confirmedConfig.releaseUrl());
        startAfterSetupImport();
    }

    /**
     * Starts (or restarts) the standard update check after a config file is imported or placed on disk.
     */
    public void startAfterSetupImport() {
        this.bundledConfig = null;
        gateCleared.set(false);
        if (!workerRunning.compareAndSet(false, true)) {
            return;
        }
        this.lastRunWasUserTriggered = true;
        spawnWorker(true, false);
    }

    public RuntimeEnvironment detectCurrentRuntimeEnvironment() {
        return platform.detectRuntimeEnvironment();
    }

    public Path logsDir() {
        return logger.logsDir();
    }

    public boolean isGateCleared() {
        return gateCleared.get();
    }

    public UiState uiState() {
        return uiState.get();
    }

    public ProgressSnapshot progressSnapshot() {
        return progressTracker.snapshot();
    }

    public String activeTrustedFingerprint() {
        return activeTrustedFingerprint;
    }

    public void setAuthorizer(DownloadAuthorizer authorizer) {
        this.customAuthorizer = authorizer;
    }

    public Path detectSelfModJarPath() {
        return platform.locateSelfModJar().orElse(null);
    }

    public void setSelfModJarPathSupplier(Supplier<Path> supplier) {
        this.selfModJarPathSupplier = supplier != null ? supplier : this::detectSelfModJarPath;
    }

    public boolean hasOptionalGroups() {
        return !availableOptionalItems.isEmpty() || !availableOptionalGroups.isEmpty();
    }

    public boolean hasOptionalItems() {
        return !availableOptionalItems.isEmpty();
    }

    public List<OptionalGroupSpec> availableOptionalGroups() {
        return availableOptionalGroups;
    }

    public List<OptionalItemSpec> availableOptionalItems() {
        return availableOptionalItems;
    }

    public List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> availableOptionalCategories() {
        return availableOptionalCategories;
    }

    public List<OptionalGroupResolver.GroupSummary> optionalGroupSummaries() {
        return optionalGroupSummaries;
    }

    public Set<String> undecidedOptionalGroupIds() {
        return undecidedOptionalGroupIds;
    }

    public Set<String> undecidedOptionalItemIds() {
        return undecidedOptionalItemIds;
    }

    public Map<String, OptionalItemInstallStatusChecker.ItemInstallState> computeOptionalItemInstallStates() {
        LocalState state = StateStore.load(instanceRoot).state();
        return installStatusChecker.checkAll(instanceRoot, availableOptionalItems, state);
    }

    public boolean deleteInstalledOptionalSaveIfConfirmed(String itemId) throws java.io.IOException {
        boolean deleted = optionalSaveInstaller.deleteManagedSaveIfConfirmed(instanceRoot, itemId);
        if (deleted) {
            logger.info("Player explicitly confirmed deletion of managed optional save item: " + itemId);
        }
        return deleted;
    }

    public LegacyModDetector.DetectionResult pendingLegacyDetection() {
        return pendingLegacyDetection;
    }

    public void confirmOptionalGroupsGate(Map<String, Boolean> selections) {
        CompletableFuture<Optional<Map<String, Boolean>>> f = pendingOptionalGroupsFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Optional.of(Map.copyOf(selections)));
        }
    }

    public void cancelOptionalGroupsGateAndExit() {
        CompletableFuture<Optional<Map<String, Boolean>>> f = pendingOptionalGroupsFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Optional.empty());
        }
        requestClientShutdownSafe();
    }

    /**
     * Lightweight guidance step hint key for multi-gate first-run flows (P2-2).
     */
    public String startupGateHintKey(GateStatus gate) {
        if (gate == GateStatus.AGREEMENT_REQUIRED || gate == GateStatus.SOURCE_TRUST_CONFIRMATION) {
            return startupOptionalGroupsPending
                    ? "chiffon_updater.gate_hint.next_optional_groups"
                    : "chiffon_updater.gate_hint.ready_next_download";
        }
        if (gate == GateStatus.OPTIONAL_GROUPS_PROMPT || gate == GateStatus.LEGACY_MIGRATION_PROMPT) {
            return "chiffon_updater.gate_hint.ready_next_download";
        }
        return null;
    }

    public void confirmLegacyMigrationAndContinue() {
        CompletableFuture<Boolean> f = pendingLegacyMigrationFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Boolean.TRUE);
        }
    }

    public void cancelLegacyMigrationAndExit() {
        CompletableFuture<Boolean> f = pendingLegacyMigrationFuture.get();
        if (f != null && !f.isDone()) {
            f.complete(Boolean.FALSE);
        }
        requestClientShutdownSafe();
    }

    /**
     * Persists optional group selections into {@code config/chiffon-updater-user.json} without starting
     * an immediate sync (changes apply on next launch unless the player clicks Sync Now).
     */
    public void saveOptionalGroupSelections(Map<String, Boolean> selections) throws java.io.IOException {
        UserPreferences latest = loadCurrentUserPreferences();
        Map<String, Boolean> merged = new LinkedHashMap<>(latest.optionalGroupSelections());
        merged.putAll(selections);
        UserPreferences updated = latest.withOptionalGroupSelections(merged);
        UserPreferencesStore.save(instanceRoot, updated);
        Files.deleteIfExists(OptionalGroupStore.optionsFilePath(instanceRoot));
        this.currentUserPrefs = updated;
        logger.info("Saved optional_group_selections to config/chiffon-updater-user.json: " + merged);
    }

    public void saveOptionalItemSelections(Map<String, Boolean> selections) throws java.io.IOException {
        UserPreferences latest = loadCurrentUserPreferences();
        Map<String, Boolean> merged = new LinkedHashMap<>(latest.optionalItemSelections());
        merged.putAll(selections);
        UserPreferences updated = latest.withOptionalItemSelections(merged);
        UserPreferencesStore.save(instanceRoot, updated);
        this.currentUserPrefs = updated;
        logger.info("Saved optional_item_selections to config/chiffon-updater-user.json: " + merged.size() + " item(s)");
    }

    public void applyOptionalItemSelectionsAndSync(Map<String, Boolean> selections) throws java.io.IOException {
        saveOptionalItemSelections(selections);
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            bypassForLauncher();
            return;
        }
        if (!workerRunning.compareAndSet(false, true)) {
            return;
        }
        gateCleared.set(false);
        this.lastRunWasUserTriggered = true;
        spawnWorker(true, false);
    }

    /**
     * Persists optional group selections into {@code config/chiffon-updater-user.json} and immediately
     * triggers an incremental sync to install checked groups and safely remove unchecked groups.
     */
    public void applyOptionalGroupSelectionsAndSync(Map<String, Boolean> selections) throws java.io.IOException {
        saveOptionalGroupSelections(selections);
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            bypassForLauncher();
            return;
        }
        if (!workerRunning.compareAndSet(false, true)) {
            return;
        }
        gateCleared.set(false);
        this.lastRunWasUserTriggered = true;
        spawnWorker(true, false);
    }

    public boolean isLastRunRepair() {
        return lastRunWasRepair;
    }

    public boolean isUsingSourceOverride() {
        return usingSourceOverride;
    }

    public List<MirrorSpec> bundledMirrors() {
        UpdaterConfig cfg = loadBundledConfigQuietly();
        return cfg != null ? cfg.mirrorSpecs() : List.of();
    }

    public int bundledDefaultConcurrency() {
        UpdaterConfig cfg = loadBundledConfigQuietly();
        return cfg != null ? cfg.concurrency() : UpdaterConfig.DEFAULT_CONCURRENCY;
    }

    public UserPreferences loadCurrentUserPreferences() {
        UserPreferencesStore.LoadResult res = UserPreferencesStore.load(instanceRoot);
        this.currentUserPrefs = res.preferences();
        return res.preferences();
    }

    /**
     * Saves updated download preferences (mirror, concurrency, bandwidth cap, auto-restart) to
     * {@code config/chiffon-updater-user.json} and pushes live changes immediately into the active
     * {@link DownloadRuntimeControl} if a download is currently running.
     */
    public void applyLiveDownloadSettings(UserPreferences updated) throws java.io.IOException {
        UserPreferencesStore.save(instanceRoot, updated);
        this.currentUserPrefs = updated;
        DownloadRuntimeControl ctrl = this.activeDownloadControl;
        if (ctrl != null) {
            int effConc = updated.effectiveConcurrency(bundledDefaultConcurrency());
            ctrl.setConcurrency(effConc);
            ctrl.setBandwidthLimitKbps(updated.bandwidthLimitKbps());
            UpdaterConfig b = loadBundledConfigQuietly();
            URI nextMirrorUri = (b != null)
                    ? b.findMirrorById(updated.preferredMirrorId()).map(MirrorSpec::baseUrl).orElse(null)
                    : null;
            boolean switched = ctrl.switchPreferredMirror(nextMirrorUri);
            logger.info("Applied live download settings (mirror=" + updated.preferredMirrorId()
                    + ", switched=" + switched
                    + ", concurrency=" + effConc
                    + ", bandwidthKbps=" + updated.bandwidthLimitKbps()
                    + ", autoRestart=" + updated.autoRestartAfterUpdate() + ")");
        }
    }

    /**
     * Saves full user preferences (including confirmed high-risk {@code source_override}) to
     * {@code config/chiffon-updater-user.json}.
     */
    public void saveUserPreferences(UserPreferences updated) throws java.io.IOException {
        UserPreferencesStore.save(instanceRoot, updated);
        this.currentUserPrefs = updated;
        this.usingSourceOverride = updated.sourceOverride().enabled();
        DownloadRuntimeControl ctrl = this.activeDownloadControl;
        if (ctrl != null) {
            ctrl.setConcurrency(updated.effectiveConcurrency(bundledDefaultConcurrency()));
            ctrl.setBandwidthLimitKbps(updated.bandwidthLimitKbps());
        }
    }

    /**
     * Error-screen anti-brick fallback: disables {@code source_override}, persists cleanly,
     * and immediately retries against the bundled modpack default source.
     */
    public void restoreDefaultSourceAndRetry() {
        try {
            UserPreferences loaded = UserPreferencesStore.load(instanceRoot).preferences();
            UserPreferences restored = loaded.withSourceOverride(SourceOverrideConfig.DISABLED);
            UserPreferencesStore.save(instanceRoot, restored);
            this.currentUserPrefs = restored;
            this.usingSourceOverride = false;
            logger.info("Restored bundled default update source from error screen and retrying");
        } catch (java.io.IOException e) {
            logger.warn("Failed to persist restored default source: " + e.getMessage());
        }
        retryFromError(true);
    }

    /**
     * Invoked when the player clicks "Quit & Apply Update" on the {@link GateStatus#READY_TO_APPLY_EXIT}
     * screen ({@code auto_restart_after_update == false}): dispatches the helper in commit-and-exit mode
     * (no {@code --relaunch}) on Windows, or exits directly on POSIX where files are already committed.
     */
    public void quitAndApplyPendingUpdate() {
        if (pendingCommitIsWindows && pendingCommitJournalPath != null) {
            HelperDispatcher.DispatchResult dispatch = HelperDispatcher.dispatchWindowsCommit(
                    instanceRoot,
                    pendingCommitJournalPath,
                    false,
                    platform
            );
            logger.info("Windows helper commit-and-exit dispatch: " + dispatch.detail());
        }
        requestClientShutdownSafe();
    }

    private UpdaterConfig loadBundledConfigQuietly() {
        UpdaterConfig cached = this.bundledConfig;
        if (cached != null) {
            return cached;
        }
        try {
            UpdaterConfig loaded = UpdaterConfigLoader.load(instanceRoot.resolve(CONFIG_RELATIVE_PATH));
            this.bundledConfig = loaded;
            return loaded;
        } catch (Exception ignored) {
            return null;
        }
    }

    public void logDiagnosticInfo(String message) {
        logger.info(message);
    }

    public String consumePendingTitleToastKey() {
        return pendingTitleToastKey.getAndSet(null);
    }

    public void startIfNeeded() {
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            bypassForLauncher();
            return;
        }
        if (gateCleared.get()) {
            return;
        }
        if (!workerRunning.compareAndSet(false, true)) {
            return;
        }
        this.lastRunWasUserTriggered = false;
        spawnWorker(false, false);
    }

    public void retryFromError(boolean manualRetry) {
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            bypassForLauncher();
            return;
        }
        if (!workerRunning.compareAndSet(false, true)) {
            return;
        }
        this.lastRunWasUserTriggered = manualRetry;
        spawnWorker(manualRetry, false);
    }

    /**
     * Triggers full integrity repair bypassing the local {@code size+mtime} hash cache (FR-9.11, A41).
     */
    public void startRepair() {
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            bypassForLauncher();
            return;
        }
        if (!workerRunning.compareAndSet(false, true)) {
            return;
        }
        gateCleared.set(false);
        this.lastRunWasUserTriggered = true;
        spawnWorker(true, true);
    }

    public void submitPasscode(String enteredPasscode) {
        CompletableFuture<Optional<String>> future = pendingPasscodeFuture.get();
        if (future == null || future.isDone()) {
            return;
        }
        updateUi(prev -> new UiState(
                prev.gateStatus(),
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                prev.passcodePrompt(),
                true,
                prev.errorReport(),
                prev.statusNoteKey(),
                prev.environmentCheckResult(),
                prev.maintenanceStatus(),
                prev.signedHttpMode(),
                false,
                null
        ));
        future.complete(Optional.of(enteredPasscode == null ? "" : enteredPasscode));
    }

    public void cancelPasscode() {
        CompletableFuture<Optional<String>> future = pendingPasscodeFuture.getAndSet(null);
        if (future != null && !future.isDone()) {
            future.complete(Optional.empty());
        }
    }

    private void spawnWorker(boolean resetCircuitBreaker, boolean repairMode) {
        this.lastRunWasRepair = repairMode;
        progressTracker.setPhase(SyncPhase.CHECKING_RECOVERY, "");
        updateUi(prev -> new UiState(
                GateStatus.RUNNING,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                repairMode ? "chiffon_updater.status.repairing" : null
        ));

        Thread worker = new Thread(() -> runWorker(resetCircuitBreaker, repairMode), "chiffon-updater-worker");
        worker.setDaemon(true);
        worker.start();
    }

    private void runWorker(boolean resetCircuitBreaker, boolean repairMode) {
        Set<String> redactKeys = Set.of();
        UpdaterConfig activeConfig = null;
        StateLoadResult activeLocalStateLoad = null;
        String activeSourceId = null;
        boolean inManifestOrHandshakeStage = false;
        try {
            logger.info("Starting Chiffon Updater check in " + instanceRoot
                    + " (Java " + System.getProperty("java.version") + ", " + PlatformDetector.detectCurrent().manifestKey() + ")");

            if (resetCircuitBreaker) {
                RestartLoopGuard.resetOnManualRetry(instanceRoot);
                logger.info("Cleared restart loop circuit breaker counter on manual retry (FR-5.10)");
            }

            // 1. Validate bundled config/chiffon-updater.json + local config/chiffon-updater-user.json BEFORE any network I/O (FR-2.2)
            UserPreferencesStore.LoadResult userPrefsLoad = UserPreferencesStore.load(instanceRoot);
            for (String warning : userPrefsLoad.warnings()) {
                logger.warn("[UserPreferences] " + warning);
            }
            UserPreferences userPrefs = userPrefsLoad.preferences();
            this.currentUserPrefs = userPrefs;
            this.usingSourceOverride = userPrefs.sourceOverride().enabled();

            Path configPath = instanceRoot.resolve(CONFIG_RELATIVE_PATH);
            EffectiveConfigResolver.EffectiveUpdaterConfig effective;
            if (Files.exists(configPath)) {
                UpdaterConfig bundled = UpdaterConfigLoader.load(configPath);
                this.bundledConfig = bundled;
                effective = EffectiveConfigResolver.resolve(bundled, userPrefs);
            } else if (userPrefs.sourceOverride().enabled()) {
                this.bundledConfig = null;
                effective = EffectiveConfigResolver.resolveFromSourceOverrideOnly(userPrefs);
            } else {
                // Triggers standard ConfigValidationException(FILE_NOT_FOUND) if somehow invoked directly without config
                UpdaterConfig bundled = UpdaterConfigLoader.load(configPath);
                this.bundledConfig = bundled;
                effective = EffectiveConfigResolver.resolve(bundled, userPrefs);
            }
            UpdaterConfig config = effective.effectiveConfig();
            activeConfig = config;
            activeSourceId = effective.sourceId();
            final boolean signedHttpActive = config.isSignedHttpActive();
            this.usingSourceOverride = effective.usingSourceOverride();
            int accentArgb = parseHexRgb(config.theme().accent());
            activeTrustedFingerprint = config.trustedKeys().isEmpty() ? "" : config.trustedKeys().get(0).shortFingerprint();
            if (signedHttpActive) {
                logger.warn("Signed-HTTP mode is ACTIVE for bound primary origin "
                        + config.signedHttpOrigin().map(o -> o.displayAuthority()).orElse("unknown")
                        + " (Ed25519 signature & SHA-256 verification remain strictly enforced; third-party links remain HTTPS-only)");
            }
            if (effective.usingSourceOverride()) {
                logger.warn("Custom receive source_override is ACTIVE (source_id=" + effective.sourceId().substring(0, 16)
                        + ", release_url=" + config.releaseUrl() + ")");
            }

            // 2.0 If a previous background commit helper still holds .chiffon-staging/update.lock
            // (e.g. player reopened the launcher right after Quit & Apply), wait cleanly on the loading screen
            // instead of spawning a duplicate helper or exiting abruptly (Scheme A / Batch 4).
            // Distinguish active lock contention (HELD) from I/O/permission errors (UNCERTAIN); NEVER delete update.lock.
            HelperLockProbeStatus lockProbe = probeHelperLock(instanceRoot);
            if (lockProbe == HelperLockProbeStatus.UNCERTAIN) {
                logger.warn("Unable to probe helper commit lock update.lock due to I/O or permission error; pausing safely without deleting lock file");
                UpdaterDiagnosticFormatter.ErrorReport busyReport =
                        UpdaterDiagnosticFormatter.helperBusy(activeTrustedFingerprint);
                updateUi(prev -> new UiState(
                        GateStatus.ERROR,
                        config.packName(),
                        accentArgb,
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        busyReport,
                        null
                ));
                return;
            }
            if (lockProbe == HelperLockProbeStatus.HELD) {
                logger.info("Background update helper currently holds update.lock; waiting cleanly for completion");
                updateUi(prev -> new UiState(
                        GateStatus.RUNNING,
                        config.packName(),
                        accentArgb,
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        "chiffon_updater.status.helper_in_progress",
                        null,
                        null,
                        signedHttpActive,
                        false,
                        null
                ));
                long deadline = System.nanoTime() + (helperLockWaitTimeoutMs * 1_000_000L);
                while ((lockProbe = probeHelperLock(instanceRoot)) == HelperLockProbeStatus.HELD
                        && System.nanoTime() < deadline) {
                    Thread.sleep(helperLockPollMs);
                }
                if (lockProbe != HelperLockProbeStatus.FREE) {
                    logger.warn("Background update helper lock probe did not become FREE (" + lockProbe + ") after "
                            + helperLockWaitTimeoutMs + "ms; pausing on Retry screen instead of spawning duplicate helper");
                    UpdaterDiagnosticFormatter.ErrorReport busyReport =
                            UpdaterDiagnosticFormatter.helperBusy(activeTrustedFingerprint);
                    updateUi(prev -> new UiState(
                            GateStatus.ERROR,
                            config.packName(),
                            accentArgb,
                            prev.firstInstall(),
                            prev.currentVersion(),
                            prev.targetVersion(),
                            prev.verifiedKeyFingerprint(),
                            prev.verifiedPublishedRaw(),
                            prev.announcement(),
                            prev.liveNoticeTitle(),
                            prev.liveNoticeBody(),
                            null,
                            false,
                            busyReport,
                            null
                    ));
                    return;
                }
            }

            StateLoadResult localStateLoad = StateStore.load(instanceRoot);
            activeLocalStateLoad = localStateLoad;
            final boolean initialStateMissing = (localStateLoad.status() == StateLoadResult.Status.MISSING);
            LocalState localState = localStateLoad.state();
            String installedVersion = localState.installedVersionOptional().orElse(null);
            boolean firstInstall = installedVersion == null;
            progressTracker.setVersions(installedVersion, null);

            updateUi(prev -> new UiState(
                    GateStatus.RUNNING,
                    config.packName(),
                    accentArgb,
                    firstInstall,
                    installedVersion,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    false,
                    null,
                    null,
                    null,
                    null,
                    signedHttpActive,
                    false,
                    null
            ));

            // 2. Check unfinished .chiffon-journal.json BEFORE any network/re-download (FR-5.4, FR-5.8~5.11)
            Optional<TransactionJournal> pendingJournalOpt = JournalStore.load(instanceRoot);
            if (pendingJournalOpt.isPresent()) {
                TransactionJournal pending = pendingJournalOpt.get();
                RestartLoopGuard.RestartDecision guard = RestartLoopGuard.evaluate(localState, pending.targetVersion());
                if (guard.circuitBroken()) {
                    logger.warn("Restart loop guard tripped for pending journal target " + pending.targetVersion()
                            + " after " + guard.attempts() + " attempts");
                    SyncResult broken = new SyncResult(
                            SyncResult.Status.CIRCUIT_BROKEN,
                            pending.targetVersion(),
                            null,
                            localState,
                            JournalStore.journalFilePath(instanceRoot),
                            guard.lastFailure(),
                            guard,
                            true
                    );
                    publishSyncFailure(broken);
                    return;
                }

                if (PlatformDetector.detectCurrent().isWindows()) {
                    TransactionCommitter verifierCommitter = new TransactionCommitter();
                    TransactionCommitter.StagingVerificationResult stagingCheck =
                            verifierCommitter.verifyStagingIntegrity(instanceRoot, pending);
                    if (!stagingCheck.valid()) {
                        String reason = stagingCheck.firstFailure() != null
                                ? stagingCheck.firstFailure().category() + ": " + stagingCheck.firstFailure().offendingPath()
                                : "unknown";
                        logger.warn("Pending journal staging for " + pending.targetVersion()
                                + " failed integrity check (" + stagingCheck.invalidCount()
                                + " file(s) missing/corrupted, first=" + reason
                                + "); clearing stale journal and re-staging cleanly from download");
                        JournalStore.delete(instanceRoot);
                        try {
                            Path staleStaging = new PathSafetyPolicy().resolveInsideTrustedDir(instanceRoot, pending.stagingRelativeDir());
                            AtomicFileOps.deleteRecursivelyQuietly(staleStaging);
                        } catch (RuntimeException ignored) {
                        }
                    } else {
                        logger.info("Resuming unfinished Windows journal for " + pending.targetVersion() + " via helper (FR-5.4)");
                        handleWindowsHelperHandoff(JournalStore.journalFilePath(instanceRoot), pending.targetVersion(), config);
                        return;
                    }
                }
            }

            // 3. Fetch & verify offline signature chain: release.json + .sig -> Key B Handshake -> Environment -> Agreement (FR-3.1~3.3, P1-1)
            progressTracker.setPhase(SyncPhase.VERIFYING_SIGNATURES, "");
            ManifestBytesFetcher manifestFetcher = customManifestFetcherFactorySet
                    ? manifestFetcherFactory.apply(config.hostPolicy())
                    : new ManifestHttpFetcher(config.createUrlValidator())::fetchBytes;
            URI releaseUrl = config.releaseUrl();
            URI sigUrl = ManifestHttpFetcher.deriveSignatureUrl(releaseUrl);

            inManifestOrHandshakeStage = true;
            byte[] rawReleaseBytes = manifestFetcher.fetchBytes(releaseUrl, true, ManifestHttpFetcher.MAX_MANIFEST_BYTES);
            byte[] rawSigBytes = manifestFetcher.fetchBytes(sigUrl, true, 16 * 1024);
            String sigBase64 = new String(rawSigBytes, StandardCharsets.UTF_8).trim();

            SignatureChainVerifier verifier = new SignatureChainVerifier();
            UrlValidator releaseUrlValidator = releaseUrlValidatorOverride != null
                    ? releaseUrlValidatorOverride
                    : config.createUrlValidator();
            VerifiedRelease verifiedRelease = verifier.verifyRelease(rawReleaseBytes, sigBase64, config, releaseUrlValidator);
            activeTrustedFingerprint = verifiedRelease.signingKey().shortFingerprint();
            logger.info("Verified release " + verifiedRelease.manifest().version()
                    + " signed by key_id=" + verifiedRelease.signingKey().keyId()
                    + " fp=" + verifiedRelease.signingKey().shortFingerprint()
                    + " sha256=" + verifiedRelease.releaseSha256());

            // 3.0 Dual-Trust-Anchor Gate (P1-1):
            // Verify Key B second-anchor handshake IMMEDIATELY after Key A verifyRelease,
            // BEFORE Maintenance check, EnvironmentChecker, agreement fetch/prompt, or any .chiffon-state.json write!
            BiFunction<dev.chiffonupdater.core.config.VerifyConfig, VerifiedRelease, HandshakeVerificationResult> hsFn = this.handshakeVerifier;
            HandshakeVerificationResult handshakeResult = hsFn != null
                    ? hsFn.apply(config.verify(), verifiedRelease)
                    : new HandshakeClient(
                            config.createHandshakeUrlValidator(),
                            config.hostPolicy(),
                            HandshakeClient.DEFAULT_TIMEOUT,
                            java.time.Clock.systemUTC()
                    ).verify(config.verify(), verifiedRelease);
            inManifestOrHandshakeStage = false;
            String liveNoticeTitle = null;
            String liveNoticeBody = null;
            DownloadAuthorizer effectiveAuthorizer = customAuthorizer != null
                    ? customAuthorizer
                    : NoOpDownloadAuthorizer.INSTANCE;

            if (handshakeResult.isVerified()) {
                logger.info("Verified second-anchor handshake (Key B fp="
                        + handshakeResult.keyBFingerprint().orElse("unknown") + ")");
                String localeCode = currentLocaleSafe();
                Optional<LiveNotice> noticeOpt = handshakeResult.liveNotice();
                if (noticeOpt.isPresent()) {
                    LiveNotice notice = noticeOpt.get();
                    liveNoticeTitle = notice.titleFor(localeCode).orElse(null);
                    liveNoticeBody = notice.bodyFor(localeCode).orElse(null);
                }
                // P0-3: Maintenance Mode Gate — immediately block before environment checks, agreement, or downloads!
                if (handshakeResult.isMaintenanceEnabled()) {
                    MaintenanceStatus maint = handshakeResult.maintenance().orElse(MaintenanceStatus.DISABLED);
                    logger.warn("Server maintenance mode is ACTIVE (eta=" + maint.eta().orElse("none")
                            + "); blocking update flow with zero downloads/writes");
                    final String maintLiveTitle = liveNoticeTitle;
                    final String maintLiveBody = liveNoticeBody;
                    updateUi(prev -> new UiState(
                            GateStatus.MAINTENANCE,
                            config.packName(),
                            accentArgb,
                            firstInstall,
                            installedVersion,
                            verifiedRelease.manifest().version(),
                            verifiedRelease.signingKey().shortFingerprint(),
                            verifiedRelease.manifest().publishedRaw(),
                            verifiedRelease.manifest().announcement().orElse(null),
                            maintLiveTitle,
                            maintLiveBody,
                            null,
                            false,
                            null,
                            null,
                            null,
                            maint,
                            signedHttpActive,
                            false,
                            null
                    ));
                    return;
                }
                if (customAuthorizer == null && config.verify().verifyUrl().isPresent()) {
                    Optional<DownloadAuthDescriptor> authOpt = handshakeResult.downloadAuth();
                    if (authOpt.isPresent()) {
                        URI verifyUri = config.verify().verifyUrl().get();
                        if ("http".equalsIgnoreCase(verifyUri.getScheme())) {
                            if (authOpt.get().required()) {
                                throw DownloadAuthException.plaintextAuthForbidden(
                                        "Server requires /pack/auth passcode over cleartext http:// ("
                                                + verifyUri + "); plaintext credential transmission is forbidden"
                                );
                            }
                        } else {
                            effectiveAuthorizer = new HandshakeDownloadAuthorizer(
                                    verifyUri,
                                    authOpt.get()
                            );
                        }
                    }
                }
            } else if (handshakeResult.warningMessage().isPresent()) {
                logger.warn("Second-anchor handshake warning (" + handshakeResult.status() + "): "
                        + handshakeResult.warningMessage().get());
            }

            // 3a. Strict Runtime Environment Version Gate:
            // Order: Key A Ed25519 verified -> Key B Handshake verified -> Environment Check -> Agreement -> Passcode / Download.
            // Any mismatch immediately aborts with ZERO downloads and ZERO local file modifications.
            RuntimeEnvironment activeEnv = runtimeEnvironmentSupplier.get();
            EnvironmentChecker.CheckResult envCheck = EnvironmentChecker.check(
                    verifiedRelease.manifest().environment(),
                    activeEnv
            );
            if (!envCheck.compatible()) {
                logger.warn("Runtime environment mismatch detected for target release "
                        + verifiedRelease.manifest().version()
                        + "; aborting update with zero downloads/writes: "
                        + envCheck.mismatches());
                final String envLiveTitle = liveNoticeTitle;
                final String envLiveBody = liveNoticeBody;
                updateUi(prev -> new UiState(
                        GateStatus.ENVIRONMENT_MISMATCH,
                        config.packName(),
                        accentArgb,
                        firstInstall,
                        installedVersion,
                        verifiedRelease.manifest().version(),
                        verifiedRelease.signingKey().shortFingerprint(),
                        verifiedRelease.manifest().publishedRaw(),
                        verifiedRelease.manifest().announcement().orElse(null),
                        envLiveTitle,
                        envLiveBody,
                        null,
                        false,
                        null,
                        null,
                        envCheck,
                        null,
                        signedHttpActive,
                        false,
                        null
                ));
                return;
            }

            // One-time migration from legacy .chiffon-options.json into config/chiffon-updater-user.json (P3-2)
            List<OptionalGroupSpec> releaseOptionalGroups = verifiedRelease.manifest().optionalGroups();
            List<OptionalItemSpec> releaseOptionalItems = verifiedRelease.manifest().optionalItems();
            if (!releaseOptionalGroups.isEmpty() && Files.exists(OptionalGroupStore.optionsFilePath(instanceRoot))) {
                try {
                    userPrefs = UserPreferencesStore.migrateLegacyOptionsIfPresent(instanceRoot, releaseOptionalGroups);
                    this.currentUserPrefs = userPrefs;
                    logger.info("Migrated legacy .chiffon-options.json into config/chiffon-updater-user.json and removed legacy file");
                } catch (java.io.IOException e) {
                    logger.warn("Failed to migrate legacy .chiffon-options.json: " + e.getMessage());
                }
            }
            if (!releaseOptionalItems.isEmpty()) {
                OptionalItemResolver.MigrationResult itemMig = OptionalItemResolver.migrateGroupSelectionsToItems(
                        releaseOptionalItems,
                        userPrefs.optionalItemSelections(),
                        userPrefs.optionalGroupSelections(),
                        Optional.empty()
                );
                if (itemMig.migratedAny()) {
                    try {
                        userPrefs = userPrefs.withOptionalItemSelections(itemMig.mergedItemSelections());
                        UserPreferencesStore.save(instanceRoot, userPrefs);
                        this.currentUserPrefs = userPrefs;
                        logger.info("Migrated legacy optional_group_selections into per-item optional_item_selections ("
                                + itemMig.mergedItemSelections().size() + " item(s))");
                    } catch (java.io.IOException e) {
                        logger.warn("Failed to persist migrated optional_item_selections: " + e.getMessage());
                    }
                }
                this.startupOptionalGroupsPending = !OptionalItemResolver.findNewlyDiscoveredItemIds(
                        releaseOptionalItems,
                        userPrefs.optionalItemSelections(),
                        userPrefs.optionalGroupSelections(),
                        Optional.empty()
                ).isEmpty();
            } else {
                this.startupOptionalGroupsPending = !releaseOptionalGroups.isEmpty()
                        && OptionalGroupResolver.hasUndecidedGroups(releaseOptionalGroups, userPrefs.optionalGroupSelections());
            }

            // 3b. Strict Pre-Download Source Trust & Agreement Gate
            // Order: Key A -> Key B -> Maintenance -> Environment -> Mandatory Source Trust (+ merged Agreement) -> Optional -> Download
            Optional<AgreementManifest> agreementOpt = verifiedRelease.manifest().agreement();
            AgreementManifest activeAgreement = null;
            boolean agreementNeedsAcceptance = false;
            if (agreementOpt.isPresent()) {
                AgreementManifest ag = agreementOpt.get();
                URI packBaseUri = PackUrlEncoder.parentDirectoryUri(verifiedRelease.manifest().pack().url());
                URI agreementUri = PackUrlEncoder.resolveRelative(packBaseUri, ag.contentFile());
                byte[] agBytes = manifestFetcher.fetchBytes(agreementUri, true, 256 * 1024);
                String actualAgSha = HashUtil.sha256Hex(agBytes);
                if (!HashUtil.constantTimeEqualsHex(ag.sha256(), actualAgSha)) {
                    throw new SignatureChainException(
                            SignatureChainException.ChainStage.RELEASE_MANIFEST,
                            SignatureChainException.ErrorCode.PACK_HASH_MISMATCH,
                            "Agreement content SHA-256 mismatch: expected " + ag.sha256() + " but got " + actualAgSha,
                            ag.sha256(),
                            actualAgSha
                    );
                }
                activeAgreement = ag;
                this.currentAgreement = ag;
                this.currentAgreementMarkdown = new String(agBytes, StandardCharsets.UTF_8);
                agreementNeedsAcceptance = AgreementManifest.requiresUserAcceptance(agreementOpt, localState, effective.sourceId());
            } else {
                this.currentAgreement = null;
                this.currentAgreementMarkdown = "";
            }

            // Evaluate local-only trust record from config/chiffon-updater-user.json (server config CANNOT skip this gate)
            SourceTrustEvaluator.TrustEvaluationResult prelimTrust = SourceTrustEvaluator.evaluate(
                    verifiedRelease,
                    config.releaseUrl(),
                    List.of(),
                    userPrefs,
                    dev.chiffonupdater.core.modrinth.ModrinthClientConfig.KNOWN_MODRINTH_MIRROR_HOSTS
            );
            SourceTrustGateLogic.CombinedGateDecision gateDecision =
                    SourceTrustGateLogic.resolveGate(prelimTrust, agreementNeedsAcceptance);

            VerifiedPackToml verifiedPack = null;
            VerifiedIndexToml verifiedIndex = null;

            if (gateDecision == SourceTrustGateLogic.CombinedGateDecision.SHOW_TRUST_CONFIRM) {
                // Fetch & Key-A-verify pack.toml + index.toml (pure signed metadata, zero pack files downloaded/written)
                // so the player sees transparent SourceCompositionSummary & self-hosted .jar preview before trusting.
                byte[] rawPackBytesPre = manifestFetcher.fetchBytes(
                        verifiedRelease.manifest().pack().url(),
                        true,
                        ManifestHttpFetcher.MAX_MANIFEST_BYTES
                );
                verifiedPack = verifier.verifyPackToml(verifiedRelease, rawPackBytesPre);

                URI indexUrlPre = PackUrlEncoder.resolveRelative(
                        PackUrlEncoder.parentDirectoryUri(verifiedRelease.manifest().pack().url()),
                        verifiedPack.indexInfo().file()
                );
                byte[] rawIndexBytesPre = manifestFetcher.fetchBytes(indexUrlPre, false, ManifestHttpFetcher.MAX_MANIFEST_BYTES);
                verifiedIndex = verifier.verifyIndexToml(verifiedPack, rawIndexBytesPre);

                List<PackFileSpec> previewSpecs = resolveFilesForTrustComposition(
                        verifiedRelease,
                        verifiedIndex,
                        manifestFetcher
                );
                SourceTrustEvaluator.TrustEvaluationResult fullTrustEval = SourceTrustEvaluator.evaluate(
                        verifiedRelease,
                        config.releaseUrl(),
                        previewSpecs,
                        userPrefs,
                        dev.chiffonupdater.core.modrinth.ModrinthClientConfig.KNOWN_MODRINTH_MIRROR_HOSTS
                );

                this.agreementAcceptedOrNotRequired = !agreementNeedsAcceptance;
                logger.info("Mandatory source trust gate triggered (status=" + fullTrustEval.status()
                        + ", source=" + fullTrustEval.sourceId()
                        + ", totalFiles=" + fullTrustEval.composition().totalFileCount()
                        + ", modrinth=" + fullTrustEval.composition().modrinthOfficialFileCount()
                        + ", selfHosted=" + fullTrustEval.composition().selfHostedOrThirdPartyFileCount()
                        + ", selfHostedJars=" + fullTrustEval.composition().selfHostedJarCount()
                        + ", mergedAgreement=" + agreementNeedsAcceptance + ")");

                boolean trustConfirmed = awaitUserSourceTrustConfirmation(
                        config,
                        verifiedRelease,
                        accentArgb,
                        firstInstall,
                        installedVersion,
                        new SourceTrustGateLogic.SourceTrustPrompt(
                                fullTrustEval,
                                agreementNeedsAcceptance ? activeAgreement : null,
                                agreementNeedsAcceptance ? this.currentAgreementMarkdown : ""
                        )
                );
                if (!trustConfirmed) {
                    logger.info("Player declined source trust confirmation for " + fullTrustEval.sourceId()
                            + "; exiting cleanly with zero trust writes and zero downloads");
                    return;
                }

                userPrefs = SourceTrustEvaluator.confirmAndSave(instanceRoot, fullTrustEval, true, Instant.now());
                this.currentUserPrefs = userPrefs;
                logger.info("Persisted explicit player source trust for " + fullTrustEval.sourceId()
                        + " (keyFp=" + SourceTrustGateLogic.shortFingerprint(fullTrustEval.currentKeyAFingerprint()) + ")");

                if (agreementNeedsAcceptance && activeAgreement != null) {
                    localState = localState.withAcceptedAgreement(effective.sourceId(), activeAgreement.sha256());
                    StateStore.save(instanceRoot, localState);
                    logger.info("Player accepted merged agreement v" + activeAgreement.version()
                            + " under source_id=" + effective.sourceId());
                }
                this.agreementAcceptedOrNotRequired = true;
            } else if (gateDecision == SourceTrustGateLogic.CombinedGateDecision.SHOW_AGREEMENT_ONLY && activeAgreement != null) {
                this.agreementAcceptedOrNotRequired = false;
                logger.info("Agreement v" + activeAgreement.version() + " requires player confirmation before download (sha256="
                        + activeAgreement.sha256().substring(0, 12) + ")");
                boolean accepted = awaitUserAgreementAcceptance(config, verifiedRelease, accentArgb, firstInstall, installedVersion);
                if (!accepted) {
                    // Declining MUST exit cleanly with ZERO downloads and ZERO local file writes
                    logger.info("Player declined agreement v" + activeAgreement.version() + "; exiting cleanly with zero downloads/writes");
                    return;
                }
                localState = localState.withAcceptedAgreement(effective.sourceId(), activeAgreement.sha256());
                StateStore.save(instanceRoot, localState);
                this.agreementAcceptedOrNotRequired = true;
                logger.info("Player accepted agreement v" + activeAgreement.version() + " under source_id=" + effective.sourceId());
            } else {
                this.agreementAcceptedOrNotRequired = true;
            }

            ChangelogHistoryStore.recordVerifiedRelease(instanceRoot, verifiedRelease);
            progressTracker.setVersions(installedVersion, verifiedRelease.manifest().version());

            AnnouncementContent ann = verifiedRelease.manifest().announcement().orElse(null);
            final String resolvedLiveTitle = liveNoticeTitle;
            final String resolvedLiveBody = liveNoticeBody;
            updateUi(prev -> new UiState(
                    GateStatus.RUNNING,
                    config.packName(),
                    accentArgb,
                    firstInstall,
                    installedVersion,
                    verifiedRelease.manifest().version(),
                    verifiedRelease.signingKey().shortFingerprint(),
                    verifiedRelease.manifest().publishedRaw(),
                    ann,
                    resolvedLiveTitle,
                    resolvedLiveBody,
                    null,
                    false,
                    null,
                    repairMode ? "chiffon_updater.status.repairing" : null,
                    null,
                    null,
                    signedHttpActive,
                    false,
                    null
            ));

            if (verifiedPack == null || verifiedIndex == null) {
                byte[] rawPackBytes = manifestFetcher.fetchBytes(
                        verifiedRelease.manifest().pack().url(),
                        true,
                        ManifestHttpFetcher.MAX_MANIFEST_BYTES
                );
                verifiedPack = verifier.verifyPackToml(verifiedRelease, rawPackBytes);

                URI indexUrl = PackUrlEncoder.resolveRelative(
                        PackUrlEncoder.parentDirectoryUri(verifiedRelease.manifest().pack().url()),
                        verifiedPack.indexInfo().file()
                );
                byte[] rawIndexBytes = manifestFetcher.fetchBytes(indexUrl, false, ManifestHttpFetcher.MAX_MANIFEST_BYTES);
                verifiedIndex = verifier.verifyIndexToml(verifiedPack, rawIndexBytes);
            }
            VerifiedSignatureChain chain = new VerifiedSignatureChain(verifiedRelease, verifiedPack, verifiedIndex);

            // Cache optional items/groups metadata & known sizes for Startup Gate and Config/Main Menu screens (v0.2.1 UX-OPT-001)
            this.availableOptionalGroups = verifiedRelease.manifest().optionalGroups();
            this.availableOptionalCategories = verifiedRelease.manifest().optionalCategories();
            List<PackFileSpec> directSpecs = List.of();
            if (verifiedRelease.manifest().hasOptionalContent()) {
                try {
                    IndexToml parsedIdx = IndexTomlParser.parse(verifiedIndex.rawBytes(), new PathSafetyPolicy());
                    directSpecs = parsedIdx.files().stream()
                            .filter(e -> !e.metafile())
                            .map(e -> new PackFileSpec(
                                    e.effectiveLocalRelativePath(),
                                    PackUrlEncoder.resolveRelative(
                                            PackUrlEncoder.parentDirectoryUri(verifiedRelease.manifest().pack().url()),
                                            e.file()
                                    ),
                                    List.of(),
                                    e.hashFormat(),
                                    e.hash(),
                                    e.preserve(),
                                    e.extract(),
                                    e.extractDir(),
                                    e.sizeBytes(),
                                    e.group(),
                                    e.optionalItemId()
                            ))
                            .toList();
                } catch (Exception ignored) {
                    directSpecs = List.of();
                }
            }
            List<OptionalItemSpec> resolvedItems = !verifiedRelease.manifest().optionalItems().isEmpty()
                    ? verifiedRelease.manifest().optionalItems()
                    : OptionalItemResolver.synthesizeItemsFromLegacyRelease(this.availableOptionalGroups, directSpecs);
            this.availableOptionalItems = resolvedItems;
            this.optionalGroupsEnabled = !this.availableOptionalItems.isEmpty() || !this.availableOptionalGroups.isEmpty();

            if (!this.availableOptionalGroups.isEmpty()) {
                this.optionalGroupSummaries = OptionalGroupResolver.summarizeGroups(directSpecs, this.availableOptionalGroups);
            } else {
                this.optionalGroupSummaries = List.of();
            }

            if (!this.availableOptionalItems.isEmpty()) {
                Optional<OptionalGroupSelection> legacyDot = Files.exists(OptionalGroupStore.optionsFilePath(instanceRoot))
                        ? Optional.of(OptionalGroupStore.load(instanceRoot))
                        : Optional.empty();
                OptionalItemResolver.MigrationResult mig = OptionalItemResolver.migrateGroupSelectionsToItems(
                        this.availableOptionalItems,
                        userPrefs.optionalItemSelections(),
                        userPrefs.optionalGroupSelections(),
                        legacyDot
                );
                if (mig.migratedAny()) {
                    userPrefs = userPrefs.withOptionalItemSelections(mig.mergedItemSelections());
                    UserPreferencesStore.save(instanceRoot, userPrefs);
                    this.currentUserPrefs = userPrefs;
                }
                Set<String> newlyDiscovered = OptionalItemResolver.findNewlyDiscoveredItemIds(
                        this.availableOptionalItems,
                        userPrefs.optionalItemSelections(),
                        userPrefs.optionalGroupSelections(),
                        legacyDot
                );
                if (!newlyDiscovered.isEmpty()) {
                    this.undecidedOptionalItemIds = newlyDiscovered;
                    this.undecidedOptionalGroupIds = Set.of();
                    logger.info("Discovered " + newlyDiscovered.size() + " new optional item(s); prompting folder selection once");
                    Optional<Map<String, Boolean>> confirmedSelections = awaitUserOptionalGroupSelection();
                    if (confirmedSelections.isEmpty()) {
                        logger.info("Player cancelled optional item selection; aborting cleanly with zero downloads");
                        return;
                    }
                    saveOptionalItemSelections(confirmedSelections.get());
                    userPrefs = this.currentUserPrefs;
                    this.undecidedOptionalItemIds = Set.of();
                } else {
                    this.undecidedOptionalItemIds = Set.of();
                    this.undecidedOptionalGroupIds = Set.of();
                }
            } else if (!this.availableOptionalGroups.isEmpty()) {
                List<OptionalGroupSpec> undecided = OptionalGroupResolver.findUndecidedGroups(
                        this.availableOptionalGroups,
                        userPrefs.optionalGroupSelections()
                );
                if (!undecided.isEmpty()) {
                    Set<String> undecidedIds = new LinkedHashSet<>();
                    for (OptionalGroupSpec g : undecided) {
                        undecidedIds.add(g.id());
                    }
                    this.undecidedOptionalGroupIds = Set.copyOf(undecidedIds);
                    logger.info("Prompting player for " + undecided.size() + " new/undecided optional group(s): " + undecidedIds);
                    Optional<Map<String, Boolean>> confirmedSelections = awaitUserOptionalGroupSelection();
                    if (confirmedSelections.isEmpty()) {
                        logger.info("Player cancelled optional group selection; aborting cleanly with zero downloads");
                        return;
                    }
                    saveOptionalGroupSelections(confirmedSelections.get());
                    userPrefs = this.currentUserPrefs;
                    this.undecidedOptionalGroupIds = Set.of();
                } else {
                    this.undecidedOptionalGroupIds = Set.of();
                }
            } else {
                this.undecidedOptionalGroupIds = Set.of();
                this.undecidedOptionalItemIds = Set.of();
            }

            // 4. Plan -> Stage -> Commit with generic DownloadAuthorizer, PasscodePromptCallback, and live DownloadRuntimeControl
            DownloadConfig dlConfig = DownloadConfig.defaults(effective.effectiveConcurrency());
            URI initialMirrorUri = effective.activeMirror().map(MirrorSpec::baseUrl).orElse(null);
            DownloadRuntimeControl runtimeControl = new DownloadRuntimeControl(
                    effective.effectiveConcurrency(),
                    effective.bandwidthLimitKbps(),
                    initialMirrorUri
            );
            this.activeDownloadControl = runtimeControl;
            PasscodePromptCallback uiPasscodePrompt = this::awaitUserPasscode;
            SyncEngine.PreDownloadHook legacyMigrationHook = (allResolvedFiles, desiredFiles) -> {
                if (!initialStateMissing) {
                    return Optional.of(List.of());
                }
                Path selfJar = selfModJarPathSupplier.get();
                LegacyModDetector.DetectionResult detection = LegacyModDetector.detectForFirstTakeover(
                        instanceRoot,
                        allResolvedFiles,
                        selfJar,
                        Instant.now()
                );
                if (detection.isEmpty()) {
                    return Optional.of(List.of());
                }
                logger.info("First-takeover detected " + detection.legacyUnmanagedMods().size()
                        + " legacy unmanaged mod(s) in mods/; prompting player for backup to "
                        + detection.backupDirectoryRelativePath());
                try {
                    boolean confirmed = awaitUserLegacyMigrationConfirmation(detection);
                    if (!confirmed) {
                        logger.info("Player declined legacy mod backup migration; exiting cleanly with zero downloads/writes");
                        return Optional.empty();
                    }
                    return Optional.of(detection.backupMoves());
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return Optional.empty();
                }
            };
            try (DownloadEngine downloadEngine = new DownloadEngine(
                    dlConfig,
                    config.createUrlValidator(),
                    effectiveAuthorizer,
                    uiPasscodePrompt,
                    runtimeControl
            )) {
                SyncEngine syncEngine = new SyncEngine(downloadEngine);
                SyncEngine.SyncOptions syncOptions = new SyncEngine.SyncOptions(
                        repairMode,
                        false,
                        false,
                        effective.sourceId(),
                        effective.sourceSwitchConfirmed(),
                        List.of(),
                        legacyMigrationHook
                );
                SyncResult result = syncEngine.sync(
                        instanceRoot,
                        config,
                        chain,
                        syncOptions,
                        progressTracker
                );
                redactKeys = downloadEngine.activeRedactKeys();
                handleSyncResult(result, config);
            } finally {
                this.activeDownloadControl = null;
            }
        } catch (DownloadAuthException dae) {
            if (dae.errorCode() == DownloadAuthException.ErrorCode.MAINTENANCE_MODE_503) {
                MaintenanceStatus maint = dae.maintenanceStatus().orElse(MaintenanceStatus.of(true, Map.of(), null));
                logger.warn("Server entered maintenance mode mid-download (HTTP 503); switching to maintenance pause screen (eta="
                        + maint.eta().orElse("none") + ")");
                updateUi(prev -> new UiState(
                        GateStatus.MAINTENANCE,
                        prev.packName(),
                        prev.accentArgb(),
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        null,
                        null,
                        maint
                ));
            } else {
                logger.error("Download authorization failed", dae, redactKeys);
                publishThrowableError(dae, redactKeys);
            }
        } catch (ConfigValidationException cve) {
            logger.error("Configuration validation failed (FR-2.2)", cve, redactKeys);
            publishThrowableError(cve, redactKeys, false, null);
        } catch (Throwable t) {
            int httpStatus = (t instanceof ManifestHttpFetcher.ManifestFetchException mfe) ? mfe.httpStatus() : -1;
            boolean allowOffline = false;
            String offlineVersion = null;
            if (inManifestOrHandshakeStage && activeConfig != null) {
                OfflineFallbackPolicy.Decision decision = OfflineFallbackPolicy.evaluate(
                        activeConfig.allowOfflineFallback(),
                        activeLocalStateLoad,
                        activeSourceId,
                        t,
                        httpStatus
                );
                if (decision.allowed()) {
                    allowOffline = true;
                    offlineVersion = decision.installedVersion();
                    logger.warn("Offline fallback eligible (" + decision.reason()
                            + "); offering 'Enter game with local version " + offlineVersion + "'");
                } else if (activeConfig.allowOfflineFallback()) {
                    logger.warn("Offline fallback DENIED despite allow_offline_fallback=true: " + decision.reason());
                }
            }
            logger.error("Update flow failed", t, redactKeys);
            publishThrowableError(t, redactKeys, allowOffline, offlineVersion);
        } finally {
            pendingPasscodeFuture.set(null);
            pendingSourceTrustFuture.set(null);
            pendingSourceTrustPrompt = null;
            pendingAgreementFuture.set(null);
            pendingOptionalGroupsFuture.set(null);
            pendingLegacyMigrationFuture.set(null);
            pendingLegacyDetection = LegacyModDetector.DetectionResult.EMPTY;
            startupOptionalGroupsPending = false;
            workerRunning.set(false);
        }
    }

    private Optional<Map<String, Boolean>> awaitUserOptionalGroupSelection() throws InterruptedException {
        CompletableFuture<Optional<Map<String, Boolean>>> future = new CompletableFuture<>();
        pendingOptionalGroupsFuture.set(future);
        updateUi(prev -> new UiState(
                GateStatus.OPTIONAL_GROUPS_PROMPT,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                prev.statusNoteKey(),
                null,
                null,
                prev.signedHttpMode(),
                false,
                null
        ));
        try {
            Optional<Map<String, Boolean>> result = future.get();
            if (result.isPresent()) {
                updateUi(prev -> new UiState(
                        GateStatus.RUNNING,
                        prev.packName(),
                        prev.accentArgb(),
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        prev.statusNoteKey(),
                        null,
                        null,
                        prev.signedHttpMode(),
                        false,
                        null
                ));
            }
            return result;
        } catch (java.util.concurrent.ExecutionException e) {
            return Optional.empty();
        } finally {
            pendingOptionalGroupsFuture.compareAndSet(future, null);
        }
    }

    private boolean awaitUserLegacyMigrationConfirmation(LegacyModDetector.DetectionResult detection) throws InterruptedException {
        this.pendingLegacyDetection = detection;
        CompletableFuture<Boolean> future = new CompletableFuture<>();
        pendingLegacyMigrationFuture.set(future);
        updateUi(prev -> new UiState(
                GateStatus.LEGACY_MIGRATION_PROMPT,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                prev.statusNoteKey(),
                null,
                null,
                prev.signedHttpMode(),
                false,
                null
        ));
        try {
            Boolean confirmed = future.get();
            if (Boolean.TRUE.equals(confirmed)) {
                updateUi(prev -> new UiState(
                        GateStatus.RUNNING,
                        prev.packName(),
                        prev.accentArgb(),
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        prev.statusNoteKey(),
                        null,
                        null,
                        prev.signedHttpMode(),
                        false,
                        null
                ));
                return true;
            }
            return false;
        } catch (java.util.concurrent.ExecutionException e) {
            return false;
        } finally {
            pendingLegacyMigrationFuture.compareAndSet(future, null);
            this.pendingLegacyDetection = LegacyModDetector.DetectionResult.EMPTY;
        }
    }

    private boolean awaitUserSourceTrustConfirmation(
            UpdaterConfig config,
            VerifiedRelease verifiedRelease,
            int accentArgb,
            boolean firstInstall,
            String installedVersion,
            SourceTrustGateLogic.SourceTrustPrompt prompt
    ) throws InterruptedException {
        this.pendingSourceTrustPrompt = prompt;
        CompletableFuture<Boolean> future = new CompletableFuture<>();
        pendingSourceTrustFuture.set(future);
        updateUi(prev -> new UiState(
                GateStatus.SOURCE_TRUST_CONFIRMATION,
                config.packName(),
                accentArgb,
                firstInstall,
                installedVersion,
                verifiedRelease.manifest().version(),
                verifiedRelease.signingKey().shortFingerprint(),
                verifiedRelease.manifest().publishedRaw(),
                verifiedRelease.manifest().announcement().orElse(null),
                null,
                null,
                null,
                false,
                null,
                null,
                null,
                null,
                config.isSignedHttpActive(),
                false,
                null
        ));
        try {
            Boolean confirmed = future.get();
            if (Boolean.TRUE.equals(confirmed)) {
                updateUi(prev -> new UiState(
                        GateStatus.RUNNING,
                        prev.packName(),
                        prev.accentArgb(),
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        prev.statusNoteKey(),
                        null,
                        null,
                        prev.signedHttpMode(),
                        false,
                        null
                ));
                return true;
            }
            return false;
        } catch (java.util.concurrent.ExecutionException e) {
            return false;
        } finally {
            pendingSourceTrustFuture.compareAndSet(future, null);
            this.pendingSourceTrustPrompt = null;
        }
    }

    /**
     * Resolves verified index entries (plus best-effort hash-verified {@code .pw.toml} metadata)
     * into {@link PackFileSpec} records for transparent {@link SourceTrustEvaluator} composition
     * analysis without writing any files or downloading any modpack content binaries.
     */
    private List<PackFileSpec> resolveFilesForTrustComposition(
            VerifiedRelease verifiedRelease,
            VerifiedIndexToml verifiedIndex,
            ManifestBytesFetcher manifestFetcher
    ) {
        List<PackFileSpec> out = new ArrayList<>();
        try {
            PathSafetyPolicy policy = new PathSafetyPolicy();
            IndexToml indexToml = IndexTomlParser.parse(verifiedIndex.rawBytes(), policy);
            URI packBaseUri = PackUrlEncoder.parentDirectoryUri(verifiedRelease.manifest().pack().url());
            for (IndexFileEntry entry : indexToml.files()) {
                if (!entry.metafile()) {
                    URI primaryUrl = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
                    out.add(new PackFileSpec(
                            entry.effectiveLocalRelativePath(),
                            primaryUrl,
                            List.of(),
                            entry.hashFormat(),
                            entry.hash(),
                            entry.preserve(),
                            entry.extract(),
                            entry.extractDir(),
                            entry.sizeBytes(),
                            entry.group(),
                            entry.optionalItemId()
                    ));
                } else {
                    URI metaUri = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
                    PackFileSpec resolvedMeta = null;
                    try {
                        byte[] pwBytes = manifestFetcher.fetchBytes(metaUri, false, 256 * 1024);
                        String actualHash = HashUtil.hashHex(entry.hashFormat(), pwBytes);
                        if (HashUtil.constantTimeEqualsHex(entry.hash(), actualHash)) {
                            PwTomlMeta meta = PwTomlParser.parse(pwBytes, entry.file());
                            if (meta.side().appliesToClient() && meta.downloadUrl() != null && !meta.downloadUrl().isBlank()) {
                                String parentDir = parentDirOf(entry.file());
                                String targetRel = parentDir.isEmpty() ? meta.filename() : (parentDir + "/" + meta.filename());
                                resolvedMeta = new PackFileSpec(
                                        targetRel,
                                        URI.create(meta.downloadUrl().trim()),
                                        List.of(),
                                        meta.hashFormat(),
                                        meta.hash(),
                                        entry.preserve(),
                                        false,
                                        null,
                                        meta.downloadSize(),
                                        entry.group(),
                                        entry.optionalItemId()
                                );
                            }
                        }
                    } catch (Throwable ignored) {
                        // Best-effort metadata inspection (e.g. if server gates .pw.toml behind /pack/auth)
                    }
                    if (resolvedMeta != null) {
                        out.add(resolvedMeta);
                    } else {
                        out.add(new PackFileSpec(
                                entry.effectiveLocalRelativePath(),
                                metaUri,
                                List.of(),
                                entry.hashFormat(),
                                entry.hash(),
                                entry.preserve(),
                                false,
                                null,
                                entry.sizeBytes(),
                                entry.group(),
                                entry.optionalItemId()
                        ));
                    }
                }
            }
        } catch (Throwable t) {
            logger.warn("Unable to inspect full index composition before trust confirmation: " + t.getMessage());
        }
        return out;
    }

    private static String parentDirOf(String relPath) {
        if (relPath == null) return "";
        int slash = relPath.lastIndexOf('/');
        return slash > 0 ? relPath.substring(0, slash) : "";
    }

    private boolean awaitUserAgreementAcceptance(
            UpdaterConfig config,
            VerifiedRelease verifiedRelease,
            int accentArgb,
            boolean firstInstall,
            String installedVersion
    ) throws InterruptedException {
        CompletableFuture<Boolean> future = new CompletableFuture<>();
        pendingAgreementFuture.set(future);
        updateUi(prev -> new UiState(
                GateStatus.AGREEMENT_REQUIRED,
                config.packName(),
                accentArgb,
                firstInstall,
                installedVersion,
                verifiedRelease.manifest().version(),
                verifiedRelease.signingKey().shortFingerprint(),
                verifiedRelease.manifest().publishedRaw(),
                verifiedRelease.manifest().announcement().orElse(null),
                null,
                null,
                null,
                false,
                null,
                null,
                null,
                null,
                config.isSignedHttpActive(),
                false,
                null
        ));
        try {
            Boolean accepted = future.get();
            if (Boolean.TRUE.equals(accepted)) {
                updateUi(prev -> new UiState(
                        GateStatus.RUNNING,
                        prev.packName(),
                        prev.accentArgb(),
                        prev.firstInstall(),
                        prev.currentVersion(),
                        prev.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        prev.statusNoteKey(),
                        null,
                        null,
                        prev.signedHttpMode(),
                        false,
                        null
                ));
                return true;
            }
            return false;
        } catch (java.util.concurrent.ExecutionException e) {
            return false;
        } finally {
            pendingAgreementFuture.compareAndSet(future, null);
        }
    }

    private Optional<String> awaitUserPasscode(PasscodePromptContext context) throws InterruptedException {
        CompletableFuture<Optional<String>> future = new CompletableFuture<>();
        pendingPasscodeFuture.set(future);
        updateUi(prev -> new UiState(
                GateStatus.PASSCODE_PROMPT,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                context,
                false,
                null,
                null,
                null,
                null,
                prev.signedHttpMode(),
                false,
                null
        ));
        try {
            Optional<String> result = future.get();
            updateUi(prev -> new UiState(
                    GateStatus.RUNNING,
                    prev.packName(),
                    prev.accentArgb(),
                    prev.firstInstall(),
                    prev.currentVersion(),
                    prev.targetVersion(),
                    prev.verifiedKeyFingerprint(),
                    prev.verifiedPublishedRaw(),
                    prev.announcement(),
                    prev.liveNoticeTitle(),
                    prev.liveNoticeBody(),
                    null,
                    false,
                    null,
                    null,
                    null,
                    null,
                    prev.signedHttpMode(),
                    false,
                    null
            ));
            return result;
        } catch (java.util.concurrent.ExecutionException e) {
            return Optional.empty();
        } finally {
            pendingPasscodeFuture.compareAndSet(future, null);
        }
    }

    private void handleSyncResult(SyncResult result, UpdaterConfig config) {
        switch (result.status()) {
            case UP_TO_DATE -> {
                if (McefStartupPreflight.isManagedRecoveryActive()) {
                    try {
                        boolean cleared = dev.chiffonupdater.core.mcef.McefPropertiesEditor
                                .clearTemporaryRecoverySkipDownloadAtomically(instanceRoot, new PathSafetyPolicy());
                        if (cleared) {
                            logger.info("Cleared temporary MCEF recovery skip-download=true because release does not manage mcef_runtime for this platform");
                        }
                    } catch (Throwable t) {
                        logger.warn("Failed to clear temporary MCEF recovery skip-download flag: " + t.getMessage());
                    }
                }
                logger.info("Modpack is up to date (version=" + result.targetVersion() + "), releasing startup gate");
                gateCleared.set(true);
                updateUi(prev -> new UiState(
                        GateStatus.UP_TO_DATE,
                        prev.packName(),
                        prev.accentArgb(),
                        prev.firstInstall(),
                        result.targetVersion(),
                        result.targetVersion(),
                        prev.verifiedKeyFingerprint(),
                        prev.verifiedPublishedRaw(),
                        prev.announcement(),
                        prev.liveNoticeTitle(),
                        prev.liveNoticeBody(),
                        null,
                        false,
                        null,
                        null
                ));
            }
            case PENDING_HELPER_COMMIT -> {
                logIfSameVersionUpdate(result);
                logger.info("Staged update for Windows helper commit (version=" + result.targetVersion() + ")");
                handleWindowsHelperHandoff(result.pendingJournalPath(), result.targetVersion(), config);
            }
            case COMMITTED_IN_PROCESS -> {
                logIfSameVersionUpdate(result);
                if (!result.requiresRestart()) {
                    handleHotAppliedPostCommit(result);
                } else {
                    logger.info("Committed update in-process (version=" + result.targetVersion() + ")");
                    handlePosixPostCommit(config);
                }
            }
            case COMMIT_FAILED_RETRYABLE, CIRCUIT_BROKEN -> publishSyncFailure(result);
            case CANCELLED -> logger.info("Update cancelled cleanly before download (version=" + result.targetVersion() + ")");
        }
    }

    private void handleHotAppliedPostCommit(SyncResult result) {
        ApplyMode mode = result.applyMode();
        logger.info("Committed hot-reloadable update without restart (version=" + result.targetVersion()
                + ", applyMode=" + mode.jsonValue() + ")");
        if (mode == ApplyMode.RELOAD_RESOURCES) {
            try {
                uiScheduler.executeOnRenderThread(platform::requestResourcePackReload);
            } catch (Throwable ignored) {
            }
            pendingTitleToastKey.set("chiffon_updater.toast.applied_reloaded");
        } else {
            pendingTitleToastKey.set("chiffon_updater.toast.applied_no_restart");
        }
        gateCleared.set(true);
        updateUi(prev -> new UiState(
                GateStatus.UP_TO_DATE,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                result.targetVersion(),
                result.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                null
        ));
    }

    private void logIfSameVersionUpdate(SyncResult result) {
        if (lastRunWasRepair || lastRunWasUserTriggered) {
            return;
        }
        LocalState state = result.finalState();
        int changed = result.changeSummary() != null
                ? (result.changeSummary().addedCount() + result.changeSummary().updatedCount())
                : 0;
        if (changed <= 0) {
            return;
        }
        if (state != null && result.targetVersion() != null
                && result.targetVersion().equals(state.installedVersion())) {
            int priorCycles = state.sameVersionLoop()
                    .filter(l -> result.targetVersion().equals(l.version()))
                    .map(l -> l.cycles())
                    .orElse(0);
            List<String> priorPaths = state.sameVersionLoop()
                    .filter(l -> result.targetVersion().equals(l.version()))
                    .map(l -> l.offendingPaths())
                    .orElse(List.of());
            String pathsSuffix = priorPaths.isEmpty() ? "" : ", priorOffendingPaths=" + String.join(", ", priorPaths);
            logger.warn("Same-version update re-triggered for already-installed version " + result.targetVersion()
                    + " (changedFiles=" + changed + ", priorCycles=" + priorCycles + pathsSuffix
                    + "); if this repeats on every launch, a mod may be rewriting a managed config file "
                    + "(mark it preserve=true or ship the mod's complete config).");
        }
    }

    private void handleWindowsHelperHandoff(Path journalPath, String targetVersion, UpdaterConfig config) {
        boolean autoRestart = shouldAutoRestart(currentUserPrefs, config);
        if (!autoRestart) {
            // auto_restart_after_update == false OR config.restart_after_update == false (P1-7):
            // NEVER release gate to main menu; pause at Ready-to-Apply screen so the player explicitly
            // clicks "Quit & Apply Update" and helper commits then exits without relaunching.
            this.pendingCommitJournalPath = journalPath;
            this.pendingCommitIsWindows = true;
            logger.info("Update " + targetVersion + " staged and ready; waiting for player to click Quit & Apply (auto_restart=false)");
            setReadyToApplyExitState("chiffon_updater.status.ready_to_apply_exit");
            return;
        }
        HelperDispatcher.DispatchResult dispatch = HelperDispatcher.dispatchWindowsCommit(
                instanceRoot,
                journalPath,
                true,
                platform
        );
        logger.info("Windows helper dispatch for " + targetVersion + ": " + dispatch.detail());
        if (dispatch.launched() && dispatch.willAutoRelaunch()) {
            setRestartingState("chiffon_updater.status.restarting", true);
        } else if (dispatch.launched()) {
            // Helper is waiting on our PID to commit, then user restarts manually
            setRestartingState("chiffon_updater.status.manual_restart_after_exit", true);
        } else {
            setRestartingState("chiffon_updater.status.manual_restart", false);
        }
    }

    private void handlePosixPostCommit(UpdaterConfig config) {
        boolean autoRestart = shouldAutoRestart(currentUserPrefs, config);
        if (!autoRestart) {
            this.pendingCommitJournalPath = null;
            this.pendingCommitIsWindows = false;
            logger.info("POSIX update committed; waiting for player to click Quit & Apply (auto_restart=false)");
            setReadyToApplyExitState("chiffon_updater.status.ready_to_apply_exit");
            return;
        }
        Optional<List<String>> cmd = ProcessRelauncher.captureCurrentCommand();
        if (cmd.isPresent() && ProcessRelauncher.launchDetached(instanceRoot, cmd.get())) {
            logger.info("POSIX relaunch started; requesting graceful game shutdown");
            setRestartingState("chiffon_updater.status.restarting", true);
        } else {
            logger.warn("Unable to reconstruct launch command; prompting player for manual restart (FR-7.7)");
            setRestartingState("chiffon_updater.status.manual_restart", false);
        }
    }

    private void setReadyToApplyExitState(String noteKey) {
        updateUi(prev -> new UiState(
                GateStatus.READY_TO_APPLY_EXIT,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                noteKey,
                null,
                null,
                prev.signedHttpMode(),
                false,
                null
        ));
    }

    private void setRestartingState(String noteKey, boolean scheduleShutdown) {
        GateStatus status = scheduleShutdown ? GateStatus.RESTARTING : GateStatus.MANUAL_RESTART_REQUIRED;
        updateUi(prev -> new UiState(
                status,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                null,
                noteKey,
                null,
                null,
                prev.signedHttpMode(),
                false,
                null
        ));
        if (scheduleShutdown) {
            Thread stopThread = new Thread(() -> {
                try {
                    Thread.sleep(900L);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                requestClientShutdownSafe();
            }, "chiffon-shutdown-trigger");
            stopThread.setDaemon(true);
            stopThread.start();
        }
    }

    private void publishSyncFailure(SyncResult result) {
        if (result.commitFailure() != null
                && result.commitFailure().category() == dev.chiffonupdater.core.tx.CommitFailureCategory.SAME_VERSION_UPDATE_LOOP) {
            dev.chiffonupdater.core.tx.CommitFailure f = result.commitFailure();
            logger.warn("same_version_loop breaker tripped for version=" + result.targetVersion()
                    + " (totalRewritten=" + f.totalOffendingCount() + "): "
                    + (f.offendingPaths().isEmpty() ? f.offendingPath() : String.join(", ", f.offendingPaths()))
                    + " | Admin hint: mark mod-rewritten config files as preserve=true in build-rules.json / index.toml");
        }
        UpdaterDiagnosticFormatter.ErrorReport report = UpdaterDiagnosticFormatter.fromSyncResult(
                result,
                instanceRoot,
                activeTrustedFingerprint
        );
        updateUi(prev -> new UiState(
                GateStatus.ERROR,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                report,
                null
        ));
    }

    private void publishThrowableError(Throwable t, Set<String> extraRedactKeys) {
        publishThrowableError(t, extraRedactKeys, false, null);
    }

    private void publishThrowableError(
            Throwable t,
            Set<String> extraRedactKeys,
            boolean offlineFallbackAvailable,
            String offlineFallbackVersion
    ) {
        UpdaterDiagnosticFormatter.ErrorReport report = UpdaterDiagnosticFormatter.fromThrowable(
                t,
                instanceRoot,
                activeTrustedFingerprint,
                extraRedactKeys
        );
        updateUi(prev -> new UiState(
                GateStatus.ERROR,
                prev.packName(),
                prev.accentArgb(),
                prev.firstInstall(),
                prev.currentVersion(),
                prev.targetVersion(),
                prev.verifiedKeyFingerprint(),
                prev.verifiedPublishedRaw(),
                prev.announcement(),
                prev.liveNoticeTitle(),
                prev.liveNoticeBody(),
                null,
                false,
                report,
                null,
                null,
                null,
                prev.signedHttpMode(),
                offlineFallbackAvailable,
                offlineFallbackVersion
        ));
    }

    private void updateUi(java.util.function.UnaryOperator<UiState> updater) {
        uiState.updateAndGet(updater);
    }

    private void requestClientShutdownSafe() {
        try {
            uiScheduler.executeOnRenderThread(platform::requestClientShutdown);
        } catch (Throwable ignored) {
        }
    }

    private String currentLocaleSafe() {
        try {
            String locale = platform.currentLocale();
            if (locale != null && !locale.isBlank()) {
                return locale.toLowerCase(java.util.Locale.ROOT);
            }
        } catch (Throwable ignored) {
        }
        return "en_us";
    }

    public static int parseHexRgb(String hexColor) {
        if (hexColor != null && hexColor.length() == 7 && hexColor.charAt(0) == '#') {
            try {
                int rgb = Integer.parseInt(hexColor.substring(1), 16);
                return 0xFF000000 | rgb;
            } catch (NumberFormatException ignored) {
            }
        }
        return 0xFF2E70D8;
    }
}
