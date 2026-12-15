package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.bundle.BundlePackConfig;
import dev.chiffonupdater.core.bundle.BundlePacker;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.launcher.GameEndpoint;
import dev.chiffonupdater.core.launcher.LauncherManifest;
import dev.chiffonupdater.core.launcher.LauncherManifestParser;
import dev.chiffonupdater.core.launcher.LauncherManifestWriter;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.manifest.ReleaseManifestWriter;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.packwiz.PackArtifactPaths;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.packwiz.PackwizTomlWriter;
import dev.chiffonupdater.core.packwiz.PwTomlMeta;
import dev.chiffonupdater.core.packwiz.PwTomlParser;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PackVersion;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;
import dev.chiffonupdater.core.security.SignedHttpOrigin;
import dev.chiffonupdater.server.ServerMode;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Asynchronous 6-step atomic closed-loop release publishing pipeline for the local workbench.
 *
 * <p>Fixed step order:
 * <ol>
 *   <li>{@code VALIDATE_WORKSPACE}: workspace schema, sensitive file guard, path policy, monotonic version pre-check</li>
 *   <li>{@code STAGE_PACKWIZ}: pack dense directories to {@code config/<name>.zip}, emit {@code .pw.toml},
 *       content-addressed {@code files/<sha16>/<name>}, {@code index-client-*.toml}, {@code index-server-*.toml}, {@code pack.toml}</li>
 *   <li>{@code GENERATE_RELEASE}: build canonical {@code release.json} with {@code optional_groups}, {@code preserve},
 *       {@code ffmpeg}, {@code mcef_runtime}, {@code agreement}, and {@code environment}</li>
 *   <li>{@code SIGN_OR_PREPARE}:
 *       <ul>
 *         <li>{@code standalone}: in-memory Key A signature on {@code release.json} &amp; {@code .well-known/chiffon.json}</li>
 *         <li>{@code production}: strictly NEVER touches Key A; produces unsigned staging bundle + {@code RELEASE-CHECKSUMS.json}</li>
 *       </ul>
 *   </li>
 *   <li>{@code VERIFY_INTEGRITY}: full parse + per-entry static file existence &amp; SHA-256 verification + signature check
 *       (with {@link SignedHttpOrigin} for standalone {@code http://} primary origin while enforcing strict HTTPS for third-party hosts)</li>
 *   <li>{@code ATOMIC_COMMIT}: standalone incremental immutable pool copy + pointer snapshot + atomic pointer swap +
 *       {@code HandshakeServer.publishRelease} with full pointer rollback on ANY failure</li>
 * </ol>
 */
public final class WorkspacePublisher implements AutoCloseable {
    private static final long ONE_MIB = 1024L * 1024L;
    private static final long DEFAULT_MAX_FILE_BYTES = 100L * ONE_MIB;

    public interface PublishRuntime {
        ServerMode mode();

        Path staticPackDir();

        URI effectivePublicBaseUrl(WorkspaceModels.WorkspaceState workspace);

        Optional<String> currentPublishedVersion();

        boolean isStandaloneKeyAUnlocked();

        TrustedKey activeKeyAPublicKey();

        PublicKey keyBPublicKey();

        String signWithStandaloneKeyABase64(byte[] rawBytes);

        void publishToHandshakeServer(byte[] rawReleaseBytes, String keyASigBase64) throws IOException;
    }

    public record PublishRequest(
            String versionOverride,
            Map<String, String> announcementTitleOverride,
            Map<String, String> announcementBodyOverride
    ) {
        public static final PublishRequest DEFAULT = new PublishRequest(null, null, null);
    }

    public enum JobState {
        RUNNING,
        SUCCEEDED,
        READY_FOR_OFFLINE_SIGNING,
        FAILED
    }

    public record StepStatus(
            String name,
            String status,
            String message
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("name", new JsonValue.JsonString(name));
            m.put("status", new JsonValue.JsonString(status));
            m.put("message", new JsonValue.JsonString(message != null ? message : ""));
            return new JsonValue.JsonObject(m);
        }
    }

    public record PublishJobSnapshot(
            String jobId,
            JobState state,
            String mode,
            String version,
            String releaseSha256,
            String bootstrapUri,
            String stagingBundlePath,
            String errorCode,
            String errorMessage,
            String startedAt,
            String finishedAt,
            List<StepStatus> steps,
            int bundleCount,
            long bundleTotalBytes
    ) {
        public PublishJobSnapshot(
                String jobId,
                JobState state,
                String mode,
                String version,
                String releaseSha256,
                String bootstrapUri,
                String stagingBundlePath,
                String errorCode,
                String errorMessage,
                String startedAt,
                String finishedAt,
                List<StepStatus> steps
        ) {
            this(jobId, state, mode, version, releaseSha256, bootstrapUri, stagingBundlePath,
                    errorCode, errorMessage, startedAt, finishedAt, steps, 0, 0L);
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> root = new LinkedHashMap<>();
            root.put("job_id", new JsonValue.JsonString(jobId));
            root.put("state", new JsonValue.JsonString(state.name()));
            root.put("mode", new JsonValue.JsonString(mode));
            root.put("version", WorkspaceModels.strOrNull(version));
            root.put("release_sha256", WorkspaceModels.strOrNull(releaseSha256));
            root.put("bootstrap_uri", WorkspaceModels.strOrNull(bootstrapUri));
            root.put("staging_bundle_path", WorkspaceModels.strOrNull(stagingBundlePath));
            root.put("error_code", WorkspaceModels.strOrNull(errorCode));
            root.put("error_message", WorkspaceModels.strOrNull(errorMessage));
            root.put("started_at", WorkspaceModels.strOrNull(startedAt));
            root.put("finished_at", WorkspaceModels.strOrNull(finishedAt));
            root.put("bundle_count", JsonValue.JsonNumber.of(bundleCount));
            root.put("bundle_total_bytes", JsonValue.JsonNumber.of(bundleTotalBytes));
            root.put("steps", new JsonValue.JsonArray(steps.stream().map(s -> (JsonValue) s.toJson()).toList()));
            return new JsonValue.JsonObject(root);
        }
    }

    public static final class PublishConflictException extends IllegalStateException {
        public PublishConflictException(String message) {
            super(message);
        }
    }

    private static final List<String> STEP_NAMES = List.of(
            "VALIDATE_WORKSPACE",
            "STAGE_PACKWIZ",
            "GENERATE_RELEASE",
            "SIGN_OR_PREPARE",
            "VERIFY_INTEGRITY",
            "ATOMIC_COMMIT"
    );

    private final WorkspaceStore store;
    private final PublishRuntime runtime;
    private final Clock clock;
    private final BundlePackConfig bundlePackConfigOverride;
    private final ExecutorService executor;
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private final Map<String, PublishJobSnapshot> jobs = new ConcurrentHashMap<>();

    public WorkspacePublisher(WorkspaceStore store, PublishRuntime runtime, Clock clock) {
        this(store, runtime, clock, null);
    }

    public WorkspacePublisher(WorkspaceStore store, PublishRuntime runtime, Clock clock, BundlePackConfig bundlePackConfig) {
        this.store = Objects.requireNonNull(store, "store");
        this.runtime = Objects.requireNonNull(runtime, "runtime");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.bundlePackConfigOverride = bundlePackConfig;
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "chiffon-workbench-publisher");
            t.setDaemon(true);
            return t;
        });
    }

    public PublishJobSnapshot startAsync(PublishRequest request) {
        PublishRequest req = request != null ? request : PublishRequest.DEFAULT;
        if (!busy.compareAndSet(false, true)) {
            throw new PublishConflictException("Another publish job is already in progress");
        }
        String jobId = "pub-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String startedAt = Instant.now(clock).toString();
        List<StepStatus> initSteps = STEP_NAMES.stream()
                .map(n -> new StepStatus(n, "PENDING", ""))
                .toList();
        PublishJobSnapshot initial = new PublishJobSnapshot(
                jobId, JobState.RUNNING, runtime.mode().jsonValue(), null, null, null, null,
                null, null, startedAt, null, initSteps
        );
        jobs.put(jobId, initial);
        executor.submit(() -> {
            try {
                executeJob(jobId, req, startedAt);
            } finally {
                busy.set(false);
            }
        });
        return initial;
    }

    /**
     * Synchronous execution helper (primarily for deterministic tests).
     */
    public PublishJobSnapshot publishSync(PublishRequest request) {
        PublishRequest req = request != null ? request : PublishRequest.DEFAULT;
        if (!busy.compareAndSet(false, true)) {
            throw new PublishConflictException("Another publish job is already in progress");
        }
        String jobId = "pub-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String startedAt = Instant.now(clock).toString();
        List<StepStatus> initSteps = STEP_NAMES.stream()
                .map(n -> new StepStatus(n, "PENDING", ""))
                .toList();
        jobs.put(jobId, new PublishJobSnapshot(
                jobId, JobState.RUNNING, runtime.mode().jsonValue(), null, null, null, null,
                null, null, startedAt, null, initSteps
        ));
        try {
            return executeJob(jobId, req, startedAt);
        } finally {
            busy.set(false);
        }
    }

    public Optional<PublishJobSnapshot> getJob(String jobId) {
        return Optional.ofNullable(jobs.get(jobId));
    }

    @Override
    public void close() {
        executor.shutdownNow();
    }

    private PublishJobSnapshot executeJob(String jobId, PublishRequest req, String startedAt) {
        Map<String, StepStatus> stepMap = new LinkedHashMap<>();
        for (String s : STEP_NAMES) {
            stepMap.put(s, new StepStatus(s, "PENDING", ""));
        }
        Path jobStagingDir = store.stagingDir().resolve(jobId);
        String targetVersion = null;
        String currentStep = STEP_NAMES.get(0);

        try {
            // ==================== Step 1: VALIDATE_WORKSPACE ====================
            currentStep = "VALIDATE_WORKSPACE";
            updateStep(jobId, stepMap, currentStep, "RUNNING", "Validating workspace rules and paths...", startedAt, null);

            WorkspaceModels.WorkspaceState ws = store.load();
            WorkspaceStore.validateOptionalGroupGraph(ws.optionalGroups());

            targetVersion = (req.versionOverride() != null && !req.versionOverride().isBlank())
                    ? req.versionOverride().trim()
                    : ws.pack().version();
            PackVersion parsedNewVersion = PackVersion.parse(targetVersion);

            if (runtime.mode() == ServerMode.STANDALONE) {
                if (runtime.staticPackDir() == null) {
                    throw new PublishFailureException("missing_static_pack_dir",
                            "static_pack_dir must be configured in standalone mode");
                }
                if (!runtime.isStandaloneKeyAUnlocked()) {
                    throw new PublishFailureException("key_a_locked",
                            "Standalone Key A keystore is locked; unlock it in Setup before publishing");
                }
                Optional<String> currentVer = runtime.currentPublishedVersion();
                if (currentVer.isPresent()) {
                    PackVersion existing = PackVersion.parse(currentVer.get());
                    if (parsedNewVersion.compareTo(existing) <= 0) {
                        throw new PublishFailureException("version_not_incremented",
                                "Release version '" + targetVersion + "' must be strictly greater than published version '"
                                        + currentVer.get() + "'");
                    }
                }
            }

            URI publicBaseUrl = runtime.effectivePublicBaseUrl(ws);
            if (publicBaseUrl == null) {
                throw new PublishFailureException("missing_public_base_url",
                        "public_base_url is required before publishing (configure in Setup)");
            }
            URI packBaseUrl = URI.create(stripTrailingSlash(publicBaseUrl.toASCIIString()) + "/pack");

            // Check active Key A metadata (public key only — production never touches private keys)
            TrustedKey keyAInfo = runtime.activeKeyAPublicKey();
            if (keyAInfo == null) {
                throw new PublishFailureException("missing_key_a", "No trusted Key A public key configured");
            }

            // Validate workspace paths against SensitiveFilePolicy & PathSafetyPolicy
            PathSafetyPolicy pathPolicy = new PathSafetyPolicy(
                    PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES,
                    140,
                    PathSafetyPolicy.WINDOWS_MAX_TOTAL_LENGTH
            );
            validateWorkspaceSecurity(ws, pathPolicy);
            updateStep(jobId, stepMap, currentStep, "DONE", "Workspace validated (version=" + targetVersion + ")", startedAt, targetVersion);

            // ==================== Step 2: STAGE_PACKWIZ ====================
            currentStep = "STAGE_PACKWIZ";
            updateStep(jobId, stepMap, currentStep, "RUNNING", "Staging Packwiz manifests and content-addressed files...", startedAt, targetVersion);

            AtomicFileOps.deleteRecursivelyQuietly(jobStagingDir);
            Files.createDirectories(jobStagingDir);

            List<PackwizTomlWriter.IndexEntryData> clientEntries = new ArrayList<>();
            List<PackwizTomlWriter.IndexEntryData> serverEntries = new ArrayList<>();
            Map<String, Integer> groupFileCounts = new LinkedHashMap<>();
            Map<String, Long> groupTotalBytes = new LinkedHashMap<>();
            Map<String, Boolean> groupUnknownSize = new LinkedHashMap<>();
            for (WorkspaceModels.WorkspaceOptionalGroup g : ws.optionalGroups()) {
                groupFileCounts.put(g.id(), 0);
                groupTotalBytes.put(g.id(), 0L);
                groupUnknownSize.put(g.id(), Boolean.FALSE);
            }
            Map<String, WorkspaceModels.WorkspaceOptionalGroup> synthCompatGroups = new LinkedHashMap<>();
            List<dev.chiffonupdater.core.manifest.OptionalItemSpec> publishedOptionalItems = new ArrayList<>();
            long maxObservedBytes = 0L;
            ModrinthClientConfig mrConfig = buildModrinthConfig(ws);

            // 2a. Mods
            for (WorkspaceModels.WorkspaceMod mod : ws.mods()) {
                boolean isOpt = mod.isOptional();
                String compatGroup = null;
                boolean effectiveDefault = true;
                if (isOpt) {
                    if (mod.optionalGroupId() != null) {
                        compatGroup = mod.optionalGroupId();
                        effectiveDefault = mod.optionalDefaultEnabled() || isGroupDefaultEnabled(ws, compatGroup);
                    } else {
                        compatGroup = dev.chiffonupdater.core.manifest.OptionalCategory.MOD.compatGroupId();
                        effectiveDefault = mod.optionalDefaultEnabled();
                        final boolean itemDef = effectiveDefault;
                        synthCompatGroups.compute(compatGroup, (cid, existing) -> new WorkspaceModels.WorkspaceOptionalGroup(
                                cid,
                                dev.chiffonupdater.core.manifest.OptionalCategory.MOD.defaultLocalizedName(),
                                Map.of(),
                                (existing != null && existing.defaultEnabled()) || itemDef,
                                ApplyMode.RESTART,
                                List.of(),
                                List.of()
                        ));
                    }
                }
                if (mod.sourceType() == WorkspaceModels.ContentSourceType.MODRINTH && mod.modrinth() != null
                        && mod.modrinth().downloadUrl() != null && !mod.modrinth().downloadUrl().isBlank()) {
                    String encodedUrl = mrConfig.rewriteDownloadUrl(mod.modrinth().downloadUrl());
                    HashAlgorithm hashAlgo = (mod.sha512() != null && HashUtil.isValidSha512Hex(mod.sha512()))
                            ? HashAlgorithm.SHA512 : HashAlgorithm.SHA256;
                    String hashVal = hashAlgo == HashAlgorithm.SHA512 ? mod.sha512() : mod.sha256();
                    byte[] pwBytes = PackwizTomlWriter.writePwToml(new PackwizTomlWriter.PwTomlWriteSpec(
                            mod.displayName(),
                            mod.filename(),
                            mod.side(),
                            encodedUrl,
                            hashAlgo,
                            hashVal,
                            mod.sizeBytes(),
                            isOpt,
                            effectiveDefault,
                            mod.modrinth().projectId(),
                            mod.modrinth().versionId()
                    ));
                    String pwSha256 = HashUtil.sha256Hex(pwBytes);
                    String slug = PackArtifactPaths.sanitizeSlug(
                            mod.modrinth().slug() != null ? mod.modrinth().slug() : mod.modId()
                    );
                    String versionedMetaRel = PackArtifactPaths.versionedMetafilePath("mods/" + slug + ".pw.toml", pwSha256);
                    AtomicFileOps.writeAtomically(jobStagingDir.resolve(versionedMetaRel), pwBytes);

                    if (mod.side().appliesToClient()) {
                        if (isOpt) {
                            recordGroupMetric(compatGroup, mod.sizeBytes(), groupFileCounts, groupTotalBytes, groupUnknownSize);
                            publishedOptionalItems.add(new dev.chiffonupdater.core.manifest.OptionalItemSpec(
                                    mod.id(),
                                    dev.chiffonupdater.core.manifest.OptionalCategory.MOD,
                                    mod.displayName(),
                                    mod.filename(),
                                    "mods/" + mod.filename(),
                                    mod.sizeBytes(),
                                    mod.sha256(),
                                    mod.sha512(),
                                    effectiveDefault,
                                    mod.optionalApplyMode(),
                                    dev.chiffonupdater.core.manifest.OptionalArchiveFormat.RAW,
                                    compatGroup,
                                    null,
                                    null,
                                    mod.optionalRequires(),
                                    mod.optionalConflicts()
                            ));
                        }
                        clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                                versionedMetaRel, null, pwSha256, true, false, false, null,
                                mod.sizeBytes(), compatGroup, isOpt ? mod.id() : null
                        ));
                    }
                    // Hard isolation guardrail: optional mods (even if side=BOTH) MUST NEVER enter server index
                    if (mod.side() != ModSide.CLIENT && !isOpt) {
                        serverEntries.add(new PackwizTomlWriter.IndexEntryData(
                                versionedMetaRel, null, pwSha256, true, false, false, null,
                                mod.sizeBytes(), null
                        ));
                    }
                    maxObservedBytes = Math.max(maxObservedBytes, Math.max(0L, mod.sizeBytes()));
                } else {
                    if (mod.assetRelPath() == null) {
                        throw new PublishFailureException("missing_asset", "Local mod missing asset file: " + mod.filename());
                    }
                    Path src = store.resolveAssetPath(mod.assetRelPath());
                    String sha256 = HashUtil.sha256Hex(src);
                    String sha512 = mod.sha512() != null ? mod.sha512() : HashUtil.sha512Hex(src);
                    long size = Files.size(src);
                    String targetRel = "mods/" + mod.filename();
                    String contentRel = PackArtifactPaths.contentAddressedPath(targetRel, sha256);
                    copyToStaging(src, jobStagingDir.resolve(contentRel));

                    if (mod.side().appliesToClient()) {
                        if (isOpt) {
                            recordGroupMetric(compatGroup, size, groupFileCounts, groupTotalBytes, groupUnknownSize);
                            publishedOptionalItems.add(new dev.chiffonupdater.core.manifest.OptionalItemSpec(
                                    mod.id(),
                                    dev.chiffonupdater.core.manifest.OptionalCategory.MOD,
                                    mod.displayName(),
                                    mod.filename(),
                                    targetRel,
                                    size,
                                    sha256,
                                    sha512,
                                    effectiveDefault,
                                    mod.optionalApplyMode(),
                                    dev.chiffonupdater.core.manifest.OptionalArchiveFormat.RAW,
                                    compatGroup,
                                    null,
                                    null,
                                    mod.optionalRequires(),
                                    mod.optionalConflicts()
                            ));
                        }
                        clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                                contentRel, targetRel, sha256, false, false, false, null, size, compatGroup, isOpt ? mod.id() : null
                        ));
                    }
                    // Hard isolation guardrail: optional mods (even if side=BOTH) MUST NEVER enter server index
                    if (mod.side() != ModSide.CLIENT && !isOpt) {
                        serverEntries.add(new PackwizTomlWriter.IndexEntryData(
                                contentRel, targetRel, sha256, false, false, false, null, size, null
                        ));
                    }
                    maxObservedBytes = Math.max(maxObservedBytes, size);
                }
            }

            // 2b. Extra items (shaderpacks / resourcepacks / client optional saves)
            for (WorkspaceModels.WorkspaceExtraItem item : ws.extraItems()) {
                if (item.category() == WorkspaceModels.ExtraItemCategory.SAVES) {
                    // Dedicated safe save channel: staged into object pool and declared ONLY in optional_items[],
                    // NEVER in index-client-*.toml or index-server-*.toml.
                    if (item.assetRelPath() == null) {
                        throw new PublishFailureException("missing_asset", "Optional save missing archive file: " + item.filename());
                    }
                    Path src = store.resolveAssetPath(item.assetRelPath());
                    dev.chiffonupdater.core.saves.SaveArchiveInspector.InspectionResult inspected =
                            dev.chiffonupdater.core.saves.SaveArchiveInspector.inspect(src, item.effectiveWorldFolderName());
                    String worldFolder = pathPolicy.validateSingleSaveFolderName(
                            item.worldFolderName() != null ? item.worldFolderName() : inspected.suggestedWorldFolderName()
                    );
                    String sha256 = HashUtil.sha256Hex(src);
                    String sha512 = item.sha512() != null ? item.sha512() : HashUtil.sha512Hex(src);
                    long size = Files.size(src);
                    String contentRel = PackArtifactPaths.contentAddressedPath("saves/" + item.filename(), sha256);
                    copyToStaging(src, jobStagingDir.resolve(contentRel));
                    URI saveUrl = PackUrlEncoder.resolveRelative(packBaseUrl, contentRel);
                    publishedOptionalItems.add(new dev.chiffonupdater.core.manifest.OptionalItemSpec(
                            item.id(),
                            dev.chiffonupdater.core.manifest.OptionalCategory.SAVES,
                            item.displayName(),
                            item.filename(),
                            "saves/" + worldFolder,
                            size,
                            sha256,
                            sha512,
                            item.optionalDefaultEnabled(),
                            item.optionalApplyMode(),
                            dev.chiffonupdater.core.manifest.OptionalArchiveFormat.ZIP_DIR,
                            item.optionalGroupId(),
                            saveUrl,
                            worldFolder,
                            item.optionalRequires(),
                            item.optionalConflicts()
                    ));
                    maxObservedBytes = Math.max(maxObservedBytes, size);
                    continue;
                }

                boolean isOpt = item.isOptional();
                dev.chiffonupdater.core.manifest.OptionalCategory optCat = item.category().toOptionalCategory();
                String compatGroup = null;
                boolean effectiveDefault = true;
                if (isOpt) {
                    if (item.optionalGroupId() != null) {
                        compatGroup = item.optionalGroupId();
                        effectiveDefault = item.optionalDefaultEnabled() || isGroupDefaultEnabled(ws, compatGroup);
                    } else {
                        compatGroup = optCat.compatGroupId();
                        effectiveDefault = item.optionalDefaultEnabled();
                        final boolean itemDef = effectiveDefault;
                        synthCompatGroups.compute(compatGroup, (cid, existing) -> new WorkspaceModels.WorkspaceOptionalGroup(
                                cid,
                                optCat.defaultLocalizedName(),
                                Map.of(),
                                (existing != null && existing.defaultEnabled()) || itemDef,
                                optCat.defaultApplyMode(),
                                List.of(),
                                List.of()
                        ));
                    }
                }
                if (item.sourceType() == WorkspaceModels.ContentSourceType.MODRINTH && item.modrinth() != null
                        && item.modrinth().downloadUrl() != null && !item.modrinth().downloadUrl().isBlank()) {
                    String encodedUrl = mrConfig.rewriteDownloadUrl(item.modrinth().downloadUrl());
                    HashAlgorithm hashAlgo = (item.sha512() != null && HashUtil.isValidSha512Hex(item.sha512()))
                            ? HashAlgorithm.SHA512 : HashAlgorithm.SHA256;
                    String hashVal = hashAlgo == HashAlgorithm.SHA512 ? item.sha512() : item.sha256();
                    byte[] pwBytes = PackwizTomlWriter.writePwToml(new PackwizTomlWriter.PwTomlWriteSpec(
                            item.displayName(),
                            item.filename(),
                            ModSide.CLIENT,
                            encodedUrl,
                            hashAlgo,
                            hashVal,
                            item.sizeBytes(),
                            isOpt,
                            effectiveDefault,
                            item.modrinth().projectId(),
                            item.modrinth().versionId()
                    ));
                    String pwSha256 = HashUtil.sha256Hex(pwBytes);
                    String slug = PackArtifactPaths.sanitizeSlug(
                            item.modrinth().slug() != null ? item.modrinth().slug() : item.filename()
                    );
                    String versionedMetaRel = PackArtifactPaths.versionedMetafilePath(
                            item.category().targetDir() + "/" + slug + ".pw.toml", pwSha256
                    );
                    AtomicFileOps.writeAtomically(jobStagingDir.resolve(versionedMetaRel), pwBytes);
                    if (isOpt) {
                        recordGroupMetric(compatGroup, item.sizeBytes(), groupFileCounts, groupTotalBytes, groupUnknownSize);
                        publishedOptionalItems.add(new dev.chiffonupdater.core.manifest.OptionalItemSpec(
                                item.id(),
                                optCat,
                                item.displayName(),
                                item.filename(),
                                item.targetRelPath(),
                                item.sizeBytes(),
                                item.sha256(),
                                item.sha512(),
                                effectiveDefault,
                                item.optionalApplyMode(),
                                dev.chiffonupdater.core.manifest.OptionalArchiveFormat.RAW,
                                compatGroup,
                                null,
                                null,
                                item.optionalRequires(),
                                item.optionalConflicts()
                        ));
                    }
                    clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                            versionedMetaRel, null, pwSha256, true, false, false, null,
                            item.sizeBytes(), compatGroup, isOpt ? item.id() : null
                    ));
                    maxObservedBytes = Math.max(maxObservedBytes, Math.max(0L, item.sizeBytes()));
                } else {
                    if (item.assetRelPath() == null) {
                        throw new PublishFailureException("missing_asset", "Local extra item missing asset file: " + item.filename());
                    }
                    Path src = store.resolveAssetPath(item.assetRelPath());
                    String sha256 = HashUtil.sha256Hex(src);
                    String sha512 = item.sha512() != null ? item.sha512() : HashUtil.sha512Hex(src);
                    long size = Files.size(src);
                    String contentRel = PackArtifactPaths.contentAddressedPath(item.targetRelPath(), sha256);
                    copyToStaging(src, jobStagingDir.resolve(contentRel));
                    if (isOpt) {
                        recordGroupMetric(compatGroup, size, groupFileCounts, groupTotalBytes, groupUnknownSize);
                        publishedOptionalItems.add(new dev.chiffonupdater.core.manifest.OptionalItemSpec(
                                item.id(),
                                optCat,
                                item.displayName(),
                                item.filename(),
                                item.targetRelPath(),
                                size,
                                sha256,
                                sha512,
                                effectiveDefault,
                                item.optionalApplyMode(),
                                dev.chiffonupdater.core.manifest.OptionalArchiveFormat.RAW,
                                compatGroup,
                                null,
                                null,
                                item.optionalRequires(),
                                item.optionalConflicts()
                        ));
                    }
                    clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                            contentRel, item.targetRelPath(), sha256, false, false, false, null, size, compatGroup, isOpt ? item.id() : null
                    ));
                    maxObservedBytes = Math.max(maxObservedBytes, size);
                }
            }

            // 2c. Config files (EXCLUDE omitted, PRESERVE -> preserve=true, OVERWRITE -> preserve=false)
            for (WorkspaceModels.WorkspaceConfigEntry cfg : ws.configs()) {
                if (cfg.strategy() == WorkspaceModels.ConfigSyncStrategy.EXCLUDE) {
                    continue;
                }
                if ("mrpack_override".equalsIgnoreCase(cfg.deliveryChannel())) {
                    // Protected client files like options.txt stay out of remote index.toml (P0-5)
                    // and are delivered via .mrpack overrides instead.
                    continue;
                }
                if (cfg.assetRelPath() == null) {
                    continue;
                }
                Path src = store.resolveAssetPath(cfg.assetRelPath());
                if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                String sha256 = HashUtil.sha256Hex(src);
                long size = Files.size(src);
                String contentRel = PackArtifactPaths.contentAddressedPath(cfg.relativePath(), sha256);
                copyToStaging(src, jobStagingDir.resolve(contentRel));

                boolean preserve = (cfg.strategy() == WorkspaceModels.ConfigSyncStrategy.PRESERVE);
                String lower = cfg.relativePath().toLowerCase(Locale.ROOT);
                boolean isClientOnlyCfg = lower.endsWith("-client.toml")
                        || lower.startsWith("config/fancymenu/")
                        || lower.startsWith("config/drippyloadingscreen/")
                        || lower.startsWith("config/chiffon-updater/");
                boolean isServerOnlyCfg = lower.endsWith("-server.toml");

                if (!isServerOnlyCfg) {
                    clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                            contentRel, cfg.relativePath(), sha256, false, preserve, false, null, size, null
                    ));
                }
                if (!isClientOnlyCfg) {
                    serverEntries.add(new PackwizTomlWriter.IndexEntryData(
                            contentRel, cfg.relativePath(), sha256, false, preserve, false, null, size, null
                    ));
                }
                maxObservedBytes = Math.max(maxObservedBytes, size);
            }

            // 2d. Dense directories (either zipped as config/<dir>.zip + extract=true + extract-dir="<dir>", or individual files)
            for (WorkspaceModels.DenseDirectoryEntry dense : ws.denseDirectories()) {
                if (dense.assetRelPath() == null) {
                    continue;
                }
                Path srcDir = store.resolveAssetPath(dense.assetRelPath());
                if (!Files.isDirectory(srcDir, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                if (dense.packAsArchive()) {
                    Path tmpZip = jobStagingDir.resolve(".dense-" + dense.dirName() + ".zip");
                    long actualUncompressedBytes = packDirectoryToDeterministicZip(srcDir, tmpZip, dense.extractDir(), pathPolicy);
                    String sha256 = HashUtil.sha256Hex(tmpZip);
                    long size = Files.size(tmpZip);
                    String contentRel = PackArtifactPaths.contentAddressedPath(dense.archiveRelPath(), sha256);
                    copyToStaging(tmpZip, jobStagingDir.resolve(contentRel));
                    AtomicFileOps.deleteQuietly(tmpZip);

                    clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                            contentRel, dense.archiveRelPath(), sha256, false, false, true, dense.extractDir(), size, null
                    ));
                    serverEntries.add(new PackwizTomlWriter.IndexEntryData(
                            contentRel, dense.archiveRelPath(), sha256, false, false, true, dense.extractDir(), size, null
                    ));
                    // The client's ZIP extraction cap is derived from release.max_file_bytes, so the
                    // dense directory's exact *uncompressed* byte total must be covered as well as the archive size.
                    long requiredCap = Math.max(size, Math.max(actualUncompressedBytes, dense.totalBytes()));
                    maxObservedBytes = Math.max(maxObservedBytes, requiredCap);
                } else {
                    List<Path> individualFiles = collectFilesSorted(srcDir);
                    for (Path f : individualFiles) {
                        String relInDir = toForwardSlashRelative(srcDir, f);
                        String targetRel = dense.dirName() + "/" + relInDir;
                        if (SensitiveFilePolicy.isHardBlockedSensitivePath(targetRel)) {
                            continue;
                        }
                        String sha256 = HashUtil.sha256Hex(f);
                        long size = Files.size(f);
                        String contentRel = PackArtifactPaths.contentAddressedPath(targetRel, sha256);
                        copyToStaging(f, jobStagingDir.resolve(contentRel));
                        clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                                contentRel, targetRel, sha256, false, false, false, null, size, null
                        ));
                        serverEntries.add(new PackwizTomlWriter.IndexEntryData(
                                contentRel, targetRel, sha256, false, false, false, null, size, null
                        ));
                        maxObservedBytes = Math.max(maxObservedBytes, size);
                    }
                }
            }

            // 2e. Branding visual assets under config/chiffon-updater/
            maxObservedBytes = stageBrandingAssetIfPresent(ws.branding().logoAssetRelPath(), clientEntries, jobStagingDir, maxObservedBytes);
            maxObservedBytes = stageBrandingAssetIfPresent(ws.branding().iconAssetRelPath(), clientEntries, jobStagingDir, maxObservedBytes);
            for (String imgRel : ws.branding().slideshowImages()) {
                maxObservedBytes = stageBrandingAssetIfPresent(imgRel, clientEntries, jobStagingDir, maxObservedBytes);
            }

            // 2f. Generic deterministic sharded bundles (strictly isolated between client and server)
            BundlePackConfig effectiveBundleConfig = bundlePackConfigOverride != null
                    ? bundlePackConfigOverride
                    : ws.bundles().toBundlePackConfig();
            List<BundleSpec> clientBundles = BundlePacker.pack(
                    collectBundleInputs(clientEntries, jobStagingDir),
                    jobStagingDir,
                    packBaseUrl,
                    effectiveBundleConfig,
                    pathPolicy
            );
            List<BundleSpec> serverBundles = BundlePacker.pack(
                    collectBundleInputs(serverEntries, jobStagingDir),
                    jobStagingDir,
                    packBaseUrl,
                    effectiveBundleConfig,
                    pathPolicy
            );
            long totalBundleBytes = 0L;
            for (BundleSpec b : clientBundles) {
                maxObservedBytes = Math.max(maxObservedBytes, b.sizeBytes());
                totalBundleBytes += b.sizeBytes();
            }
            for (BundleSpec b : serverBundles) {
                maxObservedBytes = Math.max(maxObservedBytes, b.sizeBytes());
                totalBundleBytes += b.sizeBytes();
            }
            int totalBundleCount = clientBundles.size() + serverBundles.size();

            // Sort index entries deterministically and emit index-client, index-server, pack.toml
            Comparator<PackwizTomlWriter.IndexEntryData> order = Comparator.comparing(
                    e -> e.alias() != null ? e.alias() : e.file()
            );
            clientEntries.sort(order);
            serverEntries.sort(order);

            byte[] clientIndexBytes = PackwizTomlWriter.writeIndexToml(clientEntries);
            String clientIndexSha256 = HashUtil.sha256Hex(clientIndexBytes);
            String clientIndexFile = "index-client-" + clientIndexSha256.substring(0, 8) + ".toml";

            byte[] serverIndexBytes = PackwizTomlWriter.writeIndexToml(serverEntries);
            String serverIndexSha256 = HashUtil.sha256Hex(serverIndexBytes);
            String serverIndexFile = "index-server-" + serverIndexSha256.substring(0, 8) + ".toml";

            Map<String, String> packVersions = new LinkedHashMap<>();
            packVersions.put("minecraft", ws.pack().mcVersion());
            String packLoaderKey = ws.pack().loaderType().packTomlVersionKey();
            if (packLoaderKey != null && !ws.pack().loaderVersion().isBlank()) {
                packVersions.put(packLoaderKey, ws.pack().loaderVersion());
            }

            byte[] packTomlBytes = PackwizTomlWriter.writePackToml(
                    ws.pack().name(),
                    targetVersion,
                    "packwiz:1.1.0",
                    clientIndexFile,
                    clientIndexSha256,
                    packVersions
            );
            String packSha256 = HashUtil.sha256Hex(packTomlBytes);

            AtomicFileOps.writeAtomically(jobStagingDir.resolve(clientIndexFile), clientIndexBytes);
            AtomicFileOps.writeAtomically(jobStagingDir.resolve(serverIndexFile), serverIndexBytes);
            AtomicFileOps.writeAtomically(jobStagingDir.resolve("pack.toml"), packTomlBytes);

            updateStep(jobId, stepMap, currentStep, "DONE",
                    "Staged client(" + clientEntries.size() + ") + server(" + serverEntries.size() + ") entries"
                            + (totalBundleCount > 0 ? (", bundles=" + totalBundleCount) : ""),
                    startedAt, targetVersion);

            // ==================== Step 3: GENERATE_RELEASE ====================
            currentStep = "GENERATE_RELEASE";
            updateStep(jobId, stepMap, currentStep, "RUNNING", "Generating release.json and optional agreement...", startedAt, targetVersion);

            String publishedRaw = OffsetDateTime.now(clock).withOffsetSameInstant(ZoneOffset.UTC)
                    .truncatedTo(ChronoUnit.SECONDS).toString();
            Map<String, String> annTitles = (req.announcementTitleOverride() != null && !req.announcementTitleOverride().isEmpty())
                    ? req.announcementTitleOverride() : ws.pack().announcementTitle();
            Map<String, String> annBodies = (req.announcementBodyOverride() != null && !req.announcementBodyOverride().isEmpty())
                    ? req.announcementBodyOverride() : ws.pack().announcementBody();

            JsonValue.JsonObject ffmpegJson = (ws.branding().backgroundMode() == WorkspaceModels.BackgroundMode.VIDEO
                    && !ws.branding().ffmpegConfig().members().isEmpty())
                    ? ws.branding().ffmpegConfig()
                    : new JsonValue.JsonObject(Map.of());

            JsonValue.JsonObject mcefJson = (ws.branding().backgroundMode() == WorkspaceModels.BackgroundMode.WEB
                    && !ws.branding().mcefRuntimeConfig().members().isEmpty())
                    ? ws.branding().mcefRuntimeConfig()
                    : null;

            List<WorkspaceModels.WorkspaceOptionalGroup> mergedCompatGroups = new ArrayList<>(ws.optionalGroups());
            mergedCompatGroups.addAll(synthCompatGroups.values());
            JsonValue.JsonArray optionalGroupsJson = buildOptionalGroupsJson(
                    mergedCompatGroups, groupFileCounts, groupTotalBytes, groupUnknownSize, mcefJson
            );
            List<dev.chiffonupdater.core.manifest.OptionalItemSpec> effectivePublishedOptionalItems =
                    enforceRestartForMcefItems(publishedOptionalItems, mcefJson);
            List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> optionalCategories =
                    summarizePublishedCategories(effectivePublishedOptionalItems);
            JsonValue.JsonArray optionalCategoriesJson = optionalCategories.isEmpty()
                    ? null : ReleaseManifestWriter.optionalCategoriesToJson(optionalCategories);
            JsonValue.JsonArray optionalItemsJson = effectivePublishedOptionalItems.isEmpty()
                    ? null : ReleaseManifestWriter.optionalItemsToJson(effectivePublishedOptionalItems);

            JsonValue.JsonObject agreementManifestJson = null;
            String agreementRelPath = null;
            if (ws.branding().agreement().enabled()) {
                byte[] agBytes = renderAgreementMarkdown(ws.pack().name(), ws.branding().agreement())
                        .getBytes(StandardCharsets.UTF_8);
                String agSha256 = HashUtil.sha256Hex(agBytes);
                agreementRelPath = "agreements/agreement-" + agSha256.substring(0, 8) + ".md";
                AtomicFileOps.writeAtomically(jobStagingDir.resolve(agreementRelPath), agBytes);

                Map<String, JsonValue> agObj = new LinkedHashMap<>();
                agObj.put("version", new JsonValue.JsonString(ws.branding().agreement().version()));
                agObj.put("title", ReleaseManifestWriter.toStringObject(ws.branding().agreement().title()));
                agObj.put("content_file", new JsonValue.JsonString(agreementRelPath));
                agObj.put("sha256", new JsonValue.JsonString(agSha256));
                agreementManifestJson = new JsonValue.JsonObject(agObj);
            }

            EnvironmentSpec envSpec = EnvironmentSpec.standardized(
                    ws.pack().mcVersion(),
                    ws.pack().toLoaderSpec(),
                    OptionalInt.of(ws.pack().effectiveJavaMajor()),
                    Optional.empty()
            );

            OptionalLong maxFileBytes = maxObservedBytes > DEFAULT_MAX_FILE_BYTES
                    ? OptionalLong.of(alignUpToMiB(maxObservedBytes))
                    : OptionalLong.empty();

            URI packUrl = PackUrlEncoder.resolveRelative(packBaseUrl, "pack.toml");
            URI serverIndexUrl = PackUrlEncoder.resolveRelative(packBaseUrl, serverIndexFile);

            JsonValue.JsonArray clientBundlesJson = clientBundles.isEmpty()
                    ? null : ReleaseManifestWriter.bundlesToJson(clientBundles);
            JsonValue.JsonArray serverBundlesJson = serverBundles.isEmpty()
                    ? null : ReleaseManifestWriter.bundlesToJson(serverBundles);

            JsonValue.JsonObject releaseObj = ReleaseManifestWriter.buildReleaseJsonObject(
                    targetVersion,
                    ws.pack().channel(),
                    publishedRaw,
                    keyAInfo.keyId(),
                    packUrl.toASCIIString(),
                    packSha256,
                    serverIndexUrl.toASCIIString(),
                    serverIndexSha256,
                    serverEntries.size(),
                    annTitles,
                    annBodies,
                    ffmpegJson,
                    maxFileBytes,
                    optionalGroupsJson,
                    agreementManifestJson,
                    envSpec.toJsonObject(),
                    mcefJson,
                    ws.pack().packId(),
                    optionalCategoriesJson,
                    optionalItemsJson,
                    clientBundlesJson,
                    serverBundlesJson
            );

            byte[] releaseJsonBytes = JsonWriter.writePrettyBytes(releaseObj);
            String releaseSha256 = HashUtil.sha256Hex(releaseJsonBytes);
            AtomicFileOps.writeAtomically(jobStagingDir.resolve("release.json"), releaseJsonBytes);

            updateStep(jobId, stepMap, currentStep, "DONE", "Generated release.json (sha16=" + releaseSha256.substring(0, 16) + ")", startedAt, targetVersion);

            // ==================== Step 4: SIGN_OR_PREPARE ====================
            currentStep = "SIGN_OR_PREPARE";
            String releaseSigBase64 = null;
            byte[] bootstrapJsonBytes = null;
            String bootstrapSigBase64 = null;
            byte[] launcherJsonBytes = null;
            String launcherSigBase64 = null;
            String bootstrapUri = null;
            List<String> allowedHosts = collectAllowedHosts(publicBaseUrl, mrConfig, ffmpegJson, mcefJson);
            boolean allowSignedHttp = "http".equalsIgnoreCase(publicBaseUrl.getScheme());

            URI releaseUrl = PackUrlEncoder.resolveRelative(packBaseUrl, "release.json");
            URI verifyUrl = URI.create(stripTrailingSlash(publicBaseUrl.toASCIIString()) + "/pack/handshake");
            Optional<BootstrapManifest.LauncherPointer> launcherPointer = Optional.empty();

            if (ws.launcher().enabled()) {
                LauncherManifest launcherManifest = buildLauncherManifest(
                        ws, keyAInfo.keyId(), publicBaseUrl, packBaseUrl, releaseUrl, verifyUrl, envSpec
                );
                launcherJsonBytes = LauncherManifestWriter.toPrettyUtf8Bytes(launcherManifest);
                AtomicFileOps.writeAtomically(jobStagingDir.resolve("chiffon-launcher.json"), launcherJsonBytes);

                URI descriptorUrl = PackUrlEncoder.resolveRelative(packBaseUrl, "chiffon-launcher.json");
                List<String> features = new ArrayList<>();
                if (!clientBundles.isEmpty()) {
                    features.add("bundles");
                }
                if (launcherManifest.profiles().size() > 1) {
                    features.add("multi_profile");
                }
                if (launcherManifest.statusUrl().isPresent()) {
                    features.add("status_proxy");
                }
                launcherPointer = Optional.of(new BootstrapManifest.LauncherPointer(
                        descriptorUrl,
                        Optional.ofNullable(ws.launcher().gameEndpoint()),
                        features
                ));
            }

            if (runtime.mode() == ServerMode.STANDALONE) {
                updateStep(jobId, stepMap, currentStep, "RUNNING", "Signing release.json and /.well-known/chiffon.json with unlocked Key A...", startedAt, targetVersion);
                releaseSigBase64 = runtime.signWithStandaloneKeyABase64(releaseJsonBytes);
                AtomicFileOps.writeAtomically(
                        jobStagingDir.resolve("release.json.sig"),
                        (releaseSigBase64 + "\n").getBytes(StandardCharsets.UTF_8)
                );

                if (launcherJsonBytes != null) {
                    launcherSigBase64 = runtime.signWithStandaloneKeyABase64(launcherJsonBytes);
                    AtomicFileOps.writeAtomically(
                            jobStagingDir.resolve("chiffon-launcher.json.sig"),
                            (launcherSigBase64 + "\n").getBytes(StandardCharsets.UTF_8)
                    );
                }

                VerifyConfig verifyCfg = VerifyConfig.of(verifyUrl, runtime.keyBPublicKey(), false);

                BootstrapManifest bootstrapDraft = new BootstrapManifest(
                        BootstrapManifest.CURRENT_SCHEMA_VERSION,
                        ws.pack().name(),
                        Optional.of(keyAInfo.keyId()),
                        releaseUrl,
                        List.of(),
                        allowedHosts,
                        verifyCfg,
                        Optional.ofNullable(ws.pack().packId()),
                        allowSignedHttp,
                        ws.setup().allowOfflineFallback(),
                        launcherPointer
                );
                bootstrapJsonBytes = JsonWriter.writePrettyBytes(bootstrapDraft.toJsonObject());
                bootstrapSigBase64 = runtime.signWithStandaloneKeyABase64(bootstrapJsonBytes);

                Path wellKnownDir = jobStagingDir.resolve(".well-known");
                Files.createDirectories(wellKnownDir);
                AtomicFileOps.writeAtomically(wellKnownDir.resolve("chiffon.json"), bootstrapJsonBytes);
                AtomicFileOps.writeAtomically(wellKnownDir.resolve("chiffon.json.sig"),
                        (bootstrapSigBase64 + "\n").getBytes(StandardCharsets.UTF_8));

                bootstrapUri = buildBootstrapUri(publicBaseUrl, keyAInfo.publicKey());
                updateStep(jobId, stepMap, currentStep, "DONE",
                        launcherJsonBytes != null
                                ? "Signed release.json, chiffon-launcher.json & /.well-known/chiffon.json in memory"
                                : "Signed release.json & /.well-known/chiffon.json in memory",
                        startedAt, targetVersion);
            } else {
                // Production mode: STRICTLY NEVER touch Key A!
                updateStep(jobId, stepMap, currentStep, "RUNNING", "Preparing unsigned production staging bundle (offline Key A signing required)...", startedAt, targetVersion);
                Map<String, JsonValue> checksums = new LinkedHashMap<>();
                checksums.put("version", new JsonValue.JsonString(targetVersion));
                checksums.put("release_json_sha256", new JsonValue.JsonString(releaseSha256));
                checksums.put("pack_toml_sha256", new JsonValue.JsonString(packSha256));
                checksums.put("client_index_file", new JsonValue.JsonString(clientIndexFile));
                checksums.put("client_index_sha256", new JsonValue.JsonString(clientIndexSha256));
                checksums.put("server_index_file", new JsonValue.JsonString(serverIndexFile));
                checksums.put("server_index_sha256", new JsonValue.JsonString(serverIndexSha256));
                if (launcherJsonBytes != null) {
                    checksums.put("launcher_json_sha256", new JsonValue.JsonString(HashUtil.sha256Hex(launcherJsonBytes)));
                }
                checksums.put("next_step", new JsonValue.JsonString(
                        "Sign release.json offline with 'chiffon-updater-tools sign --private-key <keyA.priv> --release <bundle>/release.json'"
                                + (launcherJsonBytes != null
                                ? " (and sign chiffon-launcher.json with '--launcher <bundle>/chiffon-launcher.json')"
                                : "")
                                + " and push via 'chiffon-updater-tools push' after syncing static files."
                ));
                AtomicFileOps.writeAtomically(
                        jobStagingDir.resolve("RELEASE-CHECKSUMS.json"),
                        JsonWriter.writePrettyBytes(new JsonValue.JsonObject(checksums))
                );
                updateStep(jobId, stepMap, currentStep, "DONE", "Prepared unsigned bundle & RELEASE-CHECKSUMS.json (Key A untouched)", startedAt, targetVersion);
            }

            // ==================== Step 5: VERIFY_INTEGRITY ====================
            currentStep = "VERIFY_INTEGRITY";
            updateStep(jobId, stepMap, currentStep, "RUNNING", "Verifying full index integrity, hashes, and signatures...", startedAt, targetVersion);

            verifyStagedReleaseIntegrity(
                    jobStagingDir,
                    releaseJsonBytes,
                    releaseSigBase64,
                    bootstrapJsonBytes,
                    bootstrapSigBase64,
                    launcherJsonBytes,
                    launcherSigBase64,
                    publicBaseUrl,
                    allowedHosts,
                    keyAInfo.publicKey(),
                    agreementRelPath,
                    pathPolicy,
                    runtime.mode() == ServerMode.STANDALONE
            );
            updateStep(jobId, stepMap, currentStep, "DONE", "All index entries, SHA-256 digests, and signatures verified", startedAt, targetVersion);

            // ==================== Step 6: ATOMIC_COMMIT ====================
            currentStep = "ATOMIC_COMMIT";
            if (runtime.mode() == ServerMode.STANDALONE) {
                updateStep(jobId, stepMap, currentStep, "RUNNING", "Atomically publishing to static_pack_dir and refreshing HandshakeServer...", startedAt, targetVersion);
                commitStandaloneWithRollback(jobStagingDir, runtime.staticPackDir(), releaseJsonBytes, releaseSigBase64);
                AtomicFileOps.deleteRecursivelyQuietly(jobStagingDir);
                persistPublishedVersionBackToWorkspace(targetVersion);
                updateStep(jobId, stepMap, currentStep, "DONE", "Published atomically & refreshed HandshakeServer", startedAt, targetVersion);

                PublishJobSnapshot done = new PublishJobSnapshot(
                        jobId, JobState.SUCCEEDED, runtime.mode().jsonValue(), targetVersion, releaseSha256,
                        bootstrapUri, null, null, null, startedAt, Instant.now(clock).toString(),
                        List.copyOf(stepMap.values()), totalBundleCount, totalBundleBytes
                );
                jobs.put(jobId, done);
                return done;
            } else {
                updateStep(jobId, stepMap, currentStep, "RUNNING", "Exporting unsigned staging bundle for offline CLI signing...", startedAt, targetVersion);
                Files.createDirectories(store.releasesDir());
                String safeVer = targetVersion.replaceAll("[^A-Za-z0-9._-]", "_");
                Path prodBundleDir = store.releasesDir().resolve(safeVer + "-" + jobId);
                AtomicFileOps.moveDirectoryAtomicallyWithFallback(jobStagingDir, prodBundleDir);
                persistPublishedVersionBackToWorkspace(targetVersion);
                updateStep(jobId, stepMap, currentStep, "DONE", "Unsigned bundle ready at " + prodBundleDir, startedAt, targetVersion);

                PublishJobSnapshot ready = new PublishJobSnapshot(
                        jobId, JobState.READY_FOR_OFFLINE_SIGNING, runtime.mode().jsonValue(), targetVersion, releaseSha256,
                        null, prodBundleDir.toString(), null, null, startedAt, Instant.now(clock).toString(),
                        List.copyOf(stepMap.values()), totalBundleCount, totalBundleBytes
                );
                jobs.put(jobId, ready);
                return ready;
            }
        } catch (PublishFailureException pfe) {
            AtomicFileOps.deleteRecursivelyQuietly(jobStagingDir);
            stepMap.put(currentStep, new StepStatus(currentStep, "FAILED", pfe.getMessage()));
            PublishJobSnapshot failed = new PublishJobSnapshot(
                    jobId, JobState.FAILED, runtime.mode().jsonValue(), targetVersion, null, null, null,
                    pfe.errorCode, pfe.getMessage(), startedAt, Instant.now(clock).toString(),
                    List.copyOf(stepMap.values())
            );
            jobs.put(jobId, failed);
            return failed;
        } catch (Exception e) {
            AtomicFileOps.deleteRecursivelyQuietly(jobStagingDir);
            String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            stepMap.put(currentStep, new StepStatus(currentStep, "FAILED", msg));
            PublishJobSnapshot failed = new PublishJobSnapshot(
                    jobId, JobState.FAILED, runtime.mode().jsonValue(), targetVersion, null, null, null,
                    "publish_failed", msg, startedAt, Instant.now(clock).toString(),
                    List.copyOf(stepMap.values())
            );
            jobs.put(jobId, failed);
            return failed;
        }
    }

    /**
     * Step 5 full integrity self-check:
     * parses {@code release.json}, {@code pack.toml}, {@code index-client}, {@code index-server}, and every {@code .pw.toml},
     * verifies 100% of referenced static files exist with exact SHA-256 match, and checks Key A signatures.
     *
     * <p>When {@code standalone} uses an {@code http://} {@code publicBaseUrl}, constructs a constrained
     * {@link SignedHttpOrigin} validator so the bound primary origin permits {@code http://} while all
     * third-party CDN/mirror URLs remain strictly {@code https://}.
     */
    private void verifyStagedReleaseIntegrity(
            Path stagingDir,
            byte[] releaseJsonBytes,
            String releaseSigBase64,
            byte[] bootstrapJsonBytes,
            String bootstrapSigBase64,
            byte[] launcherJsonBytes,
            String launcherSigBase64,
            URI publicBaseUrl,
            List<String> allowedHosts,
            PublicKey keyAPublicKey,
            String agreementRelPath,
            PathSafetyPolicy pathPolicy,
            boolean isStandalone
    ) throws IOException {
        boolean isHttpPrimary = isStandalone && "http".equalsIgnoreCase(publicBaseUrl.getScheme());
        SignedHttpOrigin signedHttpOrigin = isHttpPrimary ? SignedHttpOrigin.fromHttpUri(publicBaseUrl) : null;
        HostPolicy hostPolicy = new HostPolicy(allowedHosts);
        UrlValidator releaseUrlValidator = UrlValidator.fromHostPolicyWithSignedHttp(
                hostPolicy,
                signedHttpOrigin,
                true,
                dev.chiffonupdater.core.bootstrap.SsrfGuard.SYSTEM_DNS
        );

        ReleaseManifest parsedRelease = ReleaseManifestParser.parse(
                StrictJsonParser.parseObject(releaseJsonBytes),
                releaseUrlValidator
        );

        // Verify pack.toml & hash match
        Path packTomlPath = stagingDir.resolve("pack.toml");
        if (!Files.isRegularFile(packTomlPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new PublishFailureException("integrity_error", "Missing staged pack.toml");
        }
        byte[] packTomlBytes = Files.readAllBytes(packTomlPath);
        if (!HashUtil.constantTimeEqualsHex(parsedRelease.pack().sha256(), HashUtil.sha256Hex(packTomlBytes))) {
            throw new PublishFailureException("integrity_error", "pack.toml SHA-256 mismatch with release.json");
        }
        PackTomlIndexInfo packInfo = PackTomlParser.parse(packTomlBytes);

        // Verify client index & client bundles
        IndexToml parsedClientIdx = verifySingleIndex(stagingDir, packInfo.file(), packInfo.hash(), pathPolicy, hostPolicy, signedHttpOrigin);
        verifyStagedBundles(stagingDir, parsedRelease.bundles(), parsedClientIdx, false, pathPolicy);

        // Verify server index & server bundles
        if (parsedRelease.serverIndex().isPresent()) {
            URI srvUri = parsedRelease.serverIndex().get().url();
            String srvPath = srvUri.getRawPath();
            String srvFile = srvPath.substring(srvPath.lastIndexOf('/') + 1);
            IndexToml parsedServerIdx = verifySingleIndex(stagingDir, srvFile, parsedRelease.serverIndex().get().sha256(), pathPolicy, hostPolicy, signedHttpOrigin);
            verifyStagedBundles(stagingDir, parsedRelease.serverBundles(), parsedServerIdx, true, pathPolicy);
        } else if (!parsedRelease.serverBundles().isEmpty()) {
            throw new PublishFailureException("integrity_error", "release.json declares server_bundles without server_index");
        }

        // Verify optional agreement file
        if (agreementRelPath != null) {
            Path agPath = stagingDir.resolve(agreementRelPath);
            if (!Files.isRegularFile(agPath, LinkOption.NOFOLLOW_LINKS)) {
                throw new PublishFailureException("integrity_error", "Missing staged agreement file: " + agreementRelPath);
            }
            if (parsedRelease.agreement().isEmpty()
                    || !HashUtil.constantTimeEqualsHex(parsedRelease.agreement().get().sha256(), HashUtil.sha256Hex(agPath))) {
                throw new PublishFailureException("integrity_error", "Agreement SHA-256 mismatch");
            }
        }

        // Standalone cryptographic signature & bootstrap self-check
        if (isStandalone) {
            if (releaseSigBase64 == null || !Ed25519Verifier.verifyBase64(releaseJsonBytes, releaseSigBase64, keyAPublicKey)) {
                throw new PublishFailureException("signature_self_check_failed", "release.json Key A signature self-check failed");
            }
            if (bootstrapJsonBytes == null || bootstrapSigBase64 == null
                    || !Ed25519Verifier.verifyBase64(bootstrapJsonBytes, bootstrapSigBase64, keyAPublicKey)) {
                throw new PublishFailureException("signature_self_check_failed", "chiffon.json Key A signature self-check failed");
            }
            BootstrapManifestParser.parseAndValidate(bootstrapJsonBytes, keyAPublicKey, false, signedHttpOrigin);
            if (launcherJsonBytes != null) {
                if (launcherSigBase64 == null) {
                    throw new PublishFailureException("signature_self_check_failed", "chiffon-launcher.json missing Key A signature");
                }
                new SignatureChainVerifier(pathPolicy).verifyLauncherManifest(
                        launcherJsonBytes, launcherSigBase64, keyAPublicKey, releaseUrlValidator
                );
            }
        } else if (launcherJsonBytes != null) {
            LauncherManifestParser.parse(StrictJsonParser.parseObject(launcherJsonBytes), releaseUrlValidator);
        }
    }

    private static LauncherManifest buildLauncherManifest(
            WorkspaceModels.WorkspaceState ws,
            String keyId,
            URI publicBaseUrl,
            URI packBaseUrl,
            URI releaseUrl,
            URI verifyUrl,
            EnvironmentSpec defaultEnvSpec
    ) {
        WorkspaceModels.WorkspaceLauncherConfig lc = ws.launcher();
        String serverId = lc.serverId() != null ? lc.serverId()
                : (ws.pack().packId() != null ? ws.pack().packId() : "chiffon-server");
        String displayName = lc.displayName() != null ? lc.displayName() : ws.pack().name();

        Optional<URI> iconUrl = lc.iconUrl() != null ? Optional.of(URI.create(lc.iconUrl())) : Optional.empty();
        Optional<URI> bannerUrl = lc.bannerUrl() != null ? Optional.of(URI.create(lc.bannerUrl())) : Optional.empty();

        List<LauncherManifest.ExternalLink> links = new ArrayList<>();
        for (WorkspaceModels.WorkspaceLauncherLink l : lc.links()) {
            links.add(new LauncherManifest.ExternalLink(l.id(), l.label(), URI.create(l.url())));
        }
        List<LauncherManifest.BannerCard> banners = new ArrayList<>();
        for (WorkspaceModels.WorkspaceLauncherBanner b : lc.banners()) {
            banners.add(new LauncherManifest.BannerCard(
                    b.id(), b.title(), b.subtitle(), URI.create(b.imageUrl()),
                    b.linkUrl() != null ? Optional.of(URI.create(b.linkUrl())) : Optional.empty()
            ));
        }

        List<LauncherManifest.ProfileEntry> profiles = new ArrayList<>();
        if (lc.profiles().isEmpty()) {
            profiles.add(new LauncherManifest.ProfileEntry(
                    "default",
                    ws.pack().name(),
                    ws.pack().channel(),
                    releaseUrl,
                    Optional.of(verifyUrl),
                    Optional.ofNullable(lc.gameEndpoint()),
                    Optional.ofNullable(defaultEnvSpec),
                    true
            ));
        } else {
            for (WorkspaceModels.WorkspaceLauncherProfile p : lc.profiles()) {
                Optional<EnvironmentSpec> pEnv = Optional.empty();
                if (p.mcVersion() != null || p.loaderType() != null || p.javaMajor() != null) {
                    LoaderSpec ls = p.loaderType() != null
                            ? new LoaderSpec(p.loaderType(), p.loaderVersion() != null ? p.loaderVersion() : "")
                            : null;
                    pEnv = Optional.of(EnvironmentSpec.standardized(
                            p.mcVersion(),
                            ls,
                            p.javaMajor() != null ? OptionalInt.of(p.javaMajor()) : OptionalInt.empty(),
                            Optional.empty()
                    ));
                }
                profiles.add(new LauncherManifest.ProfileEntry(
                        p.id(),
                        p.name(),
                        p.channel(),
                        URI.create(p.releaseUrl()),
                        p.verifyUrl() != null ? Optional.of(URI.create(p.verifyUrl())) : Optional.empty(),
                        Optional.ofNullable(p.gameEndpoint()),
                        pEnv,
                        p.defaultProfile()
                ));
            }
        }

        Optional<URI> statusUrl = lc.exposeStatusUrl()
                ? Optional.of(URI.create(stripTrailingSlash(publicBaseUrl.toASCIIString()) + "/api/v1/status"))
                : Optional.empty();

        return new LauncherManifest(
                LauncherManifest.CURRENT_SCHEMA_VERSION,
                keyId,
                serverId,
                displayName,
                lc.tagline(),
                lc.description(),
                iconUrl,
                bannerUrl,
                lc.accentColor(),
                links,
                banners,
                profiles,
                statusUrl
        );
    }

    private static IndexToml verifySingleIndex(
            Path stagingDir,
            String indexFilename,
            String expectedIndexSha256,
            PathSafetyPolicy pathPolicy,
            HostPolicy hostPolicy,
            SignedHttpOrigin signedHttpOrigin
    ) throws IOException {
        Path idxPath = stagingDir.resolve(indexFilename);
        if (!Files.isRegularFile(idxPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new PublishFailureException("integrity_error", "Missing staged index file: " + indexFilename);
        }
        byte[] idxBytes = Files.readAllBytes(idxPath);
        if (!HashUtil.constantTimeEqualsHex(expectedIndexSha256, HashUtil.sha256Hex(idxBytes))) {
            throw new PublishFailureException("integrity_error", "Index SHA-256 mismatch for " + indexFilename);
        }
        IndexToml parsedIdx = IndexTomlParser.parse(idxBytes, pathPolicy);
        Map<String, String> seenLowerTargets = new LinkedHashMap<>();
        for (IndexFileEntry entry : parsedIdx.files()) {
            Path staticFile = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(stagingDir, entry.file());
            if (!Files.isRegularFile(staticFile, LinkOption.NOFOLLOW_LINKS)) {
                throw new PublishFailureException("integrity_error",
                        "Index '" + indexFilename + "' references missing static file: " + entry.file());
            }
            String actualHash = HashUtil.sha256Hex(staticFile);
            if (!HashUtil.constantTimeEqualsHex(entry.hash(), actualHash)) {
                throw new PublishFailureException("integrity_error",
                        "SHA-256 mismatch for staged file '" + entry.file() + "'");
            }
            String resolvedTargetPath;
            if (entry.metafile()) {
                PwTomlMeta meta = PwTomlParser.parse(Files.readAllBytes(staticFile), entry.file());
                if (meta.downloadUrl() != null && !meta.downloadUrl().isBlank()) {
                    // External Modrinth / CDN URLs MUST always pass strict hostPolicy (HTTPS-only for external hosts)
                    hostPolicy.validateAllowedUrl(meta.downloadUrl(), signedHttpOrigin);
                }
                if (entry.alias() != null && !entry.alias().isBlank()) {
                    resolvedTargetPath = entry.alias();
                } else {
                    String metaFile = entry.file();
                    int lastSlash = metaFile.lastIndexOf('/');
                    String parentDir = lastSlash >= 0 ? metaFile.substring(0, lastSlash + 1) : "";
                    resolvedTargetPath = parentDir + meta.filename();
                }
            } else {
                resolvedTargetPath = entry.effectiveLocalRelativePath();
            }
            String lowerTarget = resolvedTargetPath.toLowerCase(Locale.ROOT);
            String conflictingTarget = seenLowerTargets.putIfAbsent(lowerTarget, resolvedTargetPath);
            if (conflictingTarget != null) {
                throw new PublishFailureException("integrity_error",
                        "Duplicate or case-colliding target path in '" + indexFilename + "': '"
                                + resolvedTargetPath + "' conflicts with '" + conflictingTarget + "'");
            }
        }
        return parsedIdx;
    }

    /**
     * Step 5 bundle self-check: verifies every declared {@code bundles/bundle-*.zip} exists, matches
     * archive {@code sha256} and {@code size_bytes}, and every entry inside the ZIP matches both
     * {@code BundleSpec} and the corresponding {@code index-client} / {@code index-server} entry
     * (including strict optional-scope isolation).
     */
    static void verifyStagedBundles(
            Path stagingDir,
            List<BundleSpec> bundles,
            IndexToml targetIndex,
            boolean isServerSide,
            PathSafetyPolicy pathPolicy
    ) throws IOException {
        if (bundles == null || bundles.isEmpty()) {
            return;
        }
        Map<String, IndexFileEntry> indexByTargetLower = new LinkedHashMap<>();
        for (IndexFileEntry entry : targetIndex.files()) {
            if (!entry.metafile() && !entry.extract()) {
                indexByTargetLower.put(entry.effectiveLocalRelativePath().toLowerCase(Locale.ROOT), entry);
            }
        }
        byte[] buf = new byte[16 * 1024];
        for (BundleSpec bundle : bundles) {
            if (isServerSide && bundle.isOptionalScoped()) {
                throw new PublishFailureException("integrity_error",
                        "Server bundle '" + bundle.id() + "' must not carry optional group/item scope");
            }
            Path bundlePath = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(stagingDir, bundle.path());
            if (!Files.isRegularFile(bundlePath, LinkOption.NOFOLLOW_LINKS)) {
                throw new PublishFailureException("integrity_error",
                        "Missing staged bundle archive: " + bundle.path());
            }
            long actualSize = Files.size(bundlePath);
            if (actualSize != bundle.sizeBytes()) {
                throw new PublishFailureException("integrity_error",
                        "Bundle size mismatch for '" + bundle.path() + "': expected " + bundle.sizeBytes()
                                + " but got " + actualSize);
            }
            String actualBundleSha = HashUtil.sha256Hex(bundlePath);
            if (!HashUtil.constantTimeEqualsHex(bundle.sha256(), actualBundleSha)) {
                throw new PublishFailureException("integrity_error",
                        "Bundle SHA-256 mismatch for '" + bundle.path() + "'");
            }

            Map<String, BundleSpec.Entry> declaredByLower = bundle.entriesByLowerPath();
            Set<String> seenInZip = new LinkedHashSet<>();
            try (ZipFile zipFile = new ZipFile(bundlePath.toFile(), StandardCharsets.UTF_8)) {
                var en = zipFile.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (ze.isDirectory()) {
                        continue;
                    }
                    String entryPath = pathPolicy.validateManifestRelativePath(ze.getName());
                    String lower = entryPath.toLowerCase(Locale.ROOT);
                    BundleSpec.Entry declared = declaredByLower.get(lower);
                    if (declared == null) {
                        throw new PublishFailureException("integrity_error",
                                "Bundle '" + bundle.id() + "' contains undeclared entry '" + entryPath + "'");
                    }
                    seenInZip.add(lower);
                    java.security.MessageDigest digest = HashUtil.newDigest(HashAlgorithm.SHA256);
                    try (InputStream in = zipFile.getInputStream(ze)) {
                        int n;
                        while ((n = in.read(buf)) != -1) {
                            digest.update(buf, 0, n);
                        }
                    }
                    String entryActualSha = HashUtil.formatHex(digest.digest());
                    if (!HashUtil.constantTimeEqualsHex(declared.sha256(), entryActualSha)) {
                        throw new PublishFailureException("integrity_error",
                                "Bundle '" + bundle.id() + "' entry '" + entryPath + "' SHA-256 mismatch");
                    }
                    IndexFileEntry idxEntry = indexByTargetLower.get(lower);
                    if (idxEntry == null) {
                        throw new PublishFailureException("integrity_error",
                                "Bundle '" + bundle.id() + "' entry '" + entryPath + "' is absent from target index");
                    }
                    if (idxEntry.hashFormat() == HashAlgorithm.SHA256
                            && !HashUtil.constantTimeEqualsHex(idxEntry.hash(), entryActualSha)) {
                        throw new PublishFailureException("integrity_error",
                                "Bundle '" + bundle.id() + "' entry '" + entryPath + "' hash diverges from index");
                    }
                    if (!Objects.equals(bundle.optionalGroup(), idxEntry.group())
                            || !Objects.equals(bundle.optionalItemId(), idxEntry.optionalItemId())) {
                        throw new PublishFailureException("integrity_error",
                                "Bundle '" + bundle.id() + "' entry '" + entryPath + "' violates optional scope isolation");
                    }
                }
            }
            if (seenInZip.size() != declaredByLower.size()) {
                throw new PublishFailureException("integrity_error",
                        "Bundle '" + bundle.id() + "' is missing one or more declared entries in ZIP");
            }
        }
    }

    private static List<BundlePacker.PackInput> collectBundleInputs(
            List<PackwizTomlWriter.IndexEntryData> indexEntries,
            Path stagingDir
    ) {
        List<BundlePacker.PackInput> inputs = new ArrayList<>();
        for (PackwizTomlWriter.IndexEntryData e : indexEntries) {
            if (e.metafile() || e.extract()) {
                continue;
            }
            String targetRel = (e.alias() != null && !e.alias().isBlank()) ? e.alias() : e.file();
            Path diskFile = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(stagingDir, e.file());
            inputs.add(new BundlePacker.PackInput(
                    targetRel,
                    diskFile,
                    e.sha256(),
                    e.sizeBytes(),
                    e.group(),
                    e.optionalItemId()
            ));
        }
        return inputs;
    }

    /**
     * Step 6 standalone atomic publish with full pointer snapshot &amp; rollback on any failure.
     */
    private void commitStandaloneWithRollback(
            Path stagingDir,
            Path staticPackDir,
            byte[] releaseJsonBytes,
            String releaseSigBase64
    ) throws IOException {
        Files.createDirectories(staticPackDir);

        // Phase A: Incrementally write immutable content-addressed files & versioned indexes
        List<Path> stagedFiles = collectFilesSorted(stagingDir);
        Set<String> mutablePointers = Set.of(
                "pack.toml",
                "release.json",
                "release.json.sig",
                "chiffon-launcher.json",
                "chiffon-launcher.json.sig",
                ".well-known/chiffon.json",
                ".well-known/chiffon.json.sig"
        );
        for (Path stagedFile : stagedFiles) {
            String rel = toForwardSlashRelative(stagingDir, stagedFile);
            if (mutablePointers.contains(rel)) {
                continue;
            }
            Path dest = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(staticPackDir, rel);
            if (!Files.exists(dest, LinkOption.NOFOLLOW_LINKS)) {
                copyToStaging(stagedFile, dest);
            }
        }

        // Phase B: Snapshot existing mutable pointer bytes for atomic rollback
        List<String> pointerOrder = List.of(
                "pack.toml",
                "chiffon-launcher.json",
                "chiffon-launcher.json.sig",
                ".well-known/chiffon.json",
                ".well-known/chiffon.json.sig",
                "release.json.sig",
                "release.json"
        );
        Map<String, byte[]> previousPointers = new LinkedHashMap<>();
        for (String rel : pointerOrder) {
            Path p = staticPackDir.resolve(rel);
            if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                previousPointers.put(rel, Files.readAllBytes(p));
            } else {
                previousPointers.put(rel, null);
            }
        }

        // Phase C: Atomically swap pointers then update HandshakeServer; rollback all pointers on ANY error
        try {
            for (String rel : pointerOrder) {
                Path stagedPtr = stagingDir.resolve(rel);
                if (Files.isRegularFile(stagedPtr, LinkOption.NOFOLLOW_LINKS)) {
                    byte[] bytes = Files.readAllBytes(stagedPtr);
                    AtomicFileOps.writeAtomically(staticPackDir.resolve(rel), bytes);
                }
            }
            runtime.publishToHandshakeServer(releaseJsonBytes, releaseSigBase64);
        } catch (Exception commitEx) {
            // Rollback mutable pointers to exact pre-commit state
            for (Map.Entry<String, byte[]> snap : previousPointers.entrySet()) {
                Path target = staticPackDir.resolve(snap.getKey());
                try {
                    if (snap.getValue() != null) {
                        AtomicFileOps.writeAtomically(target, snap.getValue());
                    } else {
                        Files.deleteIfExists(target);
                    }
                } catch (IOException ignored) {
                    // Best-effort rollback of remaining pointers
                }
            }
            if (commitEx instanceof IOException ioe) {
                throw ioe;
            }
            if (commitEx instanceof RuntimeException re) {
                throw re;
            }
            throw new IOException("Atomic publish commit failed and was rolled back: " + commitEx.getMessage(), commitEx);
        }
    }

    // ==================== Helper Methods ====================

    private void persistPublishedVersionBackToWorkspace(String publishedVersion) {
        if (publishedVersion == null || publishedVersion.isBlank()) {
            return;
        }
        try {
            store.update(cur -> {
                if (publishedVersion.equals(cur.pack().version())) {
                    return cur;
                }
                WorkspaceModels.PackMetadata p = cur.pack();
                WorkspaceModels.PackMetadata nextPack = new WorkspaceModels.PackMetadata(
                        p.name(), p.packId(), publishedVersion, p.channel(),
                        p.mcVersion(), p.loaderType(), p.loaderVersion(), p.javaMajor(),
                        p.maintainer(), p.announcementTitle(), p.announcementBody()
                );
                return new WorkspaceModels.WorkspaceState(
                        cur.schemaVersion(), cur.updatedAt(), cur.setup(), nextPack,
                        cur.mods(), cur.configs(), cur.optionalGroups(), cur.extraItems(),
                        cur.denseDirectories(), cur.ignores(), cur.branding(),
                        cur.launcher(), cur.status(), cur.bundles()
                );
            });
        } catch (IOException ignored) {
            // Non-fatal: release already committed atomically; export endpoint also falls back to runtime.currentPublishedVersion()
        }
    }

    private void updateStep(
            String jobId,
            Map<String, StepStatus> stepMap,
            String stepName,
            String status,
            String message,
            String startedAt,
            String version
    ) {
        stepMap.put(stepName, new StepStatus(stepName, status, message));
        jobs.put(jobId, new PublishJobSnapshot(
                jobId, JobState.RUNNING, runtime.mode().jsonValue(), version, null, null, null,
                null, null, startedAt, null, List.copyOf(stepMap.values())
        ));
    }

    private static void validateWorkspaceSecurity(WorkspaceModels.WorkspaceState ws, PathSafetyPolicy pathPolicy) {
        for (WorkspaceModels.WorkspaceMod m : ws.mods()) {
            String target = "mods/" + m.filename();
            assertNoSensitive(target);
            pathPolicy.validateManifestRelativePath(target);
        }
        for (WorkspaceModels.WorkspaceConfigEntry c : ws.configs()) {
            if (c.strategy() == WorkspaceModels.ConfigSyncStrategy.EXCLUDE) {
                continue;
            }
            assertNoSensitive(c.relativePath());
            if (!"mrpack_override".equalsIgnoreCase(c.deliveryChannel())) {
                pathPolicy.validateManifestRelativePath(c.relativePath());
            }
        }
        for (WorkspaceModels.WorkspaceExtraItem item : ws.extraItems()) {
            assertNoSensitive(item.targetRelPath());
            if (item.category() == WorkspaceModels.ExtraItemCategory.SAVES) {
                pathPolicy.validateSingleSaveFolderName(item.effectiveWorldFolderName());
            } else {
                pathPolicy.validateManifestRelativePath(item.targetRelPath());
            }
        }
        for (WorkspaceModels.DenseDirectoryEntry d : ws.denseDirectories()) {
            assertNoSensitive(d.archiveRelPath());
            pathPolicy.validateAllowedDirectoryPath(d.extractDir());
        }
    }

    private static void assertNoSensitive(String relPath) {
        String hit = SensitiveFilePolicy.checkHardBlockedSensitivePath(relPath);
        if (hit != null) {
            throw new PublishFailureException("sensitive_file_detected",
                    "Security abort: sensitive path found in workspace: " + relPath + " (" + hit + ")");
        }
    }

    private long stageBrandingAssetIfPresent(
            String assetRelPath,
            List<PackwizTomlWriter.IndexEntryData> clientEntries,
            Path stagingDir,
            long maxObserved
    ) throws IOException {
        if (assetRelPath == null || assetRelPath.isBlank()) {
            return maxObserved;
        }
        Path src = store.resolveAssetPath(assetRelPath);
        if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS)) {
            return maxObserved;
        }
        String fileName = src.getFileName().toString();
        String targetRel = "config/chiffon-updater/" + fileName;
        String sha256 = HashUtil.sha256Hex(src);
        long size = Files.size(src);
        String contentRel = PackArtifactPaths.contentAddressedPath(targetRel, sha256);
        copyToStaging(src, stagingDir.resolve(contentRel));
        clientEntries.add(new PackwizTomlWriter.IndexEntryData(
                contentRel, targetRel, sha256, false, false, false, null, size, null
        ));
        return Math.max(maxObserved, size);
    }

    private static long packDirectoryToDeterministicZip(
            Path sourceDir,
            Path outputZip,
            String extractDir,
            PathSafetyPolicy pathPolicy
    ) throws IOException {
        List<Path> files = collectFilesSorted(sourceDir);
        Files.createDirectories(outputZip.getParent());
        byte[] buf = new byte[16 * 1024];
        long totalUncompressed = 0L;
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(outputZip))) {
            for (Path file : files) {
                String entryRel = toForwardSlashRelative(sourceDir, file);
                if (SensitiveFilePolicy.isHardBlockedSensitivePath(extractDir + "/" + entryRel)) {
                    continue;
                }
                pathPolicy.validateManifestRelativePath(extractDir + "/" + entryRel);
                ZipEntry ze = new ZipEntry(entryRel);
                ze.setTime(0L); // Deterministic ZIP timestamp
                zos.putNextEntry(ze);
                try (InputStream in = Files.newInputStream(file)) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        zos.write(buf, 0, n);
                        totalUncompressed += n;
                    }
                }
                zos.closeEntry();
            }
        }
        return totalUncompressed;
    }

    private static JsonValue.JsonArray buildOptionalGroupsJson(
            List<WorkspaceModels.WorkspaceOptionalGroup> groups,
            Map<String, Integer> counts,
            Map<String, Long> totalBytes,
            Map<String, Boolean> unknownSize,
            JsonValue.JsonObject mcefJson
    ) {
        if (groups.isEmpty()) {
            return null;
        }
        Set<String> mcefGroups = new LinkedHashSet<>();
        if (mcefJson != null) {
            for (JsonValue v : mcefJson.members().values()) {
                if (v instanceof JsonValue.JsonObject mo && mo.get("group") instanceof JsonValue.JsonString gs) {
                    mcefGroups.add(gs.value().trim());
                }
            }
        }
        List<JsonValue> arr = new ArrayList<>(groups.size());
        for (WorkspaceModels.WorkspaceOptionalGroup g : groups) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("id", new JsonValue.JsonString(g.id()));
            Map<String, String> nameMap = g.name().isEmpty() ? Map.of("en_us", g.id()) : g.name();
            obj.put("name", ReleaseManifestWriter.toStringObject(nameMap));
            if (!g.description().isEmpty()) {
                obj.put("description", ReleaseManifestWriter.toStringObject(g.description()));
            }
            obj.put("default_enabled", new JsonValue.JsonBoolean(g.defaultEnabled()));
            obj.put("file_count", JsonValue.JsonNumber.of(counts.getOrDefault(g.id(), 0)));
            long resolvedBytes = Boolean.TRUE.equals(unknownSize.get(g.id()))
                    ? -1L : totalBytes.getOrDefault(g.id(), 0L);
            obj.put("total_bytes", JsonValue.JsonNumber.of(resolvedBytes));
            ApplyMode effectiveMode = mcefGroups.contains(g.id()) ? ApplyMode.RESTART : g.applyMode();
            obj.put("apply_mode", new JsonValue.JsonString(effectiveMode.jsonValue()));
            if (!g.requires().isEmpty()) {
                obj.put("requires", WorkspaceModels.stringListJson(g.requires()));
            }
            if (!g.conflicts().isEmpty()) {
                obj.put("conflicts", WorkspaceModels.stringListJson(g.conflicts()));
            }
            arr.add(new JsonValue.JsonObject(obj));
        }
        return new JsonValue.JsonArray(arr);
    }

    private static List<dev.chiffonupdater.core.manifest.OptionalItemSpec> enforceRestartForMcefItems(
            List<dev.chiffonupdater.core.manifest.OptionalItemSpec> items,
            JsonValue.JsonObject mcefJson
    ) {
        if (items.isEmpty() || mcefJson == null) {
            return items;
        }
        Set<String> mcefBindings = new LinkedHashSet<>();
        for (JsonValue v : mcefJson.members().values()) {
            if (v instanceof JsonValue.JsonObject mo && mo.get("group") instanceof JsonValue.JsonString gs) {
                mcefBindings.add(gs.value().trim());
            }
        }
        if (mcefBindings.isEmpty()) {
            return items;
        }
        List<dev.chiffonupdater.core.manifest.OptionalItemSpec> out = new ArrayList<>(items.size());
        for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : items) {
            boolean bound = mcefBindings.contains(item.id())
                    || (item.legacyGroupId() != null && mcefBindings.contains(item.legacyGroupId()));
            out.add(bound ? item.withApplyMode(ApplyMode.RESTART) : item);
        }
        return out;
    }

    private static List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> summarizePublishedCategories(
            List<dev.chiffonupdater.core.manifest.OptionalItemSpec> items
    ) {
        if (items.isEmpty()) {
            return List.of();
        }
        Map<dev.chiffonupdater.core.manifest.OptionalCategory, Integer> counts = new LinkedHashMap<>();
        Map<dev.chiffonupdater.core.manifest.OptionalCategory, Long> bytes = new LinkedHashMap<>();
        Map<dev.chiffonupdater.core.manifest.OptionalCategory, Boolean> unknown = new LinkedHashMap<>();
        for (dev.chiffonupdater.core.manifest.OptionalCategory c : dev.chiffonupdater.core.manifest.OptionalCategory.values()) {
            counts.put(c, 0);
            bytes.put(c, 0L);
            unknown.put(c, Boolean.FALSE);
        }
        for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : items) {
            counts.merge(item.category(), 1, Integer::sum);
            if (item.sizeBytes() >= 0L) {
                bytes.merge(item.category(), item.sizeBytes(), Long::sum);
            } else {
                unknown.put(item.category(), Boolean.TRUE);
            }
        }
        List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> out = new ArrayList<>();
        for (dev.chiffonupdater.core.manifest.OptionalCategory c : dev.chiffonupdater.core.manifest.OptionalCategory.values()) {
            int count = counts.getOrDefault(c, 0);
            if (count > 0) {
                long total = Boolean.TRUE.equals(unknown.get(c)) ? -1L : bytes.getOrDefault(c, 0L);
                out.add(new dev.chiffonupdater.core.manifest.OptionalCategorySpec(
                        c,
                        c.defaultLocalizedName(),
                        Map.of(),
                        count,
                        total
                ));
            }
        }
        return out;
    }

    private static String renderAgreementMarkdown(String packName, WorkspaceModels.WorkspaceAgreement ag) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(packName).append("\n\n");
        if (!ag.termsZh().isBlank()) {
            sb.append("## 服务条款\n\n").append(ag.termsZh().trim()).append("\n\n");
        }
        if (!ag.privacyZh().isBlank()) {
            sb.append("## 隐私政策\n\n").append(ag.privacyZh().trim()).append("\n\n");
        }
        if (!ag.termsEn().isBlank()) {
            sb.append("## Terms of Service\n\n").append(ag.termsEn().trim()).append("\n\n");
        }
        if (!ag.privacyEn().isBlank()) {
            sb.append("## Privacy Policy\n\n").append(ag.privacyEn().trim()).append("\n\n");
        }
        if (sb.toString().trim().equals("# " + packName)) {
            sb.append("By continuing, you agree to the modpack Terms of Service and Privacy Policy.\n");
        }
        return sb.toString();
    }

    private static ModrinthClientConfig buildModrinthConfig(WorkspaceModels.WorkspaceState ws) {
        if (ws.setup().modrinthMirrorHost() != null && !ws.setup().modrinthMirrorHost().isBlank()) {
            return ModrinthClientConfig.withMirror(
                    ws.setup().modrinthMirrorHost(),
                    ws.setup().modrinthRewriteDownloads()
            );
        }
        return ModrinthClientConfig.defaults();
    }

    public static List<String> collectAllowedHosts(
            URI publicBaseUrl,
            ModrinthClientConfig mrConfig,
            JsonValue.JsonObject ffmpegJson,
            JsonValue.JsonObject mcefJson
    ) {
        Set<String> hosts = new LinkedHashSet<>();
        if (publicBaseUrl != null && publicBaseUrl.getHost() != null) {
            hosts.add(HostPolicy.normalizeAndValidateHost(publicBaseUrl.getHost()));
        }
        if (mrConfig != null) {
            hosts.addAll(mrConfig.requiredAllowedHosts());
        } else {
            hosts.add(ModrinthClientConfig.DEFAULT_CDN_HOST);
        }
        extractArtifactHosts(ffmpegJson, hosts);
        extractArtifactHosts(mcefJson, hosts);
        return List.copyOf(hosts);
    }

    private static void extractArtifactHosts(JsonValue.JsonObject mapObj, Set<String> hosts) {
        if (mapObj == null) {
            return;
        }
        for (JsonValue v : mapObj.members().values()) {
            if (v instanceof JsonValue.JsonObject spec) {
                for (String key : List.of("url", "fallback_mirror")) {
                    if (spec.get(key) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                        try {
                            URI u = URI.create(s.value().trim());
                            if (u.getHost() != null && !u.getHost().isBlank()) {
                                hosts.add(HostPolicy.normalizeAndValidateHost(u.getHost()));
                            }
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                }
            }
        }
    }

    public static String buildBootstrapUri(URI publicBaseUrl, PublicKey keyA) {
        String host = publicBaseUrl.getHost();
        int port = publicBaseUrl.getPort();
        if ("http".equalsIgnoreCase(publicBaseUrl.getScheme())) {
            return dev.chiffonupdater.core.bootstrap.ChiffonUriResolver.buildSignedHttpUri(host, port, null, keyA);
        }
        return dev.chiffonupdater.core.bootstrap.ChiffonUriResolver.buildUri(host, port, null, keyA);
    }

    private static boolean isGroupDefaultEnabled(WorkspaceModels.WorkspaceState ws, String groupId) {
        if (groupId == null) {
            return true;
        }
        for (WorkspaceModels.WorkspaceOptionalGroup g : ws.optionalGroups()) {
            if (g.id().equals(groupId)) {
                return g.defaultEnabled();
            }
        }
        return false;
    }

    private static void recordGroupMetric(
            String groupId,
            long sizeBytes,
            Map<String, Integer> counts,
            Map<String, Long> totals,
            Map<String, Boolean> unknown
    ) {
        counts.merge(groupId, 1, Integer::sum);
        if (sizeBytes >= 0L) {
            totals.merge(groupId, sizeBytes, Long::sum);
        } else {
            unknown.put(groupId, Boolean.TRUE);
        }
    }

    private static long alignUpToMiB(long bytes) {
        long rem = bytes % ONE_MIB;
        return rem == 0L ? bytes : (bytes + (ONE_MIB - rem));
    }

    private static String stripTrailingSlash(String s) {
        while (s.endsWith("/") && s.length() > "http://a".length()) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    private static void copyToStaging(Path src, Path dest) throws IOException {
        Path normDest = dest.toAbsolutePath().normalize();
        if (normDest.getParent() != null) {
            Files.createDirectories(normDest.getParent());
        }
        Path tmp = normDest.resolveSibling("." + normDest.getFileName().toString() + "." + UUID.randomUUID() + ".tmp");
        boolean moved = false;
        try {
            Files.copy(src, tmp, StandardCopyOption.REPLACE_EXISTING);
            AtomicFileOps.fsyncFile(tmp);
            AtomicFileOps.moveAtomicallyWithFallback(tmp, normDest);
            moved = true;
        } finally {
            if (!moved) {
                AtomicFileOps.deleteQuietly(tmp);
            }
        }
    }

    private static List<Path> collectFilesSorted(Path rootDir) throws IOException {
        List<Path> files = new ArrayList<>();
        Files.walkFileTree(rootDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (!Files.isSymbolicLink(file) && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        files.sort(Comparator.comparing(p -> toForwardSlashRelative(rootDir, p)));
        return files;
    }

    private static String toForwardSlashRelative(Path root, Path target) {
        Path rel = root.relativize(target);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rel.getNameCount(); i++) {
            if (i > 0) sb.append('/');
            sb.append(rel.getName(i).toString());
        }
        return sb.toString();
    }

    private static final class PublishFailureException extends RuntimeException {
        final String errorCode;

        PublishFailureException(String errorCode, String message) {
            super(message);
            this.errorCode = errorCode;
        }
    }
}
