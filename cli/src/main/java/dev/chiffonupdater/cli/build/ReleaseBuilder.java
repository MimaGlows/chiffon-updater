package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.CliUrlValidator;
import dev.chiffonupdater.cli.util.TomlWriter;
import dev.chiffonupdater.core.bundle.BundlePackConfig;
import dev.chiffonupdater.core.bundle.BundlePacker;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.EnvironmentVersion;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.markdown.AnnouncementDocument;
import dev.chiffonupdater.core.markdown.MarkdownAnnouncementParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PackVersion;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Generates the content-addressed dual-target release directory ({@code files/<sha256前16>/<原名>},
 * {@code mods/<slug>-<hash8>.pw.toml}, {@code index-client-<hash8>.toml}, {@code index-server-<hash8>.toml},
 * {@code pack.toml}, and {@code release.json}) per Plan B, FR-8.1, FR-8.2, FR-9.9, and §12.2.
 */
public final class ReleaseBuilder {
    private static final long ONE_MIB = 1024L * 1024L;

    public record BuildRequest(
            Path packDir,
            Path outDir,
            String baseUrl,
            String keyId,
            String versionOverride,
            String channel,
            String publishedOverride,
            Map<String, String> announcementTitles,
            Map<String, String> announcementBodies,
            JsonValue.JsonObject ffmpegJson,
            JsonValue.JsonArray optionalGroupsJson,
            OptionalLong explicitMaxFileBytes,
            long defaultMaxFileBytes,
            Path assumedInstanceRoot,
            boolean rehash,
            boolean cleanOutDir,
            boolean dryRun,
            JsonValue.JsonObject agreementJson,
            Path agreementBaseDir,
            EnvironmentSpec environmentOverrides,
            boolean skipDepCheck,
            JsonValue.JsonObject mcefRuntimeJson,
            BundlePackConfig bundlePackConfig
    ) {
        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash,
                boolean cleanOutDir,
                boolean dryRun,
                JsonValue.JsonObject agreementJson,
                Path agreementBaseDir,
                EnvironmentSpec environmentOverrides,
                boolean skipDepCheck,
                JsonValue.JsonObject mcefRuntimeJson
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, cleanOutDir, dryRun,
                    agreementJson, agreementBaseDir, environmentOverrides, skipDepCheck, mcefRuntimeJson,
                    BundlePackConfig.defaults()
            );
        }
        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash,
                boolean cleanOutDir,
                boolean dryRun,
                JsonValue.JsonObject agreementJson,
                Path agreementBaseDir,
                EnvironmentSpec environmentOverrides,
                boolean skipDepCheck
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, cleanOutDir, dryRun,
                    agreementJson, agreementBaseDir, environmentOverrides, skipDepCheck, null
            );
        }
        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash,
                boolean cleanOutDir,
                boolean dryRun,
                JsonValue.JsonObject agreementJson,
                Path agreementBaseDir,
                EnvironmentSpec environmentOverrides
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, cleanOutDir, dryRun,
                    agreementJson, agreementBaseDir, environmentOverrides, false
            );
        }
        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash,
                boolean cleanOutDir,
                boolean dryRun,
                JsonValue.JsonObject agreementJson,
                Path agreementBaseDir
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, cleanOutDir, dryRun,
                    agreementJson, agreementBaseDir, null
            );
        }
        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash,
                boolean cleanOutDir,
                boolean dryRun
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, cleanOutDir, dryRun,
                    null, null
            );
        }

        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash,
                boolean cleanOutDir
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, cleanOutDir, false,
                    null, null
            );
        }

        public BuildRequest(
                Path packDir,
                Path outDir,
                String baseUrl,
                String keyId,
                String versionOverride,
                String channel,
                String publishedOverride,
                Map<String, String> announcementTitles,
                Map<String, String> announcementBodies,
                JsonValue.JsonObject ffmpegJson,
                JsonValue.JsonArray optionalGroupsJson,
                OptionalLong explicitMaxFileBytes,
                long defaultMaxFileBytes,
                Path assumedInstanceRoot,
                boolean rehash
        ) {
            this(
                    packDir, outDir, baseUrl, keyId, versionOverride, channel, publishedOverride,
                    announcementTitles, announcementBodies, ffmpegJson, optionalGroupsJson,
                    explicitMaxFileBytes, defaultMaxFileBytes, assumedInstanceRoot, rehash, false, false
            );
        }
    }

    public record BuildResult(
            String version,
            String channel,
            String indexFileName,
            String indexSha256,
            String serverIndexFileName,
            String serverIndexSha256,
            int serverFileCount,
            String packSha256,
            String releaseSha256,
            int directFileCount,
            int metafileCount,
            int bothCount,
            int clientOnlyCount,
            int serverOnlyCount,
            int excludedCount,
            String largestFilePath,
            long largestFileBytes,
            OptionalLong writtenMaxFileBytes,
            Path releaseJsonPath,
            boolean dryRun,
            List<PackPreFlightChecker.CheckedEntry> entries,
            List<PackPreFlightChecker.ExcludedItem> excludedItems,
            Optional<EnvironmentSpec> writtenEnvironment
    ) {
        public BuildResult(
                String version,
                String channel,
                String indexFileName,
                String indexSha256,
                String serverIndexFileName,
                String serverIndexSha256,
                int serverFileCount,
                String packSha256,
                String releaseSha256,
                int directFileCount,
                int metafileCount,
                int bothCount,
                int clientOnlyCount,
                int serverOnlyCount,
                int excludedCount,
                String largestFilePath,
                long largestFileBytes,
                OptionalLong writtenMaxFileBytes,
                Path releaseJsonPath,
                boolean dryRun,
                List<PackPreFlightChecker.CheckedEntry> entries,
                List<PackPreFlightChecker.ExcludedItem> excludedItems
        ) {
            this(
                    version, channel, indexFileName, indexSha256, serverIndexFileName, serverIndexSha256,
                    serverFileCount, packSha256, releaseSha256, directFileCount, metafileCount,
                    bothCount, clientOnlyCount, serverOnlyCount, excludedCount, largestFilePath,
                    largestFileBytes, writtenMaxFileBytes, releaseJsonPath, dryRun, entries, excludedItems,
                    Optional.empty()
            );
        }
    }

    private final PackPreFlightChecker preFlightChecker;

    public ReleaseBuilder() {
        this(new PackPreFlightChecker());
    }

    public ReleaseBuilder(PackPreFlightChecker preFlightChecker) {
        this.preFlightChecker = Objects.requireNonNull(preFlightChecker, "preFlightChecker");
    }

    public BuildResult build(BuildRequest request, PrintStream out, PrintStream err) throws IOException {
        Objects.requireNonNull(request, "request");

        // Validate base URL upfront (HTTPS for remote, HTTP allowed only for loopback)
        URI baseUri;
        try {
            baseUri = CliUrlValidator.validateBaseUrl(request.baseUrl());
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid --base-url '" + request.baseUrl() + "': " + e.getMessage(), e);
        }

        // Run sensitive file leak guard + A15 pre-flight static checks + Plan B dual-target classification
        PackPreFlightChecker.PreFlightReport report = preFlightChecker.check(
                request.packDir(),
                request.assumedInstanceRoot(),
                request.rehash()
        );

        // Optional runtime environment constraints: pack.toml [versions] -> .chiffon-build.json -> CLI flags
        Optional<EnvironmentSpec> resolvedEnvironment = resolveEnvironmentSpec(
                report.packToml().versions(),
                report.buildRules().environmentOverride(),
                Optional.ofNullable(request.environmentOverrides())
        );

        // P3-9: Build-time NeoForge Mod dependency & incompatibility closure check (bypassable via --skip-dep-check)
        if (!request.skipDepCheck()) {
            ModDependencyChecker.checkAndEnforce(report, resolvedEnvironment, err);
        }

        String version = (request.versionOverride() != null && !request.versionOverride().isBlank())
                ? request.versionOverride()
                : report.packToml().packVersion();
        if (version == null || version.isBlank()) {
            throw CliException.failure("Release version missing: specify --version or set 'version' in pack.toml");
        }
        try {
            PackVersion.parse(version);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid release version '" + version + "': " + e.getMessage(), e);
        }

        String publishedRaw = (request.publishedOverride() != null && !request.publishedOverride().isBlank())
                ? request.publishedOverride()
                : OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        try {
            OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw CliException.failure("Invalid ISO-8601 timestamp for --published: " + publishedRaw, e);
        }

        // Validate bilingual announcement Markdown subset (warn if anything would be stripped/truncated)
        validateAnnouncementBodies(request.announcementBodies(), err);

        // Validate FFmpeg manifest structure if provided
        if (request.ffmpegJson() != null) {
            validateFfmpegJson(request.ffmpegJson());
        }

        // Validate optional groups (from CLI --optional-groups or .chiffon-build.json optional_groups)
        List<BuildRulesConfig.BuildOptionalGroupRule> activeOptionalGroupRules = List.of();
        JsonValue.JsonArray legacyOptionalGroupsJson = null;
        if (request.optionalGroupsJson() != null) {
            if (isStage11OptionalGroupsArray(request.optionalGroupsJson())) {
                activeOptionalGroupRules = BuildRulesConfig.parseOptionalGroups(request.optionalGroupsJson(), "--optional-groups");
            } else {
                validateOptionalGroupsJson(request.optionalGroupsJson());
                legacyOptionalGroupsJson = request.optionalGroupsJson();
            }
        } else if (!report.buildRules().optionalGroups().isEmpty()) {
            activeOptionalGroupRules = report.buildRules().optionalGroups();
        }
        // P2-02: Explicitly reject any CLI optional_groups rule targeting saves/ before manifest generation
        for (BuildRulesConfig.BuildOptionalGroupRule rule : activeOptionalGroupRules) {
            for (String p : rule.paths()) {
                String lower = p == null ? "" : p.trim().replace('\\', '/').toLowerCase(Locale.ROOT);
                while (lower.startsWith("./")) {
                    lower = lower.substring(2);
                }
                if (lower.equals("saves") || lower.startsWith("saves/")) {
                    throw CliException.failure("CLI optional_groups['" + rule.id() + "'] cannot target 'saves/' pattern '" + p
                            + "': client saves require the dedicated SAVES zip_dir channel in Chiffon Workbench");
                }
            }
        }

        // Resolve & validate MCEF runtime manifest block (CLI --mcef-runtime overrides .chiffon-build.json mcef_runtime)
        Set<String> validOptionalGroupIds = collectOptionalGroupIds(activeOptionalGroupRules, legacyOptionalGroupsJson);
        Map<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> activeMcefRuntime;
        if (request.mcefRuntimeJson() != null) {
            activeMcefRuntime = BuildRulesConfig.parseMcefRuntime(
                    request.mcefRuntimeJson(),
                    validOptionalGroupIds,
                    "--mcef-runtime"
            );
        } else {
            activeMcefRuntime = report.buildRules().mcefRuntime();
            for (Map.Entry<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> mEntry : activeMcefRuntime.entrySet()) {
                if (mEntry.getValue().group().isPresent()
                        && !validOptionalGroupIds.contains(mEntry.getValue().group().get())) {
                    throw CliException.failure("'mcef_runtime." + mEntry.getKey() + ".group' references unknown optional_groups[].id '"
                            + mEntry.getValue().group().get() + "'");
                }
            }
        }
        if (!activeMcefRuntime.isEmpty()) {
            validateMcefAllowedHosts(request.packDir().toAbsolutePath().normalize(), activeMcefRuntime);
            activeOptionalGroupRules = enforceRestartForMcefGroups(activeOptionalGroupRules, activeMcefRuntime);
        }
        JsonValue.JsonObject mcefRuntimeOutputJson = activeMcefRuntime.isEmpty()
                ? null
                : BuildRulesConfig.serializeMcefRuntime(activeMcefRuntime);

        // FR-9.9: Largest single file size check & max_file_bytes calculation
        long maxObserved = report.largestFileBytes();
        String largestPath = report.largestFilePath();
        for (Map.Entry<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> mEntry : activeMcefRuntime.entrySet()) {
            if (mEntry.getValue().archiveBytes().isPresent()
                    && mEntry.getValue().archiveBytes().getAsLong() > maxObserved) {
                maxObserved = mEntry.getValue().archiveBytes().getAsLong();
                largestPath = "mcef_runtime." + mEntry.getKey();
            }
        }
        OptionalLong writtenMaxFileBytes = resolveMaxFileBytes(
                largestPath,
                maxObserved,
                request.defaultMaxFileBytes(),
                request.explicitMaxFileBytes(),
                out
        );

        // Build dual index entry lists in memory first (shared /files/ pool, zero disk writes during --dry-run)
        List<TomlWriter.IndexEntryData> clientEntries = new ArrayList<>();
        List<TomlWriter.IndexEntryData> serverEntries = new ArrayList<>();
        Set<String> uniqueWrittenRelPaths = new HashSet<>();
        int directCount = 0;
        int metaCount = 0;

        Path outDir = request.outDir() != null ? request.outDir().toAbsolutePath().normalize() : null;
        if (!request.dryRun()) {
            if (outDir == null) {
                throw CliException.usage("Missing required option: --out-dir");
            }
            Path normalizedPackDir = request.packDir().toAbsolutePath().normalize();
            if (request.cleanOutDir() && Files.exists(outDir)) {
                if (outDir.getParent() == null
                        || outDir.equals(normalizedPackDir)
                        || normalizedPackDir.startsWith(outDir)) {
                    throw CliException.failure("Refusing to --clean unsafe output directory: " + outDir);
                }
                AtomicFileOps.deleteRecursivelyQuietly(outDir);
            } else if (Files.isDirectory(outDir)) {
                try (var stream = Files.list(outDir)) {
                    if (stream.findAny().isPresent() && err != null) {
                        err.println("[WARN] Output directory already contains existing files: " + outDir
                                + " (pass --clean to remove stale files before building).");
                    }
                }
            }
            Files.createDirectories(outDir);
        }

        Map<String, Integer> optionalGroupFileCounts = new LinkedHashMap<>();
        Map<String, Long> optionalGroupTotalBytes = new LinkedHashMap<>();
        Map<String, Boolean> optionalGroupHasUnknownSize = new LinkedHashMap<>();
        Map<String, BuildRulesConfig.BuildOptionalGroupRule> optionalRulesById = new LinkedHashMap<>();
        for (BuildRulesConfig.BuildOptionalGroupRule rule : activeOptionalGroupRules) {
            optionalGroupFileCounts.put(rule.id(), 0);
            optionalGroupTotalBytes.put(rule.id(), 0L);
            optionalGroupHasUnknownSize.put(rule.id(), Boolean.FALSE);
            optionalRulesById.put(rule.id(), rule);
        }
        List<dev.chiffonupdater.core.manifest.OptionalItemSpec> builtOptionalItems = new ArrayList<>();
        List<BundlePacker.PackInput> clientBundleInputs = new ArrayList<>();
        List<BundlePacker.PackInput> serverBundleInputs = new ArrayList<>();

        for (PackPreFlightChecker.CheckedEntry checked : report.entries()) {
            IndexFileEntry src = checked.indexEntry();
            if (src.metafile()) {
                String versionedMetaRel = PackPreFlightChecker.versionedMetafilePath(src.file(), checked.sha256());
                if (!request.dryRun() && uniqueWrittenRelPaths.add(versionedMetaRel)) {
                    copyAtomically(checked.sourceDiskPath(), outDir.resolve(versionedMetaRel));
                }
                String matchedOptionalGroup = null;
                if (checked.classification().includeInClient()) {
                    String clientGroup = BuildRulesConfig.matchOptionalGroup(
                            checked.clientTargetPath(),
                            activeOptionalGroupRules
                    ).orElse(null);
                    matchedOptionalGroup = clientGroup;
                    long metaDownloadSize = checked.pwMeta() != null ? checked.pwMeta().downloadSize() : -1L;
                    String optionalItemId = null;
                    if (clientGroup != null) {
                        optionalGroupFileCounts.merge(clientGroup, 1, Integer::sum);
                        if (metaDownloadSize >= 0L) {
                            optionalGroupTotalBytes.merge(clientGroup, metaDownloadSize, Long::sum);
                        } else {
                            optionalGroupHasUnknownSize.put(clientGroup, Boolean.TRUE);
                        }
                        BuildRulesConfig.BuildOptionalGroupRule rule = optionalRulesById.get(clientGroup);
                        optionalItemId = buildStableCliOptionalItemId(clientGroup, checked.clientTargetPath());
                        builtOptionalItems.add(buildCliOptionalItem(
                                optionalItemId,
                                checked.clientTargetPath(),
                                checked.pwMeta() != null ? checked.pwMeta().name() : null,
                                metaDownloadSize,
                                checked.pwMeta() != null && checked.pwMeta().hashFormat() == dev.chiffonupdater.core.crypto.HashAlgorithm.SHA256
                                        ? checked.pwMeta().hash() : null,
                                checked.pwMeta() != null && checked.pwMeta().hashFormat() == dev.chiffonupdater.core.crypto.HashAlgorithm.SHA512
                                        ? checked.pwMeta().hash() : null,
                                rule
                        ));
                    }
                    clientEntries.add(new TomlWriter.IndexEntryData(
                            versionedMetaRel,
                            src.alias(),
                            checked.sha256(),
                            true,
                            src.preserve(),
                            src.extract(),
                            src.extractDir(),
                            metaDownloadSize,
                            clientGroup,
                            optionalItemId
                    ));
                }
                // Hard isolation guardrail: optional entries MUST NEVER enter index-server-*.toml
                if (checked.classification().includeInServer() && matchedOptionalGroup == null) {
                    serverEntries.add(new TomlWriter.IndexEntryData(
                            versionedMetaRel,
                            src.alias(),
                            checked.sha256(),
                            true,
                            src.preserve(),
                            src.extract(),
                            src.extractDir()
                    ));
                }
                metaCount++;
            } else {
                String contentAddressedRel = PackPreFlightChecker.contentAddressedPath(src.file(), checked.sha256());
                if (!request.dryRun() && uniqueWrittenRelPaths.add(contentAddressedRel)) {
                    copyAtomically(checked.sourceDiskPath(), outDir.resolve(contentAddressedRel));
                }
                String matchedOptionalGroup = null;
                if (checked.classification().includeInClient()) {
                    String clientGroup = BuildRulesConfig.matchOptionalGroup(
                            checked.clientTargetPath(),
                            activeOptionalGroupRules
                    ).orElse(null);
                    matchedOptionalGroup = clientGroup;
                    String optionalItemId = null;
                    if (clientGroup != null) {
                        optionalGroupFileCounts.merge(clientGroup, 1, Integer::sum);
                        optionalGroupTotalBytes.merge(clientGroup, checked.byteSize(), Long::sum);
                        BuildRulesConfig.BuildOptionalGroupRule rule = optionalRulesById.get(clientGroup);
                        optionalItemId = buildStableCliOptionalItemId(clientGroup, checked.clientTargetPath());
                        builtOptionalItems.add(buildCliOptionalItem(
                                optionalItemId,
                                checked.clientTargetPath(),
                                null,
                                checked.byteSize(),
                                checked.sha256(),
                                null,
                                rule
                        ));
                    }
                    boolean clientPreserve = src.preserve() || report.buildRules().isPreserved(checked.clientTargetPath());
                    clientEntries.add(new TomlWriter.IndexEntryData(
                            contentAddressedRel,
                            checked.clientTargetPath(),
                            checked.sha256(),
                            false,
                            clientPreserve,
                            src.extract(),
                            src.extractDir(),
                            checked.byteSize(),
                            clientGroup,
                            optionalItemId
                    ));
                    if (!src.extract()) {
                        clientBundleInputs.add(new BundlePacker.PackInput(
                                checked.clientTargetPath(),
                                checked.sourceDiskPath(),
                                checked.sha256(),
                                checked.byteSize(),
                                clientGroup,
                                optionalItemId
                        ));
                    }
                }
                // Hard isolation guardrail: optional entries MUST NEVER enter index-server-*.toml
                if (checked.classification().includeInServer() && matchedOptionalGroup == null) {
                    boolean serverPreserve = src.preserve() || report.buildRules().isPreserved(checked.serverTargetPath());
                    serverEntries.add(new TomlWriter.IndexEntryData(
                            contentAddressedRel,
                            checked.serverTargetPath(),
                            checked.sha256(),
                            false,
                            serverPreserve,
                            src.extract(),
                            src.extractDir(),
                            checked.byteSize()
                    ));
                    if (!src.extract()) {
                        serverBundleInputs.add(new BundlePacker.PackInput(
                                checked.serverTargetPath(),
                                checked.sourceDiskPath(),
                                checked.sha256(),
                                checked.byteSize(),
                                null,
                                null
                        ));
                    }
                }
                directCount++;
            }
        }

        List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> builtOptionalCategories =
                summarizeCategoriesForCliItems(builtOptionalItems);
        JsonValue.JsonArray optionalCategoriesJson = builtOptionalCategories.isEmpty()
                ? null
                : dev.chiffonupdater.core.manifest.ReleaseManifestWriter.optionalCategoriesToJson(builtOptionalCategories);
        JsonValue.JsonArray optionalItemsJson = builtOptionalItems.isEmpty()
                ? null
                : dev.chiffonupdater.core.manifest.ReleaseManifestWriter.optionalItemsToJson(builtOptionalItems);

        JsonValue.JsonArray effectiveOptionalGroupsJson = !activeOptionalGroupRules.isEmpty()
                ? serializeOptionalGroupsMetadata(
                        activeOptionalGroupRules,
                        optionalGroupFileCounts,
                        optionalGroupTotalBytes,
                        optionalGroupHasUnknownSize
                )
                : legacyOptionalGroupsJson;

        // Deterministic ordering of [[files]] entries by target alias / file path
        Comparator<TomlWriter.IndexEntryData> entryOrder = Comparator.comparing(e -> e.alias() != null ? e.alias() : e.file());
        clientEntries.sort(entryOrder);
        serverEntries.sort(entryOrder);

        // Build versioned index-client-<hash8>.toml and index-server-<hash8>.toml
        byte[] clientIndexBytes = TomlWriter.writeIndexToml(clientEntries);
        String clientIndexSha256 = HashUtil.sha256Hex(clientIndexBytes);
        String clientIndexFileName = "index-client-" + clientIndexSha256.substring(0, 8) + ".toml";

        byte[] serverIndexBytes = TomlWriter.writeIndexToml(serverEntries);
        String serverIndexSha256 = HashUtil.sha256Hex(serverIndexBytes);
        String serverIndexFileName = "index-server-" + serverIndexSha256.substring(0, 8) + ".toml";

        // Build updated pack.toml pointing to index-client-<hash8>.toml (100% backward compatible for clients)
        byte[] packTomlBytes = TomlWriter.writePackToml(
                report.packToml().packName(),
                version,
                report.packToml().packFormat(),
                clientIndexFileName,
                clientIndexSha256,
                report.packToml().versions()
        );
        String packSha256 = HashUtil.sha256Hex(packTomlBytes);

        // Optional pre-download Terms of Use & Privacy Policy (--agreement)
        PreparedAgreement preparedAgreement = prepareAgreement(request.agreementJson(), request.agreementBaseDir(), request.packDir());

        // Generic sharded small-file bundles (strictly isolated between client and server)
        BundlePackConfig effBundleConfig = request.bundlePackConfig() != null
                ? request.bundlePackConfig()
                : BundlePackConfig.defaults();
        dev.chiffonupdater.core.security.PathSafetyPolicy bundlePathPolicy =
                new dev.chiffonupdater.core.security.PathSafetyPolicy();
        Path bundleOutDir = request.dryRun() ? null : outDir;
        List<BundleSpec> clientBundles = BundlePacker.pack(
                clientBundleInputs, bundleOutDir, baseUri, effBundleConfig, bundlePathPolicy
        );
        List<BundleSpec> serverBundles = BundlePacker.pack(
                serverBundleInputs, bundleOutDir, baseUri, effBundleConfig, bundlePathPolicy
        );
        JsonValue.JsonArray clientBundlesJson = clientBundles.isEmpty()
                ? null : dev.chiffonupdater.core.manifest.ReleaseManifestWriter.bundlesToJson(clientBundles);
        JsonValue.JsonArray serverBundlesJson = serverBundles.isEmpty()
                ? null : dev.chiffonupdater.core.manifest.ReleaseManifestWriter.bundlesToJson(serverBundles);

        // Build release.json (§12.2 + optional server_index + optional agreement + optional environment + optional bundles)
        URI packUrl = PackUrlEncoder.resolveRelative(baseUri, "pack.toml");
        URI serverIndexUrl = PackUrlEncoder.resolveRelative(baseUri, serverIndexFileName);
        JsonValue.JsonObject releaseObj = buildReleaseJsonObject(
                version,
                request.channel(),
                publishedRaw,
                request.keyId(),
                packUrl.toASCIIString(),
                packSha256,
                serverIndexUrl.toASCIIString(),
                serverIndexSha256,
                serverEntries.size(),
                request.announcementTitles(),
                request.announcementBodies(),
                request.ffmpegJson(),
                writtenMaxFileBytes,
                effectiveOptionalGroupsJson,
                preparedAgreement != null ? preparedAgreement.manifestJson() : null,
                resolvedEnvironment.map(EnvironmentSpec::toJsonObject).orElse(null),
                mcefRuntimeOutputJson,
                optionalCategoriesJson,
                optionalItemsJson,
                clientBundlesJson,
                serverBundlesJson
        );

        byte[] releaseJsonBytes = JsonWriter.writePrettyBytes(releaseObj);
        String releaseSha256 = HashUtil.sha256Hex(releaseJsonBytes);
        Path releaseJsonPath = outDir != null ? outDir.resolve("release.json") : null;

        if (!request.dryRun()) {
            if (preparedAgreement != null) {
                Path agDest = outDir.resolve(preparedAgreement.outputRelativePath()).normalize();
                if (!agDest.startsWith(outDir)) {
                    throw CliException.failure("Agreement output path escaped output directory: " + preparedAgreement.outputRelativePath());
                }
                Files.createDirectories(agDest.getParent());
                AtomicFileOps.writeAtomically(agDest, preparedAgreement.contentBytes());
            }
            AtomicFileOps.writeAtomically(outDir.resolve(clientIndexFileName), clientIndexBytes);
            AtomicFileOps.writeAtomically(outDir.resolve(serverIndexFileName), serverIndexBytes);
            AtomicFileOps.writeAtomically(outDir.resolve("pack.toml"), packTomlBytes);
            AtomicFileOps.writeAtomically(releaseJsonPath, releaseJsonBytes);

            // Remove any stale release.json.sig so an invalidated signature is never left alongside a rebuilt release.json
            Path staleSigPath = outDir.resolve("release.json.sig");
            if (Files.deleteIfExists(staleSigPath) && out != null) {
                out.println("[INFO] Removed stale release.json.sig; run 'chiffon-updater-tools sign' to re-sign release.json.");
            }
        }

        return new BuildResult(
                version,
                request.channel(),
                clientIndexFileName,
                clientIndexSha256,
                serverIndexFileName,
                serverIndexSha256,
                serverEntries.size(),
                packSha256,
                releaseSha256,
                directCount,
                metaCount,
                report.bothCount(),
                report.clientOnlyCount(),
                report.serverOnlyCount(),
                report.excludedCount(),
                report.largestFilePath(),
                maxObserved,
                writtenMaxFileBytes,
                releaseJsonPath,
                request.dryRun(),
                report.entries(),
                report.excludedItems(),
                resolvedEnvironment
        );
    }

    private static OptionalLong resolveMaxFileBytes(
            String largestFilePath,
            long maxObservedBytes,
            long defaultLimitBytes,
            OptionalLong explicitMaxFileBytes,
            PrintStream out
    ) {
        if (explicitMaxFileBytes.isPresent()) {
            long explicit = explicitMaxFileBytes.getAsLong();
            if (explicit < maxObservedBytes) {
                throw CliException.failure(
                        "Explicit --max-file-bytes (" + explicit + ") is smaller than largest file '"
                                + largestFilePath + "' (" + maxObservedBytes + " bytes)"
                );
            }
            if (maxObservedBytes > defaultLimitBytes && out != null) {
                out.println("[WARN] Largest file '" + largestFilePath + "' (" + maxObservedBytes
                        + " bytes) exceeds default limit (" + defaultLimitBytes
                        + " bytes). Using explicit max_file_bytes=" + explicit + " in release.json.");
            }
            return explicitMaxFileBytes;
        }

        if (maxObservedBytes > defaultLimitBytes) {
            long recommended = alignUpToMiB(maxObservedBytes);
            if (out != null) {
                out.println("[WARN] Largest file '" + largestFilePath + "' (" + maxObservedBytes
                        + " bytes) exceeds default single-file limit (" + defaultLimitBytes
                        + " bytes). Writing max_file_bytes=" + recommended + " to release.json (FR-9.9).");
            }
            return OptionalLong.of(recommended);
        }

        return OptionalLong.empty();
    }

    private static long alignUpToMiB(long bytes) {
        long remainder = bytes % ONE_MIB;
        if (remainder == 0L) {
            return bytes;
        }
        return bytes + (ONE_MIB - remainder);
    }

    private static void validateAnnouncementBodies(Map<String, String> bodies, PrintStream err) {
        if (bodies == null || bodies.isEmpty() || err == null) {
            return;
        }
        for (Map.Entry<String, String> entry : bodies.entrySet()) {
            AnnouncementDocument doc = MarkdownAnnouncementParser.parse(entry.getValue());
            if (doc.truncated()) {
                err.println("[WARN] announcement.body." + entry.getKey() + " exceeds 8 KB ("
                        + doc.originalUtf8Bytes() + " bytes) and will be truncated by clients (FR-4.4).");
            }
            if (doc.sanitizationStats().hadForbiddenContent()) {
                err.println("[WARN] announcement.body." + entry.getKey()
                        + " contains disallowed Markdown constructs ("
                        + "images=" + doc.sanitizationStats().strippedImages()
                        + ", links=" + doc.sanitizationStats().strippedLinks()
                        + ", html=" + doc.sanitizationStats().strippedHtmlTags()
                        + "); clients enforce plain-text Markdown subset only (FR-4.2).");
            }
        }
    }

    private static void validateFfmpegJson(JsonValue.JsonObject ffmpegObj) {
        for (Map.Entry<String, JsonValue> entry : ffmpegObj.members().entrySet()) {
            String platform = entry.getKey();
            String prefix = "ffmpeg." + platform;
            if (!(entry.getValue() instanceof JsonValue.JsonObject spec)) {
                throw CliException.failure("'" + prefix + "' must be a JSON object");
            }
            requireNonBlankString(spec, "version", prefix + ".version");
            String url = requireNonBlankString(spec, "url", prefix + ".url");
            try {
                CliUrlValidator.validateBaseUrl(url);
            } catch (SecurityPolicyException e) {
                throw CliException.failure("Invalid URL in '" + prefix + ".url': " + e.getMessage(), e);
            }
            String archiveSha = requireNonBlankString(spec, "archive_sha256", prefix + ".archive_sha256");
            if (!HashUtil.isValidSha256Hex(archiveSha)) {
                throw CliException.failure("'" + prefix + ".archive_sha256' must be a 64-character SHA-256 hex digest");
            }
            String binaryPath = requireNonBlankString(spec, "binary_path_in_archive", prefix + ".binary_path_in_archive");
            if (binaryPath.startsWith("/") || binaryPath.startsWith("\\") || binaryPath.contains("..") || binaryPath.contains("\\")) {
                throw CliException.failure("Unsafe '" + prefix + ".binary_path_in_archive': " + binaryPath);
            }
            String binarySha = requireNonBlankString(spec, "binary_sha256", prefix + ".binary_sha256");
            if (!HashUtil.isValidSha256Hex(binarySha)) {
                throw CliException.failure("'" + prefix + ".binary_sha256' must be a 64-character SHA-256 hex digest");
            }
        }
    }

    private static boolean isStage11OptionalGroupsArray(JsonValue.JsonArray arr) {
        for (int i = 0; i < arr.size(); i++) {
            if (arr.get(i) instanceof JsonValue.JsonObject obj) {
                if (obj.get("paths") != null || obj.get("name") != null) {
                    return true;
                }
            }
        }
        return false;
    }

    private static JsonValue.JsonArray serializeOptionalGroupsMetadata(
            List<BuildRulesConfig.BuildOptionalGroupRule> rules,
            Map<String, Integer> fileCounts,
            Map<String, Long> totalBytes,
            Map<String, Boolean> hasUnknownSize
    ) {
        List<JsonValue> arr = new ArrayList<>(rules.size());
        for (BuildRulesConfig.BuildOptionalGroupRule rule : rules) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("id", new JsonValue.JsonString(rule.id()));
            obj.put("name", toStringObject(rule.name()));
            if (!rule.description().isEmpty()) {
                obj.put("description", toStringObject(rule.description()));
            }
            obj.put("default_enabled", new JsonValue.JsonBoolean(rule.defaultEnabled()));
            obj.put("file_count", JsonValue.JsonNumber.of(fileCounts.getOrDefault(rule.id(), 0)));
            long resolvedTotalBytes = Boolean.TRUE.equals(hasUnknownSize.get(rule.id()))
                    ? -1L
                    : totalBytes.getOrDefault(rule.id(), 0L);
            obj.put("total_bytes", JsonValue.JsonNumber.of(resolvedTotalBytes));
            obj.put("apply_mode", new JsonValue.JsonString(rule.applyMode().jsonValue()));
            if (!rule.requires().isEmpty()) {
                List<JsonValue> reqArr = new ArrayList<>(rule.requires().size());
                for (String r : rule.requires()) {
                    reqArr.add(new JsonValue.JsonString(r));
                }
                obj.put("requires", new JsonValue.JsonArray(reqArr));
            }
            if (!rule.conflicts().isEmpty()) {
                List<JsonValue> confArr = new ArrayList<>(rule.conflicts().size());
                for (String c : rule.conflicts()) {
                    confArr.add(new JsonValue.JsonString(c));
                }
                obj.put("conflicts", new JsonValue.JsonArray(confArr));
            }
            arr.add(new JsonValue.JsonObject(obj));
        }
        return new JsonValue.JsonArray(arr);
    }

    private static void validateOptionalGroupsJson(JsonValue.JsonArray arr) {
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "optional_groups[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw CliException.failure("'" + prefix + "' must be a JSON object");
            }
            requireNonBlankString(obj, "id", prefix + ".id");
            requireNonBlankString(obj, "label", prefix + ".label");
            if (!(obj.get("path_prefixes") instanceof JsonValue.JsonArray prefixes) || prefixes.isEmpty()) {
                throw CliException.failure("'" + prefix + ".path_prefixes' must be a non-empty array of strings");
            }
            JsonValue modeVal = obj.get("apply_mode");
            if (modeVal != null && !(modeVal instanceof JsonValue.JsonNull)) {
                if (!(modeVal instanceof JsonValue.JsonString modeStr)) {
                    throw CliException.failure("'" + prefix + ".apply_mode' must be a string (restart | reload_resources | immediate)");
                }
                try {
                    dev.chiffonupdater.core.manifest.ApplyMode.parse(modeStr.value());
                } catch (IllegalArgumentException e) {
                    throw CliException.failure("'" + prefix + ".apply_mode': " + e.getMessage(), e);
                }
            }
        }
    }

    private record PreparedAgreement(String outputRelativePath, byte[] contentBytes, JsonValue.JsonObject manifestJson) {
    }

    private static PreparedAgreement prepareAgreement(
            JsonValue.JsonObject agObj,
            Path agreementBaseDir,
            Path packDir
    ) throws IOException {
        if (agObj == null) {
            return null;
        }
        String version = requireNonBlankString(agObj, "version", "agreement.version");
        JsonValue titleVal = agObj.get("title");
        Map<String, String> titles = new LinkedHashMap<>();
        if (titleVal instanceof JsonValue.JsonObject titleObj) {
            for (Map.Entry<String, JsonValue> e : titleObj.members().entrySet()) {
                if (!(e.getValue() instanceof JsonValue.JsonString s)) {
                    throw CliException.failure("'agreement.title." + e.getKey() + "' must be a string");
                }
                titles.put(e.getKey(), s.value());
            }
        } else if (titleVal != null && !(titleVal instanceof JsonValue.JsonNull)) {
            throw CliException.failure("'agreement.title' must be a localized JSON object");
        }

        String rawContentFile = requireNonBlankString(agObj, "content_file", "agreement.content_file");
        Path contentPath = null;
        if (agreementBaseDir != null) {
            Path candidate = agreementBaseDir.resolve(rawContentFile).normalize();
            if (Files.isRegularFile(candidate)) {
                contentPath = candidate;
            }
        }
        if (contentPath == null && packDir != null) {
            Path candidate = packDir.toAbsolutePath().normalize().resolve(rawContentFile).normalize();
            if (Files.isRegularFile(candidate)) {
                contentPath = candidate;
            }
        }
        if (contentPath == null) {
            Path direct = Path.of(rawContentFile).toAbsolutePath().normalize();
            if (Files.isRegularFile(direct)) {
                contentPath = direct;
            }
        }
        if (contentPath == null || Files.isSymbolicLink(contentPath)) {
            throw CliException.failure("Agreement content_file not found or is a symlink: " + rawContentFile);
        }
        byte[] contentBytes = Files.readAllBytes(contentPath);
        if (contentBytes.length == 0) {
            throw CliException.failure("Agreement content_file must not be empty: " + contentPath);
        }
        if (contentBytes.length > 256 * 1024) {
            throw CliException.failure("Agreement content_file exceeds 256 KB limit: " + contentPath);
        }
        String sha256 = HashUtil.sha256Hex(contentBytes);
        String outRel = "agreements/agreement-" + sha256.substring(0, 8) + ".md";

        List<JsonValue> normalizedLinks = new ArrayList<>();
        JsonValue linksVal = agObj.get("external_links");
        if (linksVal != null && !(linksVal instanceof JsonValue.JsonNull)) {
            if (!(linksVal instanceof JsonValue.JsonArray arr)) {
                throw CliException.failure("'agreement.external_links' must be an array");
            }
            for (int i = 0; i < arr.size(); i++) {
                String pfx = "agreement.external_links[" + i + "]";
                if (!(arr.get(i) instanceof JsonValue.JsonObject lo)) {
                    throw CliException.failure("'" + pfx + "' must be an object");
                }
                String url = requireNonBlankString(lo, "url", pfx + ".url");
                try {
                    dev.chiffonupdater.core.security.HostPolicy.validateHttpsUrl(url);
                } catch (SecurityPolicyException e) {
                    throw CliException.failure("Invalid HTTPS URL in '" + pfx + ".url': " + e.getMessage(), e);
                }
                Map<String, JsonValue> linkOut = new LinkedHashMap<>();
                JsonValue lbl = lo.get("label");
                if (lbl instanceof JsonValue.JsonObject lblObj) {
                    linkOut.put("label", lblObj);
                } else if (lbl instanceof JsonValue.JsonString lblStr) {
                    linkOut.put("label", lblStr);
                } else {
                    throw CliException.failure("'" + pfx + ".label' must be a string or localized object");
                }
                linkOut.put("url", new JsonValue.JsonString(url));
                normalizedLinks.add(new JsonValue.JsonObject(linkOut));
            }
        }

        Map<String, JsonValue> manifestObj = new LinkedHashMap<>();
        manifestObj.put("version", new JsonValue.JsonString(version));
        manifestObj.put("title", toStringObject(titles));
        manifestObj.put("content_file", new JsonValue.JsonString(outRel));
        manifestObj.put("sha256", new JsonValue.JsonString(sha256));
        if (!normalizedLinks.isEmpty()) {
            manifestObj.put("external_links", new JsonValue.JsonArray(normalizedLinks));
        }
        return new PreparedAgreement(outRel, contentBytes, new JsonValue.JsonObject(manifestObj));
    }

    private static JsonValue.JsonObject buildReleaseJsonObject(
            String version,
            String channel,
            String publishedRaw,
            String keyId,
            String packUrl,
            String packSha256,
            String serverIndexUrl,
            String serverIndexSha256,
            int serverFileCount,
            Map<String, String> titles,
            Map<String, String> bodies,
            JsonValue.JsonObject ffmpegJson,
            OptionalLong maxFileBytes,
            JsonValue.JsonArray optionalGroupsJson,
            JsonValue.JsonObject agreementManifestJson,
            JsonValue.JsonObject environmentJson,
            JsonValue.JsonObject mcefRuntimeJson,
            JsonValue.JsonArray optionalCategoriesJson,
            JsonValue.JsonArray optionalItemsJson,
            JsonValue.JsonArray bundlesJson,
            JsonValue.JsonArray serverBundlesJson
    ) {
        return dev.chiffonupdater.core.manifest.ReleaseManifestWriter.buildReleaseJsonObject(
                version,
                channel,
                publishedRaw,
                keyId,
                packUrl,
                packSha256,
                serverIndexUrl,
                serverIndexSha256,
                serverFileCount,
                titles,
                bodies,
                ffmpegJson,
                maxFileBytes,
                optionalGroupsJson,
                agreementManifestJson,
                environmentJson,
                mcefRuntimeJson,
                null,
                optionalCategoriesJson,
                optionalItemsJson,
                bundlesJson,
                serverBundlesJson
        );
    }

    private static String buildStableCliOptionalItemId(String groupId, String targetRelPath) {
        String digest = HashUtil.sha256Hex((groupId + "|" + targetRelPath.toLowerCase(Locale.ROOT)).getBytes(StandardCharsets.UTF_8));
        return "opt-" + digest.substring(0, 12);
    }

    private static dev.chiffonupdater.core.manifest.OptionalItemSpec buildCliOptionalItem(
            String id,
            String targetRelPath,
            String displayName,
            long sizeBytes,
            String sha256,
            String sha512,
            BuildRulesConfig.BuildOptionalGroupRule rule
    ) {
        dev.chiffonupdater.core.manifest.OptionalCategory cat =
                dev.chiffonupdater.core.manifest.OptionalCategory.inferFromTargetPath(targetRelPath);
        if (cat == dev.chiffonupdater.core.manifest.OptionalCategory.SAVES
                || targetRelPath.toLowerCase(Locale.ROOT).startsWith("saves/")) {
            throw CliException.failure("CLI optional_groups cannot package 'saves/' entries ('" + targetRelPath
                    + "'): client saves require the dedicated SAVES zip_dir channel in Chiffon Workbench");
        }
        int slash = targetRelPath.lastIndexOf('/');
        String filename = slash >= 0 ? targetRelPath.substring(slash + 1) : targetRelPath;
        String name = (displayName != null && !displayName.isBlank()) ? displayName.trim() : filename;
        return new dev.chiffonupdater.core.manifest.OptionalItemSpec(
                id,
                cat,
                name,
                filename,
                targetRelPath,
                sizeBytes,
                sha256,
                sha512,
                rule != null && rule.defaultEnabled(),
                rule != null ? rule.applyMode() : cat.defaultApplyMode(),
                dev.chiffonupdater.core.manifest.OptionalArchiveFormat.RAW,
                rule != null ? rule.id() : null,
                null,
                null,
                rule != null ? rule.requires() : List.of(),
                rule != null ? rule.conflicts() : List.of()
        );
    }

    private static List<dev.chiffonupdater.core.manifest.OptionalCategorySpec> summarizeCategoriesForCliItems(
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

    private static Set<String> collectOptionalGroupIds(
            List<BuildRulesConfig.BuildOptionalGroupRule> rules,
            JsonValue.JsonArray legacyGroups
    ) {
        Set<String> ids = new java.util.LinkedHashSet<>();
        for (BuildRulesConfig.BuildOptionalGroupRule r : rules) {
            ids.add(r.id());
        }
        if (legacyGroups != null) {
            for (int i = 0; i < legacyGroups.size(); i++) {
                if (legacyGroups.get(i) instanceof JsonValue.JsonObject obj
                        && obj.get("id") instanceof JsonValue.JsonString s
                        && !s.value().isBlank()) {
                    ids.add(s.value().trim());
                }
            }
        }
        return ids;
    }

    private static List<BuildRulesConfig.BuildOptionalGroupRule> enforceRestartForMcefGroups(
            List<BuildRulesConfig.BuildOptionalGroupRule> rules,
            Map<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> mcefRuntime
    ) {
        if (rules.isEmpty() || mcefRuntime.isEmpty()) {
            return rules;
        }
        Set<String> mcefGroupIds = new java.util.LinkedHashSet<>();
        for (dev.chiffonupdater.core.manifest.McefRuntimeArtifact art : mcefRuntime.values()) {
            art.group().ifPresent(mcefGroupIds::add);
        }
        if (mcefGroupIds.isEmpty()) {
            return rules;
        }
        List<BuildRulesConfig.BuildOptionalGroupRule> updated = new ArrayList<>(rules.size());
        for (BuildRulesConfig.BuildOptionalGroupRule r : rules) {
            if (mcefGroupIds.contains(r.id()) && r.applyMode() != dev.chiffonupdater.core.manifest.ApplyMode.RESTART) {
                updated.add(new BuildRulesConfig.BuildOptionalGroupRule(
                        r.id(),
                        r.name(),
                        r.description(),
                        r.defaultEnabled(),
                        r.paths(),
                        r.matchers(),
                        dev.chiffonupdater.core.manifest.ApplyMode.RESTART,
                        r.requires(),
                        r.conflicts()
                ));
            } else {
                updated.add(r);
            }
        }
        return updated;
    }

    private static void validateMcefAllowedHosts(
            Path packDir,
            Map<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> mcefRuntime
    ) {
        dev.chiffonupdater.core.security.HostPolicy hostPolicy = PackPreFlightChecker.tryLoadPackAllowedHostsPolicy(packDir);
        if (hostPolicy == null) {
            return;
        }
        for (Map.Entry<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> entry : mcefRuntime.entrySet()) {
            String pfx = "mcef_runtime." + entry.getKey();
            try {
                hostPolicy.validateAllowedUrl(entry.getValue().url().toASCIIString());
            } catch (SecurityPolicyException e) {
                throw CliException.failure("'" + pfx + ".url' not allowed by config/chiffon-updater.json allowed_hosts: "
                        + e.getMessage(), e);
            }
            if (entry.getValue().fallbackMirror().isPresent()) {
                try {
                    hostPolicy.validateAllowedUrl(entry.getValue().fallbackMirror().get().toASCIIString());
                } catch (SecurityPolicyException e) {
                    throw CliException.failure("'" + pfx + ".fallback_mirror' not allowed by config/chiffon-updater.json allowed_hosts: "
                            + e.getMessage(), e);
                }
            }
        }
    }

    private static Optional<EnvironmentSpec> resolveEnvironmentSpec(
            Map<String, String> packTomlVersions,
            Optional<EnvironmentSpec> buildRulesOverride,
            Optional<EnvironmentSpec> cliOverride
    ) {
        String minecraft = null;
        LoaderSpec loader = null;
        String neoforgeMin = null;
        String neoforgeMax = null;
        OptionalInt javaMin = OptionalInt.empty();
        OptionalInt javaMajor = OptionalInt.empty();
        URI upgradeGuideUrl = null;

        if (packTomlVersions != null) {
            String mc = packTomlVersions.get("minecraft");
            if (mc != null && !mc.isBlank()) {
                minecraft = mc.trim();
            }
            String nf = packTomlVersions.get("neoforge");
            String fg = packTomlVersions.get("forge");
            String fb = packTomlVersions.get("fabric");
            if (fb == null || fb.isBlank()) {
                fb = packTomlVersions.get("fabric-loader");
            }
            if (nf != null && !nf.isBlank()) {
                neoforgeMin = nf.trim();
                loader = LoaderSpec.neoforge(nf.trim());
            } else if (fg != null && !fg.isBlank()) {
                loader = LoaderSpec.forge(fg.trim());
            } else if (fb != null && !fb.isBlank()) {
                loader = LoaderSpec.fabric(fb.trim());
            }
        }

        if (buildRulesOverride != null && buildRulesOverride.isPresent()) {
            EnvironmentSpec o = buildRulesOverride.get();
            if (o.minecraft().isPresent()) minecraft = o.minecraft().get();
            if (o.loader().isPresent()) {
                loader = o.loader().get();
                if (loader.type() != ModLoaderType.NEOFORGE) {
                    neoforgeMin = null;
                    neoforgeMax = null;
                }
            }
            if (o.neoforgeMin().isPresent()) neoforgeMin = o.neoforgeMin().get();
            if (o.neoforgeMax().isPresent()) neoforgeMax = o.neoforgeMax().get();
            if (o.javaMin().isPresent()) javaMin = o.javaMin();
            if (o.javaMajor().isPresent()) javaMajor = o.javaMajor();
            if (o.upgradeGuideUrl().isPresent()) upgradeGuideUrl = o.upgradeGuideUrl().get();
        }

        if (cliOverride != null && cliOverride.isPresent()) {
            EnvironmentSpec o = cliOverride.get();
            if (o.minecraft().isPresent()) minecraft = o.minecraft().get();
            if (o.loader().isPresent()) {
                loader = o.loader().get();
                if (loader.type() != ModLoaderType.NEOFORGE) {
                    neoforgeMin = null;
                    neoforgeMax = null;
                }
            }
            if (o.neoforgeMin().isPresent()) neoforgeMin = o.neoforgeMin().get();
            if (o.neoforgeMax().isPresent()) neoforgeMax = o.neoforgeMax().get();
            if (o.javaMin().isPresent()) javaMin = o.javaMin();
            if (o.javaMajor().isPresent()) javaMajor = o.javaMajor();
            if (o.upgradeGuideUrl().isPresent()) upgradeGuideUrl = o.upgradeGuideUrl().get();
        }

        if (minecraft != null) {
            try {
                minecraft = EnvironmentVersion.validateMinecraftVersion(minecraft);
            } catch (IllegalArgumentException e) {
                throw CliException.failure("Invalid environment.minecraft: " + e.getMessage(), e);
            }
        }

        EnvironmentVersion parsedMin = null;
        if (neoforgeMin != null) {
            try {
                parsedMin = EnvironmentVersion.parse(neoforgeMin);
                neoforgeMin = parsedMin.raw();
            } catch (IllegalArgumentException e) {
                throw CliException.failure("Invalid environment.neoforge_min: " + e.getMessage(), e);
            }
        }

        EnvironmentVersion parsedMax = null;
        if (neoforgeMax != null) {
            try {
                parsedMax = EnvironmentVersion.parse(neoforgeMax);
                neoforgeMax = parsedMax.raw();
            } catch (IllegalArgumentException e) {
                throw CliException.failure("Invalid environment.neoforge_max: " + e.getMessage(), e);
            }
        }

        if (parsedMin != null && parsedMax != null && parsedMin.compareTo(parsedMax) > 0) {
            throw CliException.failure("environment.neoforge_min (" + parsedMin.raw()
                    + ") must not exceed environment.neoforge_max (" + parsedMax.raw() + ")");
        }

        if (javaMin.isPresent()) {
            int j = javaMin.getAsInt();
            if (j <= 0 || j > 999) {
                throw CliException.failure("environment.java_min must be between 1 and 999, got " + j);
            }
        }
        if (javaMajor.isPresent()) {
            int j = javaMajor.getAsInt();
            if (j <= 0 || j > 999) {
                throw CliException.failure("environment.java_major must be between 1 and 999, got " + j);
            }
        }

        if (upgradeGuideUrl != null) {
            try {
                upgradeGuideUrl = HostPolicy.validateHttpsUrl(upgradeGuideUrl.toASCIIString());
            } catch (SecurityPolicyException e) {
                throw CliException.failure("Invalid HTTPS URL for environment.upgrade_guide_url: " + e.getMessage(), e);
            }
        }

        EnvironmentSpec result = new EnvironmentSpec(
                Optional.ofNullable(minecraft),
                Optional.ofNullable(loader),
                Optional.ofNullable(neoforgeMin),
                Optional.ofNullable(neoforgeMax),
                javaMin,
                javaMajor,
                Optional.ofNullable(upgradeGuideUrl)
        );
        return result.isEmpty() ? Optional.empty() : Optional.of(result);
    }

    private static JsonValue.JsonObject toStringObject(Map<String, String> map) {
        Map<String, JsonValue> members = new LinkedHashMap<>();
        if (map != null) {
            for (Map.Entry<String, String> e : map.entrySet()) {
                members.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
            }
        }
        return new JsonValue.JsonObject(members);
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString str) || str.value().isBlank()) {
            throw CliException.failure("Missing or invalid required string field '" + fieldPath + "'");
        }
        return str.value();
    }

    private static void copyAtomically(Path source, Path destination) throws IOException {
        Path normalizedDest = destination.toAbsolutePath().normalize();
        Path parent = normalizedDest.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = parent != null
                ? parent.resolve("." + normalizedDest.getFileName().toString() + "." + java.util.UUID.randomUUID() + ".tmp")
                : normalizedDest.resolveSibling("." + normalizedDest.getFileName().toString() + "." + java.util.UUID.randomUUID() + ".tmp");
        boolean moved = false;
        try {
            Files.copy(source, tmp, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            AtomicFileOps.fsyncFile(tmp);
            AtomicFileOps.moveAtomicallyWithFallback(tmp, normalizedDest);
            moved = true;
        } finally {
            if (!moved) {
                AtomicFileOps.deleteQuietly(tmp);
            }
        }
    }

    public static JsonValue.JsonObject readJsonObjectFile(Path path, String optionName) throws IOException {
        if (!Files.isRegularFile(path)) {
            throw CliException.failure("File specified by " + optionName + " does not exist: " + path);
        }
        try {
            return StrictJsonParser.parseObject(Files.readAllBytes(path));
        } catch (JsonParseException e) {
            throw CliException.failure("Invalid JSON object in " + optionName + " (" + path + "): " + e.getMessage(), e);
        }
    }

    public static JsonValue.JsonArray readJsonArrayFile(Path path, String optionName) throws IOException {
        if (!Files.isRegularFile(path)) {
            throw CliException.failure("File specified by " + optionName + " does not exist: " + path);
        }
        try {
            JsonValue val = StrictJsonParser.parse(Files.readAllBytes(path));
            if (!(val instanceof JsonValue.JsonArray arr)) {
                throw CliException.failure("Expected JSON array in " + optionName + " (" + path + ")");
            }
            return arr;
        } catch (JsonParseException e) {
            throw CliException.failure("Invalid JSON array in " + optionName + " (" + path + "): " + e.getMessage(), e);
        }
    }
}
