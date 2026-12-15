package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.mod.UniversalModMetadata;
import dev.chiffonupdater.core.mod.UniversalModMetadataParser;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthModels;
import dev.chiffonupdater.core.packwiz.GlobPathMatcher;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Strictly READ-ONLY local Minecraft / LAN instance scanner and importer.
 *
 * <p>Guarantees ZERO writes, modifications, or deletions on the source Minecraft directory.
 * Features:
 * <ul>
 *   <li>Dedicated server directory foolproof warning ({@code server.properties}, {@code eula.txt}, {@code world/}, etc.)</li>
 *   <li>Server-only mod auto-detection ({@code neoforge.mods.toml} + Modrinth {@code client_side == "unsupported"}
 *       + conservative server-only naming patterns) with {@code defaultSelected = false}</li>
 *   <li>Batch Modrinth SHA-512 lookup for mods, resourcepacks, and shaderpacks</li>
 *   <li>Dense small-file directory auto-detection (&gt; 200 files, e.g. {@code tacz/}) recommending zip-extract sync</li>
 *   <li>Automatic {@code modId -> /config/*} association with all newly scanned configs defaulting to {@code PRESERVE}</li>
 * </ul>
 */
public final class LocalInstanceScanner {
    public static final int DEFAULT_DENSE_DIR_THRESHOLD = 200;

    private static final Set<String> KNOWN_SERVER_ONLY_MOD_IDS = Set.of(
            "luckperms", "discordsrv", "dynmap", "bluemap", "squaremap", "pl3xmap",
            "chunky", "ledger", "flan", "ftbbackups", "ftbbackups2", "simplebackups",
            "vanish", "tabtps", "authme", "easyauth", "loginshield", "servercore",
            "anti_xray", "antixray", "spark_server", "dedicatedserver", "serverutils"
    );

    private static final List<String> DEFAULT_SCAN_EXTRA_DIRS = List.of(
            "tacz", "kubejs", "defaultconfigs", "fancymenu_data", "openloader", "global_packs", "scripts", "datapacks"
    );

    public record ScannedMod(
            String relativePath,
            String filename,
            String modId,
            String displayName,
            String version,
            String sha256,
            String sha512,
            long sizeBytes,
            ModSide inferredSide,
            boolean serverOnly,
            List<String> serverOnlyReasons,
            boolean defaultSelected,
            WorkspaceModels.ModrinthRef modrinth,
            List<String> associatedConfigPaths,
            ModLoaderType loaderType,
            String sourceDescriptorPath
    ) {
        public ScannedMod(
                String relativePath,
                String filename,
                String modId,
                String displayName,
                String version,
                String sha256,
                String sha512,
                long sizeBytes,
                ModSide inferredSide,
                boolean serverOnly,
                List<String> serverOnlyReasons,
                boolean defaultSelected,
                WorkspaceModels.ModrinthRef modrinth,
                List<String> associatedConfigPaths
        ) {
            this(
                    relativePath, filename, modId, displayName, version, sha256, sha512, sizeBytes,
                    inferredSide, serverOnly, serverOnlyReasons, defaultSelected, modrinth,
                    associatedConfigPaths, ModLoaderType.UNKNOWN, null
            );
        }

        public ScannedMod(
                String relativePath,
                String filename,
                String modId,
                String displayName,
                String version,
                String sha256,
                String sha512,
                long sizeBytes,
                ModSide inferredSide,
                boolean serverOnly,
                List<String> serverOnlyReasons,
                boolean defaultSelected,
                WorkspaceModels.ModrinthRef modrinth,
                List<String> associatedConfigPaths,
                ModLoaderType loaderType
        ) {
            this(
                    relativePath, filename, modId, displayName, version, sha256, sha512, sizeBytes,
                    inferredSide, serverOnly, serverOnlyReasons, defaultSelected, modrinth,
                    associatedConfigPaths, loaderType, null
            );
        }

        public ScannedMod {
            loaderType = loaderType != null ? loaderType : ModLoaderType.UNKNOWN;
            sourceDescriptorPath = (sourceDescriptorPath == null || sourceDescriptorPath.isBlank())
                    ? null : sourceDescriptorPath.trim();
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("relative_path", new JsonValue.JsonString(relativePath));
            m.put("filename", new JsonValue.JsonString(filename));
            m.put("mod_id", new JsonValue.JsonString(modId));
            m.put("display_name", new JsonValue.JsonString(displayName));
            m.put("version", new JsonValue.JsonString(version));
            m.put("loader_type", new JsonValue.JsonString(loaderType.jsonValue()));
            m.put("source_descriptor_path", WorkspaceModels.strOrNull(sourceDescriptorPath));
            m.put("sha256", new JsonValue.JsonString(sha256));
            m.put("sha512", new JsonValue.JsonString(sha512));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            m.put("side", new JsonValue.JsonString(WorkspaceModels.sideToString(inferredSide)));
            m.put("server_only", new JsonValue.JsonBoolean(serverOnly));
            m.put("server_only_reasons", WorkspaceModels.stringListJson(serverOnlyReasons));
            m.put("default_selected", new JsonValue.JsonBoolean(defaultSelected));
            m.put("modrinth", modrinth != null ? modrinth.toJson() : JsonValue.JsonNull.INSTANCE);
            m.put("associated_config_paths", WorkspaceModels.stringListJson(associatedConfigPaths));
            return new JsonValue.JsonObject(m);
        }
    }

    public record ScannedConfig(
            String relativePath,
            String ownerModId,
            WorkspaceModels.ConfigSyncStrategy defaultStrategy,
            long sizeBytes,
            String sha256,
            boolean ignored,
            boolean hardSecurityBlock,
            String ignoreReasonZh,
            String ignoreReasonEn,
            RewrittenConfigAdvisor.RewriteRiskHint rewriteRisk
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("relative_path", new JsonValue.JsonString(relativePath));
            m.put("owner_mod_id", WorkspaceModels.strOrNull(ownerModId));
            m.put("default_strategy", new JsonValue.JsonString(defaultStrategy.name()));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            m.put("sha256", WorkspaceModels.strOrNull(sha256));
            m.put("ignored", new JsonValue.JsonBoolean(ignored));
            m.put("hard_security_block", new JsonValue.JsonBoolean(hardSecurityBlock));
            m.put("ignore_reason_zh", WorkspaceModels.strOrNull(ignoreReasonZh));
            m.put("ignore_reason_en", WorkspaceModels.strOrNull(ignoreReasonEn));
            if (rewriteRisk != null) {
                Map<String, JsonValue> rw = new LinkedHashMap<>();
                rw.put("mod_family", new JsonValue.JsonString(rewriteRisk.modFamily()));
                rw.put("reason_zh", new JsonValue.JsonString(rewriteRisk.reasonZh()));
                rw.put("reason_en", new JsonValue.JsonString(rewriteRisk.reasonEn()));
                m.put("rewrite_risk_warning", new JsonValue.JsonObject(rw));
            } else {
                m.put("rewrite_risk_warning", JsonValue.JsonNull.INSTANCE);
            }
            return new JsonValue.JsonObject(m);
        }
    }

    public record ScannedPackAsset(
            WorkspaceModels.ExtraItemCategory category,
            String relativePath,
            String filename,
            long sizeBytes,
            String sha256,
            String sha512,
            WorkspaceModels.ModrinthRef modrinth
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("category", new JsonValue.JsonString(category.name()));
            m.put("relative_path", new JsonValue.JsonString(relativePath));
            m.put("filename", new JsonValue.JsonString(filename));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            m.put("sha256", new JsonValue.JsonString(sha256));
            m.put("sha512", new JsonValue.JsonString(sha512));
            m.put("modrinth", modrinth != null ? modrinth.toJson() : JsonValue.JsonNull.INSTANCE);
            return new JsonValue.JsonObject(m);
        }
    }

    public record ScannedDirectorySummary(
            String dirName,
            int fileCount,
            long totalBytes,
            boolean denseDirectorySuggested,
            String suggestedArchivePath,
            String suggestedExtractDir
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("dir_name", new JsonValue.JsonString(dirName));
            m.put("file_count", JsonValue.JsonNumber.of(fileCount));
            m.put("total_bytes", JsonValue.JsonNumber.of(totalBytes));
            m.put("dense_directory_suggested", new JsonValue.JsonBoolean(denseDirectorySuggested));
            m.put("suggested_archive_path", new JsonValue.JsonString(suggestedArchivePath));
            m.put("suggested_extract_dir", new JsonValue.JsonString(suggestedExtractDir));
            return new JsonValue.JsonObject(m);
        }
    }

    public record ScanPreviewReport(
            String instanceDir,
            boolean dedicatedServerWarning,
            List<String> serverIndicators,
            String serverWarningZh,
            String serverWarningEn,
            List<ScannedMod> mods,
            List<ScannedConfig> configs,
            List<ScannedPackAsset> resourcePacks,
            List<ScannedPackAsset> shaderPacks,
            List<ScannedDirectorySummary> extraDirectories,
            List<String> skippedSymlinks
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> root = new LinkedHashMap<>();
            root.put("instance_dir", new JsonValue.JsonString(instanceDir));
            root.put("dedicated_server_warning", new JsonValue.JsonBoolean(dedicatedServerWarning));
            root.put("server_indicators", WorkspaceModels.stringListJson(serverIndicators));
            root.put("server_warning_zh", WorkspaceModels.strOrNull(serverWarningZh));
            root.put("server_warning_en", WorkspaceModels.strOrNull(serverWarningEn));
            root.put("mods", new JsonValue.JsonArray(mods.stream().map(m -> (JsonValue) m.toJson()).toList()));
            root.put("configs", new JsonValue.JsonArray(configs.stream().map(c -> (JsonValue) c.toJson()).toList()));
            root.put("resourcepacks", new JsonValue.JsonArray(resourcePacks.stream().map(p -> (JsonValue) p.toJson()).toList()));
            root.put("shaderpacks", new JsonValue.JsonArray(shaderPacks.stream().map(p -> (JsonValue) p.toJson()).toList()));
            root.put("extra_directories", new JsonValue.JsonArray(extraDirectories.stream().map(d -> (JsonValue) d.toJson()).toList()));
            root.put("skipped_symlinks", WorkspaceModels.stringListJson(skippedSymlinks));
            return new JsonValue.JsonObject(root);
        }
    }

    public record CommitSelection(
            Path instanceDir,
            Set<String> selectedModRelativePaths,
            Set<String> selectedConfigRelativePaths,
            Set<String> selectedResourcePackRelativePaths,
            Set<String> selectedShaderPackRelativePaths,
            Map<String, Boolean> denseDirArchiveModes,
            List<String> extraDirsToScan,
            boolean useModrinthLookup
    ) {
    }

    private final ModrinthApiClient modrinthClient;
    private final int denseDirThreshold;

    public LocalInstanceScanner(ModrinthApiClient modrinthClient) {
        this(modrinthClient, DEFAULT_DENSE_DIR_THRESHOLD);
    }

    public LocalInstanceScanner(ModrinthApiClient modrinthClient, int denseDirThreshold) {
        this.modrinthClient = modrinthClient;
        this.denseDirThreshold = Math.max(1, denseDirThreshold);
    }

    /**
     * Strictly read-only preview scan of a local Minecraft instance directory.
     */
    public ScanPreviewReport preview(
            Path rawInstanceDir,
            List<String> extraDirNames,
            boolean useModrinthLookup,
            WorkspaceModels.WorkspaceIgnores activeIgnores
    ) throws IOException {
        Objects.requireNonNull(rawInstanceDir, "rawInstanceDir");
        Path instanceDir = rawInstanceDir.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(instanceDir) || !Files.isDirectory(instanceDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Instance directory does not exist or is not a directory: " + instanceDir);
        }
        WorkspaceModels.WorkspaceIgnores ignores = activeIgnores != null ? activeIgnores : WorkspaceModels.WorkspaceIgnores.EMPTY;

        // 1. Dedicated server directory foolproof detection
        List<String> serverIndicators = detectServerIndicators(instanceDir);
        boolean hasClientMarkers = detectClientMarkers(instanceDir);
        boolean dedicatedServerWarning = !serverIndicators.isEmpty()
                && (!hasClientMarkers || serverIndicators.contains("server.properties"));
        String warnZh = dedicatedServerWarning
                ? "警告：检测到疑似专用服务端目录特征（" + String.join("、", serverIndicators)
                + "）且缺少完整客户端特征，请确认您选择的是玩家客户端游戏目录而非专用服务端文件夹！"
                : null;
        String warnEn = dedicatedServerWarning
                ? "Warning: target directory looks like a dedicated Minecraft server ("
                + String.join(", ", serverIndicators)
                + "). Please select your client/LAN game instance folder instead."
                : null;

        List<String> skippedSymlinks = new ArrayList<>();

        // 2. Scan mods/, resourcepacks/, shaderpacks/ (archives only; skip Iris *.zip.txt sidecar files - P2-02)
        List<RawFileInfo> rawMods = scanFlatDir(instanceDir, "mods", ".jar", skippedSymlinks);
        List<RawFileInfo> rawResourcePacks = scanFlatDir(instanceDir, "resourcepacks", ".zip", skippedSymlinks);
        List<RawFileInfo> rawShaderPacks = scanFlatDir(instanceDir, "shaderpacks", ".zip", skippedSymlinks);

        // 3. Optional batch Modrinth SHA-512 lookup across mods + resourcepacks + shaderpacks
        Map<String, ModrinthModels.HashMatch> modrinthMatches = Map.of();
        if (useModrinthLookup && modrinthClient != null) {
            Set<String> allHashes = new LinkedHashSet<>();
            for (RawFileInfo f : rawMods) allHashes.add(f.sha512());
            for (RawFileInfo f : rawResourcePacks) allHashes.add(f.sha512());
            for (RawFileInfo f : rawShaderPacks) allHashes.add(f.sha512());
            if (!allHashes.isEmpty()) {
                try {
                    modrinthMatches = modrinthClient.lookupFilesBySha512(allHashes).matches();
                } catch (RuntimeException ignored) {
                    // Best-effort offline tolerance: fall back to local files when lookup fails
                    modrinthMatches = Map.of();
                }
            }
        }

        // 4. Parse mod JAR metadata across all four eras & detect server-only mods
        List<ScannedModDraft> modDrafts = new ArrayList<>(rawMods.size());
        Map<String, ScannedModDraft> modByNormalizedId = new LinkedHashMap<>();
        for (RawFileInfo f : rawMods) {
            UniversalModMetadata parsed = UniversalModMetadataParser.parseJar(f.diskPath(), f.relativePath(), false);
            ModrinthModels.HashMatch mrMatch = modrinthMatches.get(f.sha512());

            boolean hasDescriptor = !parsed.degradedFallback();
            String modId = hasDescriptor
                    ? parsed.modId()
                    : (mrMatch != null && mrMatch.project() != null ? mrMatch.project().slug() : stripExt(f.filename()));
            String displayName = hasDescriptor
                    ? parsed.displayName()
                    : (mrMatch != null && mrMatch.project() != null ? mrMatch.project().title() : f.filename());
            String version = (hasDescriptor && !parsed.version().isEmpty())
                    ? parsed.version()
                    : (mrMatch != null ? mrMatch.version().versionNumber() : parsed.version());

            List<String> serverReasons = new ArrayList<>();
            ModSide inferredSide = parsed.toPackwizSide();
            if (hasDescriptor && parsed.serverOnlyHint()) {
                String descLabel = !parsed.sourceDescriptorPath().isEmpty()
                        ? parsed.sourceDescriptorPath()
                        : parsed.loaderType().displayName();
                if (parsed.loaderType() == ModLoaderType.FABRIC) {
                    serverReasons.add("fabric.mod.json declares environment=server");
                } else {
                    serverReasons.add(descLabel + " declares SERVER-only");
                }
            }
            if (mrMatch != null && mrMatch.project() != null) {
                if (mrMatch.project().isServerOnly()) {
                    serverReasons.add("Modrinth project client_side=unsupported");
                    inferredSide = ModSide.SERVER;
                } else if (inferredSide == ModSide.BOTH) {
                    inferredSide = mrMatch.project().toModSide();
                }
            }
            if (isKnownServerOnlyMod(modId, f.filename())) {
                serverReasons.add("Known dedicated-server-only mod pattern");
                inferredSide = ModSide.SERVER;
            }
            boolean serverOnly = !serverReasons.isEmpty() || inferredSide == ModSide.SERVER;

            WorkspaceModels.ModrinthRef mrRef = null;
            if (mrMatch != null && mrMatch.matchedFile() != null) {
                String slug = mrMatch.project() != null ? mrMatch.project().slug() : mrMatch.version().projectId();
                mrRef = new WorkspaceModels.ModrinthRef(
                        mrMatch.version().projectId(),
                        mrMatch.version().id(),
                        slug,
                        canonicalizeMatchedUrl(mrMatch.matchedFile().url())
                );
            }

            ScannedModDraft draft = new ScannedModDraft(
                    f.relativePath(), f.filename(), modId.toLowerCase(Locale.ROOT), displayName, version,
                    f.sha256(), f.sha512(), f.sizeBytes(), inferredSide, serverOnly,
                    List.copyOf(serverReasons), !serverOnly, mrRef, new ArrayList<>(), parsed.loaderType(),
                    hasDescriptor ? parsed.sourceDescriptorPath() : null
            );
            modDrafts.add(draft);
            modByNormalizedId.putIfAbsent(normalizeModKey(draft.modId), draft);
        }

        // 5. Scan config/ recursively & auto-associate to mods (all non-ignored configs default to PRESERVE)
        List<ScannedConfig> configs = new ArrayList<>();
        Path configDir = instanceDir.resolve("config");
        if (Files.isDirectory(configDir, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(configDir)) {
            List<Path> cfgFiles = collectRegularFiles(instanceDir, configDir, skippedSymlinks);
            for (Path cf : cfgFiles) {
                String rel = toForwardSlashRelative(instanceDir, cf);
                WorkspaceIgnoreRules.IgnoreEvaluation eval = WorkspaceIgnoreRules.evaluate(
                        rel, ignores.unignoredPaths(), ignores.customPatterns()
                );
                if (!eval.ignored() && !eval.manuallyUnignored()) {
                    String contentCredHit = SensitiveFilePolicy.checkSuspectedCredentialContent(cf);
                    if (contentCredHit != null) {
                        eval = new WorkspaceIgnoreRules.IgnoreEvaluation(
                                true,
                                false,
                                false,
                                "sec-suspected-credential-content",
                                rel,
                                "文件内容疑似包含敏感凭据/密钥（默认忽略，如需下发请核查并手动取消忽略）：" + contentCredHit,
                                "File content appears to contain credentials/secrets (ignored by default; review before un-ignoring): " + contentCredHit
                        );
                    }
                }
                String ownerModId = findAssociatedModId(rel, modByNormalizedId);
                if (ownerModId != null && !eval.ignored()) {
                    ScannedModDraft owner = modByNormalizedId.get(normalizeModKey(ownerModId));
                    if (owner != null) {
                        owner.associatedConfigPaths.add(rel);
                    }
                }
                long size = Files.size(cf);
                String sha256 = eval.hardSecurityBlock() ? null : HashUtil.sha256Hex(cf);
                WorkspaceModels.ConfigSyncStrategy defaultStrategy = eval.ignored()
                        ? WorkspaceModels.ConfigSyncStrategy.EXCLUDE
                        : WorkspaceModels.ConfigSyncStrategy.PRESERVE;
                configs.add(new ScannedConfig(
                        rel,
                        ownerModId,
                        defaultStrategy,
                        size,
                        sha256,
                        eval.ignored(),
                        eval.hardSecurityBlock(),
                        eval.reasonZh(),
                        eval.reasonEn(),
                        RewrittenConfigAdvisor.check(rel).orElse(null)
                ));
            }
        }

        // Also check root options.txt so UI can surface it as auto-ignored (and un-ignorable if desired)
        Path optionsTxt = instanceDir.resolve("options.txt");
        if (Files.isRegularFile(optionsTxt, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(optionsTxt)) {
            WorkspaceIgnoreRules.IgnoreEvaluation eval = WorkspaceIgnoreRules.evaluate(
                    "options.txt", ignores.unignoredPaths(), ignores.customPatterns()
            );
            configs.add(new ScannedConfig(
                    "options.txt",
                    null,
                    eval.ignored() ? WorkspaceModels.ConfigSyncStrategy.EXCLUDE : WorkspaceModels.ConfigSyncStrategy.PRESERVE,
                    Files.size(optionsTxt),
                    HashUtil.sha256Hex(optionsTxt),
                    eval.ignored(),
                    eval.hardSecurityBlock(),
                    eval.reasonZh(),
                    eval.reasonEn(),
                    null
            ));
        }

        List<ScannedMod> mods = modDrafts.stream()
                .map(d -> new ScannedMod(
                        d.relativePath, d.filename, d.modId, d.displayName, d.version,
                        d.sha256, d.sha512, d.sizeBytes, d.inferredSide, d.serverOnly,
                        d.serverOnlyReasons, d.defaultSelected, d.modrinth,
                        List.copyOf(d.associatedConfigPaths), d.loaderType, d.sourceDescriptorPath
                ))
                .toList();

        List<ScannedPackAsset> resourcePacks = toScannedAssets(WorkspaceModels.ExtraItemCategory.RESOURCEPACK, rawResourcePacks, modrinthMatches);
        List<ScannedPackAsset> shaderPacks = toScannedAssets(WorkspaceModels.ExtraItemCategory.SHADERPACK, rawShaderPacks, modrinthMatches);

        // 6. Scan dense/extra subdirectories (e.g. tacz/, kubejs/, etc.)
        Set<String> dirsToCheck = new LinkedHashSet<>(DEFAULT_SCAN_EXTRA_DIRS);
        if (extraDirNames != null) {
            for (String d : extraDirNames) {
                if (d != null && !d.isBlank()) {
                    String clean = GlobPathMatcher.normalizePath(d);
                    if (!clean.contains("/") && !clean.contains("..")
                            && PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES.contains(clean.toLowerCase(Locale.ROOT))) {
                        dirsToCheck.add(clean);
                    }
                }
            }
        }
        List<ScannedDirectorySummary> extraDirs = new ArrayList<>();
        for (String dirName : dirsToCheck) {
            Path sub = instanceDir.resolve(dirName);
            if (!Files.isDirectory(sub, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(sub)) {
                continue;
            }
            List<Path> subFiles = collectRegularFiles(instanceDir, sub, skippedSymlinks);
            if (subFiles.isEmpty()) {
                continue;
            }
            long totalBytes = 0L;
            for (Path sf : subFiles) {
                totalBytes += Files.size(sf);
            }
            boolean dense = subFiles.size() > denseDirThreshold;
            extraDirs.add(new ScannedDirectorySummary(
                    dirName,
                    subFiles.size(),
                    totalBytes,
                    dense,
                    "config/" + dirName + ".zip",
                    dirName
            ));
        }

        return new ScanPreviewReport(
                instanceDir.toString(),
                dedicatedServerWarning,
                List.copyOf(serverIndicators),
                warnZh,
                warnEn,
                mods,
                List.copyOf(configs),
                resourcePacks,
                shaderPacks,
                List.copyOf(extraDirs),
                List.copyOf(skippedSymlinks)
        );
    }

    /**
     * Commits user-selected items from a local instance directory into {@link WorkspaceStore}
     * via strictly read-only copies into {@code <data_dir>/workspace/assets/}.
     */
    public WorkspaceModels.WorkspaceState commitScan(
            WorkspaceStore store,
            CommitSelection selection
    ) throws IOException {
        Objects.requireNonNull(store, "store");
        Objects.requireNonNull(selection, "selection");
        WorkspaceModels.WorkspaceState current = store.load();
        ScanPreviewReport preview = preview(
                selection.instanceDir(),
                selection.extraDirsToScan(),
                selection.useModrinthLookup(),
                current.ignores()
        );
        Path instanceDir = selection.instanceDir().toAbsolutePath().normalize();

        List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
        Map<String, String> modIdToEntryId = new LinkedHashMap<>();
        Map<String, Integer> modIdxByFilenameLower = new LinkedHashMap<>();
        for (int i = 0; i < nextMods.size(); i++) {
            WorkspaceModels.WorkspaceMod existing = nextMods.get(i);
            modIdToEntryId.putIfAbsent(normalizeModKey(existing.modId()), existing.id());
            modIdxByFilenameLower.putIfAbsent(existing.filename().toLowerCase(Locale.ROOT), i);
        }

        for (ScannedMod sm : preview.mods()) {
            boolean selected = selection.selectedModRelativePaths() == null
                    ? sm.defaultSelected()
                    : selection.selectedModRelativePaths().contains(sm.relativePath());
            if (!selected) {
                continue;
            }
            String filenameKey = sm.filename().toLowerCase(Locale.ROOT);
            Integer existingIdx = modIdxByFilenameLower.get(filenameKey);
            WorkspaceModels.WorkspaceMod existingMod = existingIdx != null ? nextMods.get(existingIdx) : null;
            String entryId = existingMod != null
                    ? existingMod.id()
                    : "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
            String assetRel = null;
            WorkspaceModels.ContentSourceType srcType = sm.modrinth() != null
                    ? WorkspaceModels.ContentSourceType.MODRINTH
                    : WorkspaceModels.ContentSourceType.LOCAL;
            if (srcType == WorkspaceModels.ContentSourceType.LOCAL) {
                Path src = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(instanceDir, sm.relativePath());
                assetRel = "mods/" + entryId + "-" + WorkspaceStore.sanitizeFilename(sm.filename());
                Path dest = store.resolveAssetPath(assetRel);
                Files.createDirectories(dest.getParent());
                Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
            }
            if (existingMod != null && existingMod.assetRelPath() != null
                    && !existingMod.assetRelPath().equals(assetRel)) {
                dev.chiffonupdater.core.download.AtomicFileOps.deleteQuietly(store.resolveAssetPath(existingMod.assetRelPath()));
            }
            WorkspaceModels.WorkspaceMod wm = new WorkspaceModels.WorkspaceMod(
                    entryId, sm.modId(), sm.displayName(), sm.version(), sm.filename(),
                    sm.inferredSide(), srcType, assetRel, sm.sha256(), sm.sha512(),
                    sm.sizeBytes(),
                    existingMod != null ? existingMod.optionalGroupId() : null,
                    sm.serverOnly(),
                    sm.modrinth(),
                    existingMod != null && existingMod.optional(),
                    existingMod != null && existingMod.optionalDefaultEnabled(),
                    existingMod != null ? existingMod.optionalApplyMode() : dev.chiffonupdater.core.manifest.ApplyMode.RESTART,
                    existingMod != null ? existingMod.optionalRequires() : List.of(),
                    existingMod != null ? existingMod.optionalConflicts() : List.of(),
                    sm.loaderType(),
                    sm.sourceDescriptorPath()
            );
            if (existingIdx != null) {
                nextMods.set(existingIdx, wm);
            } else {
                modIdxByFilenameLower.put(filenameKey, nextMods.size());
                nextMods.add(wm);
            }
            modIdToEntryId.put(normalizeModKey(sm.modId()), entryId);
        }

        Map<String, WorkspaceModels.WorkspaceConfigEntry> configsByPath = new LinkedHashMap<>();
        for (WorkspaceModels.WorkspaceConfigEntry existing : current.configs()) {
            configsByPath.put(existing.relativePath().toLowerCase(Locale.ROOT), existing);
        }
        for (ScannedConfig sc : preview.configs()) {
            if (sc.hardSecurityBlock()) {
                continue;
            }
            boolean selected = selection.selectedConfigRelativePaths() == null
                    ? !sc.ignored()
                    : selection.selectedConfigRelativePaths().contains(sc.relativePath());
            if (!selected) {
                continue;
            }
            Path src = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(instanceDir, sc.relativePath());
            String assetRel = "configs/" + sc.relativePath();
            Path dest = store.resolveAssetPath(assetRel);
            Files.createDirectories(dest.getParent());
            Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);

            String linkedEntryId = sc.ownerModId() != null ? modIdToEntryId.get(normalizeModKey(sc.ownerModId())) : null;
            configsByPath.put(sc.relativePath().toLowerCase(Locale.ROOT), new WorkspaceModels.WorkspaceConfigEntry(
                    sc.relativePath(),
                    WorkspaceModels.ConfigSyncStrategy.PRESERVE,
                    linkedEntryId,
                    false,
                    false,
                    WorkspaceIgnoreRules.resolveDeliveryChannel(sc.relativePath()),
                    assetRel,
                    sc.sha256(),
                    sc.sizeBytes()
            ));
        }

        List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
        importPackAssets(store, instanceDir, preview.resourcePacks(), selection.selectedResourcePackRelativePaths(), nextExtras);
        importPackAssets(store, instanceDir, preview.shaderPacks(), selection.selectedShaderPackRelativePaths(), nextExtras);

        Map<String, WorkspaceModels.DenseDirectoryEntry> denseByName = new LinkedHashMap<>();
        for (WorkspaceModels.DenseDirectoryEntry d : current.denseDirectories()) {
            denseByName.put(d.dirName().toLowerCase(Locale.ROOT), d);
        }
        for (ScannedDirectorySummary dirSum : preview.extraDirectories()) {
            Boolean chosenPackArchive = selection.denseDirArchiveModes() != null
                    ? selection.denseDirArchiveModes().get(dirSum.dirName())
                    : null;
            if (chosenPackArchive == null && !dirSum.denseDirectorySuggested()) {
                continue;
            }
            boolean packAsArchive = chosenPackArchive != null ? chosenPackArchive : dirSum.denseDirectorySuggested();
            Path srcSub = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(instanceDir, dirSum.dirName());
            String assetRel = "extra-dirs/" + dirSum.dirName();
            Path destSub = store.resolveAssetPath(assetRel);
            copyDirectoryReadOnlyNoSymlinks(srcSub, destSub);
            denseByName.put(dirSum.dirName().toLowerCase(Locale.ROOT), new WorkspaceModels.DenseDirectoryEntry(
                    dirSum.dirName(),
                    dirSum.fileCount(),
                    dirSum.totalBytes(),
                    packAsArchive,
                    dirSum.suggestedArchivePath(),
                    dirSum.suggestedExtractDir(),
                    assetRel
            ));
        }

        return store.update(ws -> new WorkspaceModels.WorkspaceState(
                ws.schemaVersion(),
                ws.updatedAt(),
                ws.setup(),
                ws.pack(),
                nextMods,
                new ArrayList<>(configsByPath.values()),
                ws.optionalGroups(),
                nextExtras,
                new ArrayList<>(denseByName.values()),
                ws.ignores(),
                ws.branding(),
                ws.launcher(),
                ws.status(),
                ws.bundles()
        ));
    }

    private static void importPackAssets(
            WorkspaceStore store,
            Path instanceDir,
            List<ScannedPackAsset> scanned,
            Set<String> selectedPaths,
            List<WorkspaceModels.WorkspaceExtraItem> out
    ) throws IOException {
        Map<String, Integer> idxByTargetLower = new LinkedHashMap<>();
        for (int i = 0; i < out.size(); i++) {
            WorkspaceModels.WorkspaceExtraItem existing = out.get(i);
            if (existing.targetRelPath() != null) {
                idxByTargetLower.putIfAbsent(existing.targetRelPath().toLowerCase(Locale.ROOT), i);
            }
        }
        for (ScannedPackAsset asset : scanned) {
            boolean selected = selectedPaths == null || selectedPaths.contains(asset.relativePath());
            if (!selected) {
                continue;
            }
            String targetKey = asset.relativePath().toLowerCase(Locale.ROOT);
            Integer existingIdx = idxByTargetLower.get(targetKey);
            WorkspaceModels.WorkspaceExtraItem existingItem = existingIdx != null ? out.get(existingIdx) : null;
            String id = existingItem != null
                    ? existingItem.id()
                    : "item-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
            WorkspaceModels.ContentSourceType srcType = asset.modrinth() != null
                    ? WorkspaceModels.ContentSourceType.MODRINTH
                    : WorkspaceModels.ContentSourceType.LOCAL;
            String assetRel = null;
            if (srcType == WorkspaceModels.ContentSourceType.LOCAL) {
                Path src = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(instanceDir, asset.relativePath());
                assetRel = asset.category().targetDir() + "/" + id + "-" + WorkspaceStore.sanitizeFilename(asset.filename());
                Path dest = store.resolveAssetPath(assetRel);
                Files.createDirectories(dest.getParent());
                Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
            }
            if (existingItem != null && existingItem.assetRelPath() != null
                    && !existingItem.assetRelPath().equals(assetRel)) {
                dev.chiffonupdater.core.download.AtomicFileOps.deleteQuietly(store.resolveAssetPath(existingItem.assetRelPath()));
            }
            WorkspaceModels.WorkspaceExtraItem replacement = existingItem != null
                    ? new WorkspaceModels.WorkspaceExtraItem(
                            id, asset.category(), asset.relativePath(), asset.filename(),
                            srcType, assetRel, asset.sha256(), asset.sha512(), asset.sizeBytes(),
                            existingItem.optionalGroupId(), asset.modrinth(),
                            existingItem.displayName(), existingItem.optional(),
                            existingItem.optionalDefaultEnabled(), existingItem.optionalApplyMode(),
                            existingItem.archiveFormat(), existingItem.worldFolderName(),
                            existingItem.optionalRequires(), existingItem.optionalConflicts()
                    )
                    : new WorkspaceModels.WorkspaceExtraItem(
                            id, asset.category(), asset.relativePath(), asset.filename(),
                            srcType, assetRel, asset.sha256(), asset.sha512(), asset.sizeBytes(), null, asset.modrinth()
                    );
            if (existingIdx != null) {
                out.set(existingIdx, replacement);
            } else {
                idxByTargetLower.put(targetKey, out.size());
                out.add(replacement);
            }
        }
    }

    private static void copyDirectoryReadOnlyNoSymlinks(Path srcDir, Path destDir) throws IOException {
        Files.createDirectories(destDir);
        Files.walkFileTree(srcDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(dir)) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                Path rel = srcDir.relativize(dir);
                Files.createDirectories(destDir.resolve(rel));
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    return FileVisitResult.CONTINUE;
                }
                String relPosix = toForwardSlashRelative(srcDir, file);
                if (SensitiveFilePolicy.isHardBlockedSensitivePath(relPosix)) {
                    return FileVisitResult.CONTINUE;
                }
                Path dest = destDir.resolve(srcDir.relativize(file));
                Files.createDirectories(dest.getParent());
                Files.copy(file, dest, StandardCopyOption.REPLACE_EXISTING);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private record RawFileInfo(Path diskPath, String relativePath, String filename, long sizeBytes, String sha256, String sha512) {
    }

    private static final class ScannedModDraft {
        final String relativePath;
        final String filename;
        final String modId;
        final String displayName;
        final String version;
        final String sha256;
        final String sha512;
        final long sizeBytes;
        final ModSide inferredSide;
        final boolean serverOnly;
        final List<String> serverOnlyReasons;
        final boolean defaultSelected;
        final WorkspaceModels.ModrinthRef modrinth;
        final List<String> associatedConfigPaths;
        final ModLoaderType loaderType;
        final String sourceDescriptorPath;

        ScannedModDraft(
                String relativePath, String filename, String modId, String displayName, String version,
                String sha256, String sha512, long sizeBytes, ModSide inferredSide, boolean serverOnly,
                List<String> serverOnlyReasons, boolean defaultSelected, WorkspaceModels.ModrinthRef modrinth,
                List<String> associatedConfigPaths, ModLoaderType loaderType, String sourceDescriptorPath
        ) {
            this.relativePath = relativePath;
            this.filename = filename;
            this.modId = modId;
            this.displayName = displayName;
            this.version = version;
            this.sha256 = sha256;
            this.sha512 = sha512;
            this.sizeBytes = sizeBytes;
            this.inferredSide = inferredSide;
            this.serverOnly = serverOnly;
            this.serverOnlyReasons = serverOnlyReasons;
            this.defaultSelected = defaultSelected;
            this.modrinth = modrinth;
            this.associatedConfigPaths = associatedConfigPaths;
            this.loaderType = loaderType != null ? loaderType : ModLoaderType.UNKNOWN;
            this.sourceDescriptorPath = sourceDescriptorPath;
        }
    }

    private static List<RawFileInfo> scanFlatDir(
            Path instanceDir,
            String subDirName,
            String requiredSuffix,
            List<String> skippedSymlinks
    ) throws IOException {
        Path subDir = instanceDir.resolve(subDirName);
        if (!Files.isDirectory(subDir, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(subDir)) {
            return List.of();
        }
        List<Path> children = new ArrayList<>();
        try (var stream = Files.list(subDir)) {
            stream.forEach(children::add);
        }
        children.sort(Comparator.comparing(p -> p.getFileName().toString().toLowerCase(Locale.ROOT)));

        List<RawFileInfo> out = new ArrayList<>();
        for (Path p : children) {
            String rel = toForwardSlashRelative(instanceDir, p);
            if (Files.isSymbolicLink(p)) {
                skippedSymlinks.add(rel);
                continue;
            }
            if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            String name = p.getFileName().toString();
            if (requiredSuffix != null && !name.toLowerCase(Locale.ROOT).endsWith(requiredSuffix)) {
                continue;
            }
            if (SensitiveFilePolicy.isHardBlockedSensitivePath(rel)) {
                continue;
            }
            out.add(new RawFileInfo(p, rel, name, Files.size(p), HashUtil.sha256Hex(p), HashUtil.sha512Hex(p)));
        }
        return out;
    }

    private static List<Path> collectRegularFiles(Path instanceDir, Path dir, List<String> skippedSymlinks) throws IOException {
        List<Path> files = new ArrayList<>();
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(d)) {
                    skippedSymlinks.add(toForwardSlashRelative(instanceDir, d) + "/");
                    return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(file)) {
                    skippedSymlinks.add(toForwardSlashRelative(instanceDir, file));
                    return FileVisitResult.CONTINUE;
                }
                if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        files.sort(Comparator.comparing(p -> toForwardSlashRelative(instanceDir, p).toLowerCase(Locale.ROOT)));
        return files;
    }

    private String canonicalizeMatchedUrl(String rawUrl) {
        if (rawUrl == null || modrinthClient == null) {
            return rawUrl;
        }
        return modrinthClient.config().canonicalizeDownloadUrl(rawUrl);
    }

    private List<ScannedPackAsset> toScannedAssets(
            WorkspaceModels.ExtraItemCategory category,
            List<RawFileInfo> files,
            Map<String, ModrinthModels.HashMatch> mrMatches
    ) {
        List<ScannedPackAsset> out = new ArrayList<>(files.size());
        for (RawFileInfo f : files) {
            ModrinthModels.HashMatch match = mrMatches.get(f.sha512());
            WorkspaceModels.ModrinthRef ref = null;
            if (match != null && match.matchedFile() != null) {
                String slug = match.project() != null ? match.project().slug() : match.version().projectId();
                ref = new WorkspaceModels.ModrinthRef(
                        match.version().projectId(),
                        match.version().id(),
                        slug,
                        canonicalizeMatchedUrl(match.matchedFile().url())
                );
            }
            out.add(new ScannedPackAsset(category, f.relativePath(), f.filename(), f.sizeBytes(), f.sha256(), f.sha512(), ref));
        }
        return out;
    }

    private static List<String> detectServerIndicators(Path instanceDir) throws IOException {
        List<String> found = new ArrayList<>();
        for (String file : List.of("server.properties", "eula.txt", "banned-ips.json", "banned-players.json", "ops.json", "whitelist.json", "user_jvm_args.txt")) {
            if (Files.isRegularFile(instanceDir.resolve(file), LinkOption.NOFOLLOW_LINKS)) {
                found.add(file);
            }
        }
        if (Files.isDirectory(instanceDir.resolve("world"), LinkOption.NOFOLLOW_LINKS)) {
            found.add("world/");
        }
        for (String script : List.of("run.sh", "run.bat", "start.sh", "start.bat")) {
            if (Files.isRegularFile(instanceDir.resolve(script), LinkOption.NOFOLLOW_LINKS)) {
                found.add(script);
            }
        }
        try (var stream = Files.list(instanceDir)) {
            stream.forEach(p -> {
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    String lower = p.getFileName().toString().toLowerCase(Locale.ROOT);
                    if (lower.endsWith(".jar") && (lower.contains("server") || lower.startsWith("arclight")
                            || lower.startsWith("paper") || lower.startsWith("purpur") || lower.startsWith("spigot"))) {
                        found.add(p.getFileName().toString());
                    }
                }
            });
        }
        return found;
    }

    private static boolean detectClientMarkers(Path instanceDir) {
        for (String file : List.of("options.txt", "launcher_profiles.json", "hmclversion.cfg", "instance.cfg")) {
            if (Files.isRegularFile(instanceDir.resolve(file), LinkOption.NOFOLLOW_LINKS)) {
                return true;
            }
        }
        for (String dir : List.of("saves", "resourcepacks", "shaderpacks", "screenshots", "PCL")) {
            if (Files.isDirectory(instanceDir.resolve(dir), LinkOption.NOFOLLOW_LINKS)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isKnownServerOnlyMod(String modId, String filename) {
        String idLower = modId != null ? modId.toLowerCase(Locale.ROOT) : "";
        String fileLower = filename != null ? filename.toLowerCase(Locale.ROOT) : "";
        if (KNOWN_SERVER_ONLY_MOD_IDS.contains(idLower)) {
            return true;
        }
        return fileLower.contains("-server.jar") || fileLower.contains("_server.jar")
                || fileLower.contains("serveronly") || fileLower.contains("server-only")
                || idLower.endsWith("_server") || idLower.endsWith("-server");
    }

    private static String findAssociatedModId(String configRelPath, Map<String, ScannedModDraft> modByNormId) {
        if (!configRelPath.toLowerCase(Locale.ROOT).startsWith("config/")) {
            return null;
        }
        String sub = configRelPath.substring("config/".length());
        int slash = sub.indexOf('/');
        if (slash > 0) {
            String topDir = normalizeModKey(sub.substring(0, slash));
            ScannedModDraft direct = modByNormId.get(topDir);
            if (direct != null) {
                return direct.modId;
            }
        }
        String fileName = slash >= 0 ? sub.substring(sub.lastIndexOf('/') + 1) : sub;
        String baseName = stripExt(fileName).toLowerCase(Locale.ROOT);
        String normBase = normalizeModKey(baseName);

        ScannedModDraft exact = modByNormId.get(normBase);
        if (exact != null) {
            return exact.modId;
        }
        // Prefix match: e.g. config/sodium-options.json or config/jei-client.toml -> longest matching modId wins
        ScannedModDraft best = null;
        int bestLen = 0;
        for (ScannedModDraft mod : modByNormId.values()) {
            String mid = mod.modId.toLowerCase(Locale.ROOT);
            if (mid.length() < 3) {
                continue;
            }
            if (baseName.equals(mid)
                    || baseName.startsWith(mid + "-")
                    || baseName.startsWith(mid + "_")
                    || baseName.startsWith(mid + ".")) {
                if (mid.length() > bestLen) {
                    best = mod;
                    bestLen = mid.length();
                }
            }
        }
        return best != null ? best.modId : null;
    }

    private static String normalizeModKey(String raw) {
        if (raw == null) return "";
        return raw.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
    }

    private static String stripExt(String filename) {
        int dot = filename.lastIndexOf('.');
        return dot > 0 ? filename.substring(0, dot) : filename;
    }

    private static String toForwardSlashRelative(Path root, Path target) {
        Path rel = root.relativize(target);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rel.getNameCount(); i++) {
            if (i > 0) sb.append('/');
            sb.append(rel.getName(i).toString());
        }
        return Normalizer.normalize(sb.toString(), Normalizer.Form.NFC);
    }
}
