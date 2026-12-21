package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.mod.UniversalModMetadata;
import dev.chiffonupdater.core.mod.UniversalModMetadataParser;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthModels;
import dev.chiffonupdater.core.packwiz.GlobPathMatcher;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;

/**
 * Two-stage standard modpack analyzer and importer supporting strictly:
 * <ol>
 *   <li>Modrinth {@code .mrpack} ({@code modrinth.index.json} + {@code overrides/} / {@code client-overrides/})</li>
 *   <li>Prism Launcher {@code .zip} ({@code mmc-pack.json} + {@code .minecraft/} or {@code minecraft/})</li>
 *   <li>CurseForge {@code .zip} ({@code manifest.json} with {@code manifestType=minecraftModpack} + {@code overrides/})</li>
 * </ol>
 *
 * <p>Security &amp; resource guarantees:
 * <ul>
 *   <li>Never loads full archive into heap; operates on a streamed temp file and cleans up reliably</li>
 *   <li>Strict Zip Slip guard on every entry (rejects {@code ..}, leading slashes, drive letters, symlink escapes)</li>
 *   <li>Strict Zip Bomb guard based on actual decompressed stream bytes (never trusts {@code ZipEntry.getSize()})</li>
 *   <li>Applies {@link WorkspaceIgnoreRules} &amp; {@link SensitiveFilePolicy} so personal/sensitive files are never imported</li>
 *   <li>Graceful Modrinth SHA-512 degradation on network/timeout errors</li>
 *   <li>Bounded preview session cache with TTL expiry and explicit cleanup on commit/cancel</li>
 * </ul>
 */
public final class ModpackImportService implements AutoCloseable {
    public static final int DEFAULT_MAX_ZIP_ENTRIES = 30_000;
    public static final long DEFAULT_MAX_SINGLE_ENTRY_BYTES = 2L * 1024L * 1024L * 1024L;
    public static final long DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES = 8L * 1024L * 1024L * 1024L;
    public static final Duration DEFAULT_PREVIEW_TTL = Duration.ofMinutes(20);
    public static final int DEFAULT_MAX_ACTIVE_PREVIEWS = 3;
    private static final int MAX_METADATA_JSON_BYTES = 16 * 1024 * 1024;

    private static final Pattern MODRINTH_CDN_PATH_PATTERN = Pattern.compile(
            "^https://cdn\\.modrinth\\.com/data/([A-Za-z0-9_-]+)/versions/([A-Za-z0-9_-]+)/.+",
            Pattern.CASE_INSENSITIVE
    );

    private static final Set<String> EXTRA_DIR_NAMES = Set.of(
            "tacz", "kubejs", "defaultconfigs", "fancymenu_data", "openloader", "global_packs", "scripts", "datapacks"
    );

    public enum ModpackFormat {
        MRPACK("mrpack", "Modrinth 整合包 (.mrpack)"),
        PRISM("prism", "Prism Launcher 导出包"),
        CURSEFORGE("curseforge", "CurseForge 导出包");

        private final String wireValue;
        private final String displayLabel;

        ModpackFormat(String wireValue, String displayLabel) {
            this.wireValue = wireValue;
            this.displayLabel = displayLabel;
        }

        public String wireValue() {
            return wireValue;
        }

        public String displayLabel() {
            return displayLabel;
        }
    }

    public static final class ModpackImportException extends IllegalArgumentException {
        private final String errorCode;
        private final int httpStatus;

        public ModpackImportException(int httpStatus, String errorCode, String message) {
            super(message);
            this.httpStatus = httpStatus;
            this.errorCode = errorCode;
        }

        public String errorCode() {
            return errorCode;
        }

        public int httpStatus() {
            return httpStatus;
        }
    }

    public record CommitOverrides(
            String conflictMode,
            String mcVersion,
            String loaderType,
            String loaderVersion,
            Integer javaMajor,
            String packName
    ) {
    }

    public record AnalyzeReport(
            String previewId,
            ModpackFormat format,
            String packName,
            String packVersion,
            String mcVersion,
            ModLoaderType loaderType,
            String loaderVersion,
            int suggestedJavaMajor,
            int totalFilesCount,
            int modrinthOffloadCount,
            long modrinthOffloadBytes,
            int selfHostedCount,
            long selfHostedBytes,
            int modsCount,
            int optionalModsCount,
            int configsCount,
            int resourcePacksCount,
            int shaderPacksCount,
            int extraDirsCount,
            int ignoredFilesCount,
            int unbundledCurseforgeModCount,
            boolean modrinthLookupDegraded,
            String modrinthLookupWarning,
            boolean existingWorkspaceHasContent,
            int existingModsCount,
            int existingConfigsCount,
            int existingExtraItemsCount,
            List<String> warnings
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> env = new LinkedHashMap<>();
            env.put("mc_version", WorkspaceModels.strOrNull(mcVersion));
            env.put("loader_type", new JsonValue.JsonString(loaderType.jsonValue()));
            env.put("loader_version", new JsonValue.JsonString(loaderVersion != null ? loaderVersion : ""));
            env.put("suggested_java_major", JsonValue.JsonNumber.of(suggestedJavaMajor));

            Map<String, JsonValue> sum = new LinkedHashMap<>();
            sum.put("total_files_count", JsonValue.JsonNumber.of(totalFilesCount));
            sum.put("modrinth_offload_count", JsonValue.JsonNumber.of(modrinthOffloadCount));
            sum.put("modrinth_offload_bytes", JsonValue.JsonNumber.of(modrinthOffloadBytes));
            sum.put("self_hosted_count", JsonValue.JsonNumber.of(selfHostedCount));
            sum.put("self_hosted_bytes", JsonValue.JsonNumber.of(selfHostedBytes));
            sum.put("mods_count", JsonValue.JsonNumber.of(modsCount));
            sum.put("optional_mods_count", JsonValue.JsonNumber.of(optionalModsCount));
            sum.put("configs_count", JsonValue.JsonNumber.of(configsCount));
            sum.put("resourcepacks_count", JsonValue.JsonNumber.of(resourcePacksCount));
            sum.put("shaderpacks_count", JsonValue.JsonNumber.of(shaderPacksCount));
            sum.put("extra_dirs_count", JsonValue.JsonNumber.of(extraDirsCount));
            sum.put("ignored_files_count", JsonValue.JsonNumber.of(ignoredFilesCount));

            Map<String, JsonValue> root = new LinkedHashMap<>();
            root.put("preview_id", new JsonValue.JsonString(previewId));
            root.put("format", new JsonValue.JsonString(format.wireValue()));
            root.put("format_label", new JsonValue.JsonString(format.displayLabel()));
            root.put("pack_name", WorkspaceModels.strOrNull(packName));
            root.put("pack_version", WorkspaceModels.strOrNull(packVersion));
            root.put("environment", new JsonValue.JsonObject(env));
            root.put("summary", new JsonValue.JsonObject(sum));
            root.put("unbundled_curseforge_mod_count", JsonValue.JsonNumber.of(unbundledCurseforgeModCount));
            root.put("modrinth_lookup_degraded", new JsonValue.JsonBoolean(modrinthLookupDegraded));
            root.put("modrinth_lookup_warning", WorkspaceModels.strOrNull(modrinthLookupWarning));
            root.put("existing_workspace_has_content", new JsonValue.JsonBoolean(existingWorkspaceHasContent));
            root.put("existing_mods_count", JsonValue.JsonNumber.of(existingModsCount));
            root.put("existing_configs_count", JsonValue.JsonNumber.of(existingConfigsCount));
            root.put("existing_extra_items_count", JsonValue.JsonNumber.of(existingExtraItemsCount));
            root.put("warnings", WorkspaceModels.stringListJson(warnings));
            return new JsonValue.JsonObject(root);
        }
    }

    public record CommitResult(
            WorkspaceModels.WorkspaceState state,
            int modrinthOffloadCount,
            long modrinthOffloadBytes,
            int selfHostedCount,
            long selfHostedBytes,
            int unbundledCurseforgeModCount
    ) {
    }

    private record StagedModItem(
            String modId,
            String displayName,
            String version,
            String filename,
            ModSide side,
            WorkspaceModels.ContentSourceType sourceType,
            Path stagedFile,
            String sha256,
            String sha512,
            long sizeBytes,
            boolean optional,
            boolean optionalDefaultEnabled,
            boolean serverOnly,
            WorkspaceModels.ModrinthRef modrinth,
            ModLoaderType loaderType,
            String sourceDescriptorPath
    ) {
    }

    private record StagedConfigItem(
            String relativePath,
            Path stagedFile,
            String sha256,
            long sizeBytes,
            String ownerModId
    ) {
    }

    private record StagedExtraItem(
            WorkspaceModels.ExtraItemCategory category,
            String targetRelPath,
            String filename,
            WorkspaceModels.ContentSourceType sourceType,
            Path stagedFile,
            String sha256,
            String sha512,
            long sizeBytes,
            boolean optional,
            boolean optionalDefaultEnabled,
            WorkspaceModels.ModrinthRef modrinth
    ) {
    }

    private record StagedExtraDir(
            String dirName,
            Path stagedDir,
            int fileCount,
            long totalBytes,
            boolean denseSuggested
    ) {
    }

    private record PreviewSession(
            String previewId,
            Instant createdAt,
            Instant expiresAt,
            Path stagingRoot,
            AnalyzeReport report,
            List<StagedModItem> mods,
            List<StagedConfigItem> configs,
            List<StagedExtraItem> extraItems,
            List<StagedExtraDir> extraDirs
    ) {
    }

    private final Clock clock;
    private final int maxZipEntries;
    private final long maxSingleEntryBytes;
    private final long maxTotalUncompressedBytes;
    private final Duration previewTtl;
    private final int maxActivePreviews;
    private final ConcurrentHashMap<String, PreviewSession> sessions = new ConcurrentHashMap<>();

    public ModpackImportService() {
        this(
                Clock.systemUTC(),
                DEFAULT_MAX_ZIP_ENTRIES,
                DEFAULT_MAX_SINGLE_ENTRY_BYTES,
                DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
                DEFAULT_PREVIEW_TTL,
                DEFAULT_MAX_ACTIVE_PREVIEWS
        );
    }

    public ModpackImportService(
            Clock clock,
            int maxZipEntries,
            long maxSingleEntryBytes,
            long maxTotalUncompressedBytes,
            Duration previewTtl,
            int maxActivePreviews
    ) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.maxZipEntries = Math.max(1, maxZipEntries);
        this.maxSingleEntryBytes = Math.max(1024L, maxSingleEntryBytes);
        this.maxTotalUncompressedBytes = Math.max(1024L, maxTotalUncompressedBytes);
        this.previewTtl = previewTtl != null ? previewTtl : DEFAULT_PREVIEW_TTL;
        this.maxActivePreviews = Math.max(1, maxActivePreviews);
    }

    /**
     * Analyzes a streamed standard modpack archive and stages extracted self-hosted files into a bounded
     * preview directory pending user confirmation.
     */
    public AnalyzeReport analyzeArchive(
            Path archiveFile,
            String originalFilename,
            WorkspaceStore store,
            ModrinthApiClient modrinthClient
    ) throws IOException {
        Objects.requireNonNull(archiveFile, "archiveFile");
        Objects.requireNonNull(store, "store");
        pruneExpiredAndExcessSessions();

        WorkspaceModels.WorkspaceState existingWs = store.load();
        String previewId = "imp-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        Path stagingRoot = store.stagingDir().resolve("import-" + previewId).toAbsolutePath().normalize();
        Files.createDirectories(stagingRoot);

        boolean keepStaging = false;
        try (ZipFile zipFile = openZipSafely(archiveFile)) {
            // 1. Validate EVERY entry name for Zip Slip and count entries upfront before any extraction
            Map<String, ZipEntry> entriesByNormalizedName = new LinkedHashMap<>();
            Enumeration<? extends ZipEntry> enumeration = zipFile.entries();
            int entryCount = 0;
            while (enumeration.hasMoreElements()) {
                ZipEntry ze = enumeration.nextElement();
                entryCount++;
                if (entryCount > maxZipEntries) {
                    throw new ModpackImportException(
                            400,
                            "zip_bomb_detected",
                            "压缩包内文件数量超过安全上限（" + maxZipEntries + "），已中止解析。"
                    );
                }
                String normName = validateAndNormalizeZipEntryName(ze.getName());
                if (ze.isDirectory()) {
                    continue;
                }
                entriesByNormalizedName.put(normName, ze);
            }

            // 2. Detect supported standard format
            FormatDetection detected = detectStandardFormat(zipFile, entriesByNormalizedName);
            if (detected == null) {
                throw new ModpackImportException(
                        400,
                        "unsupported_modpack_format",
                        "未识别的压缩包格式。仅支持 Modrinth 整合包（.mrpack）、Prism Launcher 导出包或 CurseForge 导出包；"
                                + "如果是手动压缩的文件夹，请改用「导入本机游戏目录」或「手动填写」。"
                );
            }

            // 3. Parse format-specific metadata and extract allowed files with real-byte Zip Bomb accounting
            ByteBudget byteBudget = new ByteBudget(maxSingleEntryBytes, maxTotalUncompressedBytes);
            PreviewSession session = switch (detected.format) {
                case MRPACK -> analyzeMrpack(
                        previewId, stagingRoot, zipFile, entriesByNormalizedName, detected.prefix,
                        existingWs, modrinthClient, byteBudget
                );
                case PRISM -> analyzePrismPack(
                        previewId, stagingRoot, zipFile, entriesByNormalizedName, detected.prefix,
                        existingWs, modrinthClient, byteBudget
                );
                case CURSEFORGE -> analyzeCurseForgePack(
                        previewId, stagingRoot, zipFile, entriesByNormalizedName, detected.prefix,
                        existingWs, modrinthClient, byteBudget
                );
            };

            sessions.put(previewId, session);
            enforceMaxActivePreviews(previewId);
            keepStaging = true;
            return session.report();
        } finally {
            if (!keepStaging) {
                deleteDirectoryQuietly(stagingRoot);
            }
        }
    }

    /**
     * Commits a previously analyzed preview session into the workspace and immediately removes staging files.
     */
    public CommitResult commitPreview(
            String previewId,
            WorkspaceStore store,
            CommitOverrides overrides
    ) throws IOException {
        Objects.requireNonNull(store, "store");
        pruneExpiredAndExcessSessions();
        if (previewId == null || previewId.isBlank()) {
            throw new ModpackImportException(400, "missing_preview_id", "缺少导入预览标识 preview_id。");
        }
        PreviewSession session = sessions.remove(previewId.trim());
        if (session == null || !clock.instant().isBefore(session.expiresAt())) {
            if (session != null) {
                deleteDirectoryQuietly(session.stagingRoot());
            }
            throw new ModpackImportException(404, "preview_expired", "导入预览已过期或不存在，请重新上传整合包。");
        }

        try {
            boolean replaceMode = overrides != null && "replace".equalsIgnoreCase(overrides.conflictMode());
            WorkspaceModels.WorkspaceState current = store.load();
            List<Path> assetsToDeleteAfterSave = new ArrayList<>();

            List<WorkspaceModels.WorkspaceMod> nextMods = replaceMode
                    ? new ArrayList<>()
                    : new ArrayList<>(current.mods());
            Map<String, String> modIdToEntryId = new LinkedHashMap<>();
            Map<String, Integer> modIdxByFilenameLower = new LinkedHashMap<>();
            if (replaceMode) {
                for (WorkspaceModels.WorkspaceMod oldMod : current.mods()) {
                    if (oldMod.assetRelPath() != null) {
                        assetsToDeleteAfterSave.add(store.resolveAssetPath(oldMod.assetRelPath()));
                    }
                }
            } else {
                for (int i = 0; i < nextMods.size(); i++) {
                    WorkspaceModels.WorkspaceMod m = nextMods.get(i);
                    modIdToEntryId.putIfAbsent(normalizeModKey(m.modId()), m.id());
                    modIdxByFilenameLower.putIfAbsent(m.filename().toLowerCase(Locale.ROOT), i);
                }
            }

            for (StagedModItem sm : session.mods()) {
                String filenameKey = sm.filename().toLowerCase(Locale.ROOT);
                Integer existingIdx = modIdxByFilenameLower.get(filenameKey);
                WorkspaceModels.WorkspaceMod existingMod = existingIdx != null ? nextMods.get(existingIdx) : null;
                String entryId = existingMod != null
                        ? existingMod.id()
                        : "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);

                String assetRel = null;
                if (sm.sourceType() == WorkspaceModels.ContentSourceType.LOCAL) {
                    if (sm.stagedFile() == null || !Files.isRegularFile(sm.stagedFile(), LinkOption.NOFOLLOW_LINKS)) {
                        continue;
                    }
                    assetRel = "mods/" + entryId + "-" + WorkspaceStore.sanitizeFilename(sm.filename());
                    Path dest = store.resolveAssetPath(assetRel);
                    Files.createDirectories(dest.getParent());
                    Files.copy(sm.stagedFile(), dest, StandardCopyOption.REPLACE_EXISTING);
                }
                if (existingMod != null && existingMod.assetRelPath() != null
                        && !existingMod.assetRelPath().equals(assetRel)) {
                    assetsToDeleteAfterSave.add(store.resolveAssetPath(existingMod.assetRelPath()));
                }

                WorkspaceModels.WorkspaceMod wm = new WorkspaceModels.WorkspaceMod(
                        entryId,
                        sm.modId(),
                        sm.displayName(),
                        sm.version(),
                        sm.filename(),
                        sm.side(),
                        sm.sourceType(),
                        assetRel,
                        sm.sha256(),
                        sm.sha512(),
                        sm.sizeBytes(),
                        existingMod != null ? existingMod.optionalGroupId() : null,
                        sm.serverOnly(),
                        sm.modrinth(),
                        sm.optional(),
                        sm.optional() && sm.optionalDefaultEnabled(),
                        ApplyMode.RESTART,
                        List.of(),
                        List.of(),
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
            if (replaceMode) {
                for (WorkspaceModels.WorkspaceConfigEntry oldCfg : current.configs()) {
                    if (oldCfg.assetRelPath() != null) {
                        assetsToDeleteAfterSave.add(store.resolveAssetPath(oldCfg.assetRelPath()));
                    }
                }
            } else {
                for (WorkspaceModels.WorkspaceConfigEntry c : current.configs()) {
                    configsByPath.put(c.relativePath().toLowerCase(Locale.ROOT), c);
                }
            }

            for (StagedConfigItem sc : session.configs()) {
                if (sc.stagedFile() == null || !Files.isRegularFile(sc.stagedFile(), LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                String assetRel = "configs/" + sc.relativePath();
                Path dest = store.resolveAssetPath(assetRel);
                Files.createDirectories(dest.getParent());
                Files.copy(sc.stagedFile(), dest, StandardCopyOption.REPLACE_EXISTING);
                String linkedEntryId = sc.ownerModId() != null
                        ? modIdToEntryId.get(normalizeModKey(sc.ownerModId()))
                        : null;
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

            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = replaceMode
                    ? new ArrayList<>()
                    : new ArrayList<>(current.extraItems());
            Map<String, Integer> extraIdxByTarget = new LinkedHashMap<>();
            if (replaceMode) {
                for (WorkspaceModels.WorkspaceExtraItem oldEx : current.extraItems()) {
                    if (oldEx.assetRelPath() != null) {
                        assetsToDeleteAfterSave.add(store.resolveAssetPath(oldEx.assetRelPath()));
                    }
                }
            } else {
                for (int i = 0; i < nextExtras.size(); i++) {
                    WorkspaceModels.WorkspaceExtraItem ex = nextExtras.get(i);
                    if (ex.targetRelPath() != null) {
                        extraIdxByTarget.putIfAbsent(ex.targetRelPath().toLowerCase(Locale.ROOT), i);
                    }
                }
            }

            for (StagedExtraItem se : session.extraItems()) {
                String targetKey = se.targetRelPath().toLowerCase(Locale.ROOT);
                Integer existingIdx = extraIdxByTarget.get(targetKey);
                WorkspaceModels.WorkspaceExtraItem existingItem = existingIdx != null ? nextExtras.get(existingIdx) : null;
                String id = existingItem != null
                        ? existingItem.id()
                        : "item-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);

                String assetRel = null;
                if (se.sourceType() == WorkspaceModels.ContentSourceType.LOCAL) {
                    if (se.stagedFile() == null || !Files.isRegularFile(se.stagedFile(), LinkOption.NOFOLLOW_LINKS)) {
                        continue;
                    }
                    assetRel = se.category().targetDir() + "/" + id + "-" + WorkspaceStore.sanitizeFilename(se.filename());
                    Path dest = store.resolveAssetPath(assetRel);
                    Files.createDirectories(dest.getParent());
                    Files.copy(se.stagedFile(), dest, StandardCopyOption.REPLACE_EXISTING);
                }
                if (existingItem != null && existingItem.assetRelPath() != null
                        && !existingItem.assetRelPath().equals(assetRel)) {
                    assetsToDeleteAfterSave.add(store.resolveAssetPath(existingItem.assetRelPath()));
                }

                WorkspaceModels.WorkspaceExtraItem item = new WorkspaceModels.WorkspaceExtraItem(
                        id,
                        se.category(),
                        se.targetRelPath(),
                        se.filename(),
                        se.sourceType(),
                        assetRel,
                        se.sha256(),
                        se.sha512(),
                        se.sizeBytes(),
                        existingItem != null ? existingItem.optionalGroupId() : null,
                        se.modrinth(),
                        se.filename(),
                        se.optional(),
                        se.optional() && se.optionalDefaultEnabled(),
                        se.category().toOptionalCategory().defaultApplyMode(),
                        "raw",
                        null,
                        List.of(),
                        List.of()
                );
                if (existingIdx != null) {
                    nextExtras.set(existingIdx, item);
                } else {
                    extraIdxByTarget.put(targetKey, nextExtras.size());
                    nextExtras.add(item);
                }
            }

            Map<String, WorkspaceModels.DenseDirectoryEntry> denseByName = new LinkedHashMap<>();
            if (replaceMode) {
                for (WorkspaceModels.DenseDirectoryEntry oldDense : current.denseDirectories()) {
                    if (oldDense.assetRelPath() != null) {
                        assetsToDeleteAfterSave.add(store.resolveAssetPath(oldDense.assetRelPath()));
                    }
                }
            } else {
                for (WorkspaceModels.DenseDirectoryEntry d : current.denseDirectories()) {
                    denseByName.put(d.dirName().toLowerCase(Locale.ROOT), d);
                }
            }

            for (StagedExtraDir dir : session.extraDirs()) {
                if (dir.stagedDir() == null || !Files.isDirectory(dir.stagedDir(), LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                String assetRel = "extra-dirs/" + dir.dirName();
                Path destSub = store.resolveAssetPath(assetRel);
                if (replaceMode) {
                    deleteDirectoryQuietly(destSub);
                }
                copyDirectoryNoSymlinks(dir.stagedDir(), destSub);
                denseByName.put(dir.dirName().toLowerCase(Locale.ROOT), new WorkspaceModels.DenseDirectoryEntry(
                        dir.dirName(),
                        dir.fileCount(),
                        dir.totalBytes(),
                        dir.denseSuggested(),
                        "config/" + dir.dirName() + ".zip",
                        dir.dirName(),
                        assetRel
                ));
            }

            AnalyzeReport rep = session.report();
            String nextMc = (overrides != null && overrides.mcVersion() != null && !overrides.mcVersion().isBlank())
                    ? overrides.mcVersion().trim()
                    : (rep.mcVersion() != null && !rep.mcVersion().isBlank() ? rep.mcVersion() : current.pack().mcVersion());
            ModLoaderType parsedOverrideLoader = (overrides != null && overrides.loaderType() != null && !overrides.loaderType().isBlank())
                    ? ModLoaderType.parse(overrides.loaderType())
                    : ModLoaderType.UNKNOWN;
            ModLoaderType nextLoader = parsedOverrideLoader != ModLoaderType.UNKNOWN ? parsedOverrideLoader : rep.loaderType();
            String nextLoaderVer = (overrides != null && overrides.loaderVersion() != null)
                    ? overrides.loaderVersion().trim()
                    : rep.loaderVersion();
            if (nextLoader == ModLoaderType.VANILLA) {
                nextLoaderVer = "";
            }
            Integer nextJava = (overrides != null && overrides.javaMajor() != null && overrides.javaMajor() > 0)
                    ? overrides.javaMajor()
                    : current.pack().javaMajor();
            String nextPackName = current.pack().name();
            if (overrides != null && overrides.packName() != null && !overrides.packName().isBlank()) {
                nextPackName = overrides.packName().trim();
            } else if ("My Modpack".equals(current.pack().name()) && rep.packName() != null && !rep.packName().isBlank()) {
                nextPackName = rep.packName().trim();
            }

            WorkspaceModels.PackMetadata nextPack = new WorkspaceModels.PackMetadata(
                    nextPackName,
                    current.pack().packId(),
                    current.pack().version(),
                    current.pack().channel(),
                    nextMc,
                    nextLoader,
                    nextLoaderVer,
                    nextJava,
                    current.pack().maintainer(),
                    current.pack().announcementTitle(),
                    current.pack().announcementBody()
            );

            WorkspaceModels.WorkspaceState saved = store.update(ws -> new WorkspaceModels.WorkspaceState(
                    ws.schemaVersion(),
                    ws.updatedAt(),
                    ws.setup(),
                    nextPack,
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

            for (Path stale : assetsToDeleteAfterSave) {
                if (Files.isDirectory(stale, LinkOption.NOFOLLOW_LINKS)) {
                    deleteDirectoryQuietly(stale);
                } else {
                    AtomicFileOps.deleteQuietly(stale);
                }
            }

            return new CommitResult(
                    saved,
                    rep.modrinthOffloadCount(),
                    rep.modrinthOffloadBytes(),
                    rep.selfHostedCount(),
                    rep.selfHostedBytes(),
                    rep.unbundledCurseforgeModCount()
            );
        } finally {
            deleteDirectoryQuietly(session.stagingRoot());
        }
    }

    /**
     * Cancels a preview session and immediately removes its temporary staging directory.
     */
    public boolean cancelPreview(String previewId) {
        pruneExpiredAndExcessSessions();
        if (previewId == null || previewId.isBlank()) {
            return false;
        }
        PreviewSession removed = sessions.remove(previewId.trim());
        if (removed != null) {
            deleteDirectoryQuietly(removed.stagingRoot());
            return true;
        }
        return false;
    }

    public int activePreviewCount() {
        pruneExpiredAndExcessSessions();
        return sessions.size();
    }

    @Override
    public void close() {
        for (PreviewSession s : sessions.values()) {
            deleteDirectoryQuietly(s.stagingRoot());
        }
        sessions.clear();
    }

    // ==================== Format Analysis ====================

    private record FormatDetection(ModpackFormat format, String prefix) {
    }

    private FormatDetection detectStandardFormat(ZipFile zipFile, Map<String, ZipEntry> entries) throws IOException {
        // Priority 1: .mrpack (root modrinth.index.json)
        if (entries.containsKey("modrinth.index.json")) {
            return new FormatDetection(ModpackFormat.MRPACK, "");
        }
        // Priority 2: Prism Launcher (root mmc-pack.json or single top-level folder <dir>/mmc-pack.json)
        if (entries.containsKey("mmc-pack.json")) {
            return new FormatDetection(ModpackFormat.PRISM, "");
        }
        String singleTopPrefix = findSingleTopLevelFolderPrefix(entries.keySet());
        if (singleTopPrefix != null && entries.containsKey(singleTopPrefix + "mmc-pack.json")) {
            return new FormatDetection(ModpackFormat.PRISM, singleTopPrefix);
        }
        // Priority 3: CurseForge (root manifest.json with manifestType == minecraftModpack)
        ZipEntry cfRoot = entries.get("manifest.json");
        if (cfRoot != null && isCurseForgeManifest(zipFile, cfRoot)) {
            return new FormatDetection(ModpackFormat.CURSEFORGE, "");
        }
        if (singleTopPrefix != null) {
            ZipEntry cfNested = entries.get(singleTopPrefix + "manifest.json");
            if (cfNested != null && isCurseForgeManifest(zipFile, cfNested)) {
                return new FormatDetection(ModpackFormat.CURSEFORGE, singleTopPrefix);
            }
        }
        return null;
    }

    private boolean isCurseForgeManifest(ZipFile zipFile, ZipEntry entry) throws IOException {
        try {
            byte[] raw = readEntryBytesBounded(zipFile, entry, MAX_METADATA_JSON_BYTES);
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(raw);
            JsonValue mt = obj.get("manifestType");
            return mt instanceof JsonValue.JsonString s && "minecraftModpack".equalsIgnoreCase(s.value().trim());
        } catch (JsonParseException | IllegalArgumentException e) {
            return false;
        }
    }

    private PreviewSession analyzeMrpack(
            String previewId,
            Path stagingRoot,
            ZipFile zipFile,
            Map<String, ZipEntry> entries,
            String prefix,
            WorkspaceModels.WorkspaceState existingWs,
            ModrinthApiClient modrinthClient,
            ByteBudget byteBudget
    ) throws IOException {
        ZipEntry idxEntry = entries.get(prefix + "modrinth.index.json");
        byte[] rawIdx = readEntryBytesBounded(zipFile, idxEntry, MAX_METADATA_JSON_BYTES);
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawIdx);
        } catch (JsonParseException e) {
            throw new ModpackImportException(400, "invalid_mrpack", "modrinth.index.json 不是合法的 JSON：" + e.getMessage());
        }

        String packName = optStr(root, "name", null);
        String packVersion = optStr(root, "versionId", null);

        String mcVersion = "1.21.1";
        ModLoaderType loaderType = ModLoaderType.VANILLA;
        String loaderVersion = "";
        if (root.get("dependencies") instanceof JsonValue.JsonObject deps) {
            String mc = optStr(deps, "minecraft", null);
            if (mc != null) {
                mcVersion = mc;
            }
            if (optStr(deps, "neoforge", null) != null) {
                loaderType = ModLoaderType.NEOFORGE;
                loaderVersion = optStr(deps, "neoforge", "");
            } else if (optStr(deps, "forge", null) != null) {
                loaderType = ModLoaderType.FORGE;
                loaderVersion = optStr(deps, "forge", "");
            } else if (optStr(deps, "fabric-loader", null) != null) {
                loaderType = ModLoaderType.FABRIC;
                loaderVersion = optStr(deps, "fabric-loader", "");
            }
        }

        List<StagedModItem> mods = new ArrayList<>();
        List<StagedExtraItem> extraItems = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        int ignoredCount = 0;

        if (root.get("files") instanceof JsonValue.JsonArray filesArr) {
            for (int i = 0; i < filesArr.size(); i++) {
                if (!(filesArr.get(i) instanceof JsonValue.JsonObject fObj)) {
                    continue;
                }
                String relPathRaw = optStr(fObj, "path", null);
                if (relPathRaw == null) {
                    continue;
                }
                String relPath;
                try {
                    relPath = validateAndNormalizeZipEntryName(relPathRaw);
                } catch (ModpackImportException badPath) {
                    ignoredCount++;
                    continue;
                }

                String envClient = "required";
                String envServer = "required";
                if (fObj.get("env") instanceof JsonValue.JsonObject envObj) {
                    envClient = optStr(envObj, "client", "required").toLowerCase(Locale.ROOT);
                    envServer = optStr(envObj, "server", "required").toLowerCase(Locale.ROOT);
                }
                if ("unsupported".equals(envClient)) {
                    ignoredCount++;
                    continue;
                }
                boolean isOptional = "optional".equals(envClient);
                ModSide side = "unsupported".equals(envServer) ? ModSide.CLIENT : ModSide.BOTH;

                WorkspaceIgnoreRules.IgnoreEvaluation eval = WorkspaceIgnoreRules.evaluate(
                        relPath, existingWs.ignores().unignoredPaths(), existingWs.ignores().customPatterns()
                );
                if (eval.ignored()) {
                    ignoredCount++;
                    continue;
                }

                String sha512 = null;
                if (fObj.get("hashes") instanceof JsonValue.JsonObject hashesObj) {
                    String h512 = optStr(hashesObj, "sha512", null);
                    if (h512 != null && HashUtil.isValidSha512Hex(h512)) {
                        sha512 = h512.toLowerCase(Locale.ROOT);
                    }
                }
                long fileSize = optLong(fObj, "fileSize", 0L);
                String downloadUrl = selectMrpackDownloadUrl(fObj.get("downloads"));
                if (downloadUrl == null || sha512 == null) {
                    warnings.add("跳过缺少官方下载链接或 SHA-512 校验的条目：" + relPath);
                    ignoredCount++;
                    continue;
                }

                WorkspaceModels.ModrinthRef mrRef = buildMrpackModrinthRef(downloadUrl, relPath);
                String filename = extractFileName(relPath);
                String lowerRel = relPath.toLowerCase(Locale.ROOT);

                if (lowerRel.startsWith("mods/") && !relPath.substring("mods/".length()).contains("/")) {
                    String baseModId = stripExt(filename).toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "_");
                    if (baseModId.isBlank()) baseModId = "mod";
                    mods.add(new StagedModItem(
                            baseModId,
                            stripExt(filename),
                            "",
                            filename,
                            side,
                            WorkspaceModels.ContentSourceType.MODRINTH,
                            null,
                            null,
                            sha512,
                            fileSize,
                            isOptional,
                            isOptional,
                            false,
                            mrRef,
                            loaderType,
                            null
                    ));
                } else if (lowerRel.startsWith("resourcepacks/") && !relPath.substring("resourcepacks/".length()).contains("/")) {
                    extraItems.add(new StagedExtraItem(
                            WorkspaceModels.ExtraItemCategory.RESOURCEPACK,
                            relPath,
                            filename,
                            WorkspaceModels.ContentSourceType.MODRINTH,
                            null,
                            null,
                            sha512,
                            fileSize,
                            isOptional,
                            isOptional,
                            mrRef
                    ));
                } else if (lowerRel.startsWith("shaderpacks/") && !relPath.substring("shaderpacks/".length()).contains("/")) {
                    extraItems.add(new StagedExtraItem(
                            WorkspaceModels.ExtraItemCategory.SHADERPACK,
                            relPath,
                            filename,
                            WorkspaceModels.ContentSourceType.MODRINTH,
                            null,
                            null,
                            sha512,
                            fileSize,
                            isOptional,
                            isOptional,
                            mrRef
                    ));
                } else {
                    warnings.add("忽略非标准目录的远程索引文件：" + relPath);
                    ignoredCount++;
                }
            }
        }

        // Extract overrides/ then client-overrides/ (client-overrides takes precedence)
        Path overridesRoot = stagingRoot.resolve("overrides");
        Files.createDirectories(overridesRoot);
        int overrideIgnored = extractPrefixedEntries(
                zipFile, entries, prefix + "overrides/", overridesRoot, existingWs.ignores(), byteBudget
        );
        overrideIgnored += extractPrefixedEntries(
                zipFile, entries, prefix + "client-overrides/", overridesRoot, existingWs.ignores(), byteBudget
        );
        ignoredCount += overrideIgnored;

        OverrideScanResult scanned = scanExtractedGameDirectory(overridesRoot, existingWs.ignores(), modrinthClient);
        ignoredCount += scanned.ignoredCount;
        mergeUniqueMods(mods, scanned.mods);
        mergeUniqueExtras(extraItems, scanned.extraItems);

        return buildPreviewSession(
                previewId, stagingRoot, ModpackFormat.MRPACK, packName, packVersion,
                mcVersion, loaderType, loaderVersion, mods, scanned.configs, extraItems, scanned.extraDirs,
                ignoredCount, 0, scanned.modrinthLookupDegraded, scanned.modrinthLookupWarning,
                existingWs, warnings
        );
    }

    private PreviewSession analyzePrismPack(
            String previewId,
            Path stagingRoot,
            ZipFile zipFile,
            Map<String, ZipEntry> entries,
            String prefix,
            WorkspaceModels.WorkspaceState existingWs,
            ModrinthApiClient modrinthClient,
            ByteBudget byteBudget
    ) throws IOException {
        ZipEntry mmcEntry = entries.get(prefix + "mmc-pack.json");
        byte[] rawMmc = readEntryBytesBounded(zipFile, mmcEntry, MAX_METADATA_JSON_BYTES);
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawMmc);
        } catch (JsonParseException e) {
            throw new ModpackImportException(400, "invalid_prism_pack", "mmc-pack.json 不是合法的 JSON：" + e.getMessage());
        }

        String packName = parseInstanceCfgName(zipFile, entries.get(prefix + "instance.cfg"));
        String mcVersion = "1.21.1";
        ModLoaderType loaderType = ModLoaderType.VANILLA;
        String loaderVersion = "";

        if (root.get("components") instanceof JsonValue.JsonArray comps) {
            for (int i = 0; i < comps.size(); i++) {
                if (!(comps.get(i) instanceof JsonValue.JsonObject comp)) {
                    continue;
                }
                String uid = optStr(comp, "uid", "").toLowerCase(Locale.ROOT);
                String ver = optStr(comp, "version", "");
                if ("net.minecraft".equals(uid) && !ver.isBlank()) {
                    mcVersion = ver;
                } else if ("net.neoforged".equals(uid)) {
                    loaderType = ModLoaderType.NEOFORGE;
                    loaderVersion = ver;
                } else if ("net.minecraftforge".equals(uid)) {
                    loaderType = ModLoaderType.FORGE;
                    loaderVersion = ver;
                } else if ("net.fabricmc.fabric-loader".equals(uid)) {
                    loaderType = ModLoaderType.FABRIC;
                    loaderVersion = ver;
                }
            }
        }

        // Detect .minecraft/ vs minecraft/ inside the Prism export
        String mcDirPrefix = prefix + ".minecraft/";
        boolean hasDotMc = hasEntriesWithPrefix(entries.keySet(), mcDirPrefix);
        if (!hasDotMc && hasEntriesWithPrefix(entries.keySet(), prefix + "minecraft/")) {
            mcDirPrefix = prefix + "minecraft/";
        }

        Path gameDirRoot = stagingRoot.resolve("game");
        Files.createDirectories(gameDirRoot);
        int ignoredCount = extractPrefixedEntries(
                zipFile, entries, mcDirPrefix, gameDirRoot, existingWs.ignores(), byteBudget
        );

        OverrideScanResult scanned = scanExtractedGameDirectory(gameDirRoot, existingWs.ignores(), modrinthClient);
        ignoredCount += scanned.ignoredCount;

        return buildPreviewSession(
                previewId, stagingRoot, ModpackFormat.PRISM, packName, null,
                mcVersion, loaderType, loaderVersion, scanned.mods, scanned.configs, scanned.extraItems, scanned.extraDirs,
                ignoredCount, 0, scanned.modrinthLookupDegraded, scanned.modrinthLookupWarning,
                existingWs, List.of()
        );
    }

    private PreviewSession analyzeCurseForgePack(
            String previewId,
            Path stagingRoot,
            ZipFile zipFile,
            Map<String, ZipEntry> entries,
            String prefix,
            WorkspaceModels.WorkspaceState existingWs,
            ModrinthApiClient modrinthClient,
            ByteBudget byteBudget
    ) throws IOException {
        ZipEntry mfEntry = entries.get(prefix + "manifest.json");
        byte[] rawMf = readEntryBytesBounded(zipFile, mfEntry, MAX_METADATA_JSON_BYTES);
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawMf);
        } catch (JsonParseException e) {
            throw new ModpackImportException(400, "invalid_curseforge_pack", "manifest.json 不是合法的 JSON：" + e.getMessage());
        }

        String packName = optStr(root, "name", null);
        String packVersion = optStr(root, "version", null);
        String mcVersion = "1.21.1";
        ModLoaderType loaderType = ModLoaderType.VANILLA;
        String loaderVersion = "";

        if (root.get("minecraft") instanceof JsonValue.JsonObject mcObj) {
            String ver = optStr(mcObj, "version", null);
            if (ver != null) {
                mcVersion = ver;
            }
            if (mcObj.get("modLoaders") instanceof JsonValue.JsonArray loadersArr) {
                String chosenId = null;
                for (int i = 0; i < loadersArr.size(); i++) {
                    if (loadersArr.get(i) instanceof JsonValue.JsonObject lo) {
                        String id = optStr(lo, "id", null);
                        if (id == null) continue;
                        boolean primary = lo.get("primary") instanceof JsonValue.JsonBoolean b && b.value();
                        if (chosenId == null || primary) {
                            chosenId = id;
                            if (primary) break;
                        }
                    }
                }
                if (chosenId != null) {
                    String lower = chosenId.toLowerCase(Locale.ROOT);
                    if (lower.startsWith("neoforge-")) {
                        loaderType = ModLoaderType.NEOFORGE;
                        loaderVersion = chosenId.substring("neoforge-".length());
                    } else if (lower.startsWith("forge-")) {
                        loaderType = ModLoaderType.FORGE;
                        loaderVersion = chosenId.substring("forge-".length());
                    } else if (lower.startsWith("fabric-")) {
                        loaderType = ModLoaderType.FABRIC;
                        loaderVersion = chosenId.substring("fabric-".length());
                    }
                }
            }
        }

        int unbundledCfCount = 0;
        if (root.get("files") instanceof JsonValue.JsonArray cfFiles) {
            for (int i = 0; i < cfFiles.size(); i++) {
                if (cfFiles.get(i) instanceof JsonValue.JsonObject) {
                    unbundledCfCount++;
                }
            }
        }

        String overridesDirRaw = optStr(root, "overrides", "overrides");
        String overridesDir = overridesDirRaw.replace('\\', '/');
        while (overridesDir.startsWith("/")) overridesDir = overridesDir.substring(1);
        while (overridesDir.endsWith("/")) overridesDir = overridesDir.substring(0, overridesDir.length() - 1);
        if (overridesDir.isBlank() || overridesDir.contains("..")) {
            overridesDir = "overrides";
        }

        Path overridesRoot = stagingRoot.resolve("overrides");
        Files.createDirectories(overridesRoot);
        int ignoredCount = extractPrefixedEntries(
                zipFile, entries, prefix + overridesDir + "/", overridesRoot, existingWs.ignores(), byteBudget
        );

        OverrideScanResult scanned = scanExtractedGameDirectory(overridesRoot, existingWs.ignores(), modrinthClient);
        ignoredCount += scanned.ignoredCount;

        return buildPreviewSession(
                previewId, stagingRoot, ModpackFormat.CURSEFORGE, packName, packVersion,
                mcVersion, loaderType, loaderVersion, scanned.mods, scanned.configs, scanned.extraItems, scanned.extraDirs,
                ignoredCount, unbundledCfCount, scanned.modrinthLookupDegraded, scanned.modrinthLookupWarning,
                existingWs, List.of()
        );
    }

    // ==================== Extracted Directory Scanner (Reuses SHA-512 Modrinth & Ignore Rules) ====================

    private record OverrideScanResult(
            List<StagedModItem> mods,
            List<StagedConfigItem> configs,
            List<StagedExtraItem> extraItems,
            List<StagedExtraDir> extraDirs,
            int ignoredCount,
            boolean modrinthLookupDegraded,
            String modrinthLookupWarning
    ) {
    }

    private record LocalExtractedFile(Path diskPath, String relPath, String filename, long size, String sha256, String sha512) {
    }

    private OverrideScanResult scanExtractedGameDirectory(
            Path rootDir,
            WorkspaceModels.WorkspaceIgnores ignores,
            ModrinthApiClient modrinthClient
    ) throws IOException {
        int ignoredCount = 0;
        List<LocalExtractedFile> rawMods = collectFlatFiles(rootDir, "mods", ".jar");
        List<LocalExtractedFile> rawRps = collectFlatFiles(rootDir, "resourcepacks", ".zip");
        List<LocalExtractedFile> rawSps = collectFlatFiles(rootDir, "shaderpacks", ".zip");

        Map<String, ModrinthModels.HashMatch> mrMatches = Map.of();
        boolean lookupDegraded = false;
        String lookupWarning = null;

        Set<String> allHashes = new LinkedHashSet<>();
        for (LocalExtractedFile f : rawMods) allHashes.add(f.sha512());
        for (LocalExtractedFile f : rawRps) allHashes.add(f.sha512());
        for (LocalExtractedFile f : rawSps) allHashes.add(f.sha512());

        if (!allHashes.isEmpty() && modrinthClient != null) {
            try {
                mrMatches = modrinthClient.lookupFilesBySha512(allHashes).matches();
            } catch (RuntimeException ex) {
                lookupDegraded = true;
                lookupWarning = "部分或全部模组未能连接 Modrinth 完成识别，已暂归为自托管（可在配置镜像后重试）。";
                mrMatches = Map.of();
            }
        }

        List<StagedModItem> mods = new ArrayList<>();
        Map<String, String> modIdByNormalized = new LinkedHashMap<>();

        for (LocalExtractedFile f : rawMods) {
            UniversalModMetadata parsed = UniversalModMetadataParser.parseJar(f.diskPath(), f.relPath(), false);
            ModrinthModels.HashMatch mrMatch = mrMatches.get(f.sha512());
            boolean hasDesc = !parsed.degradedFallback();
            String modId = hasDesc
                    ? parsed.modId()
                    : (mrMatch != null && mrMatch.project() != null ? mrMatch.project().slug() : stripExt(f.filename()));
            String displayName = hasDesc
                    ? parsed.displayName()
                    : (mrMatch != null && mrMatch.project() != null ? mrMatch.project().title() : f.filename());
            String version = (hasDesc && !parsed.version().isEmpty())
                    ? parsed.version()
                    : (mrMatch != null ? mrMatch.version().versionNumber() : parsed.version());

            ModSide side = parsed.toPackwizSide();
            boolean serverOnly = hasDesc && parsed.serverOnlyHint();
            if (mrMatch != null && mrMatch.project() != null) {
                if (mrMatch.project().isServerOnly()) {
                    serverOnly = true;
                    side = ModSide.SERVER;
                } else if (side == ModSide.BOTH) {
                    side = mrMatch.project().toModSide();
                }
            }
            if (serverOnly || side == ModSide.SERVER) {
                ignoredCount++;
                continue;
            }

            WorkspaceModels.ModrinthRef mrRef = null;
            if (mrMatch != null && mrMatch.matchedFile() != null) {
                String slug = mrMatch.project() != null ? mrMatch.project().slug() : mrMatch.version().projectId();
                String dlUrl = modrinthClient != null
                        ? modrinthClient.config().canonicalizeDownloadUrl(mrMatch.matchedFile().url())
                        : mrMatch.matchedFile().url();
                mrRef = new WorkspaceModels.ModrinthRef(
                        mrMatch.version().projectId(),
                        mrMatch.version().id(),
                        slug,
                        dlUrl
                );
            }

            WorkspaceModels.ContentSourceType srcType = mrRef != null
                    ? WorkspaceModels.ContentSourceType.MODRINTH
                    : WorkspaceModels.ContentSourceType.LOCAL;

            String lowerId = modId.toLowerCase(Locale.ROOT);
            mods.add(new StagedModItem(
                    lowerId,
                    displayName,
                    version,
                    f.filename(),
                    side,
                    srcType,
                    srcType == WorkspaceModels.ContentSourceType.LOCAL ? f.diskPath() : null,
                    f.sha256(),
                    f.sha512(),
                    f.size(),
                    false,
                    false,
                    false,
                    mrRef,
                    parsed.loaderType(),
                    hasDesc ? parsed.sourceDescriptorPath() : null
            ));
            modIdByNormalized.putIfAbsent(normalizeModKey(lowerId), lowerId);
        }

        List<StagedExtraItem> extraItems = new ArrayList<>();
        appendScannedExtraItems(extraItems, WorkspaceModels.ExtraItemCategory.RESOURCEPACK, rawRps, mrMatches, modrinthClient);
        appendScannedExtraItems(extraItems, WorkspaceModels.ExtraItemCategory.SHADERPACK, rawSps, mrMatches, modrinthClient);

        List<StagedConfigItem> configs = new ArrayList<>();
        Path configDir = rootDir.resolve("config");
        if (Files.isDirectory(configDir, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(configDir)) {
            List<Path> cfgFiles = collectAllRegularFiles(configDir);
            for (Path cf : cfgFiles) {
                String rel = toForwardSlashRelative(rootDir, cf);
                WorkspaceIgnoreRules.IgnoreEvaluation eval = WorkspaceIgnoreRules.evaluate(
                        rel, ignores.unignoredPaths(), ignores.customPatterns()
                );
                if (eval.ignored()) {
                    ignoredCount++;
                    continue;
                }
                if (SensitiveFilePolicy.checkSuspectedCredentialContent(cf) != null) {
                    ignoredCount++;
                    continue;
                }
                String ownerModId = findOwnerModId(rel, modIdByNormalized);
                configs.add(new StagedConfigItem(rel, cf, HashUtil.sha256Hex(cf), Files.size(cf), ownerModId));
            }
        }

        List<StagedExtraDir> extraDirs = new ArrayList<>();
        for (String dirName : EXTRA_DIR_NAMES) {
            Path sub = rootDir.resolve(dirName);
            if (!Files.isDirectory(sub, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(sub)) {
                continue;
            }
            List<Path> subFiles = collectAllRegularFiles(sub);
            if (subFiles.isEmpty()) {
                continue;
            }
            long totalBytes = 0L;
            for (Path sf : subFiles) {
                totalBytes += Files.size(sf);
            }
            extraDirs.add(new StagedExtraDir(
                    dirName,
                    sub,
                    subFiles.size(),
                    totalBytes,
                    subFiles.size() > LocalInstanceScanner.DEFAULT_DENSE_DIR_THRESHOLD
            ));
        }

        return new OverrideScanResult(mods, configs, extraItems, extraDirs, ignoredCount, lookupDegraded, lookupWarning);
    }

    private void appendScannedExtraItems(
            List<StagedExtraItem> out,
            WorkspaceModels.ExtraItemCategory category,
            List<LocalExtractedFile> files,
            Map<String, ModrinthModels.HashMatch> mrMatches,
            ModrinthApiClient modrinthClient
    ) {
        for (LocalExtractedFile f : files) {
            ModrinthModels.HashMatch match = mrMatches.get(f.sha512());
            WorkspaceModels.ModrinthRef mrRef = null;
            if (match != null && match.matchedFile() != null) {
                String slug = match.project() != null ? match.project().slug() : match.version().projectId();
                String dlUrl = modrinthClient != null
                        ? modrinthClient.config().canonicalizeDownloadUrl(match.matchedFile().url())
                        : match.matchedFile().url();
                mrRef = new WorkspaceModels.ModrinthRef(match.version().projectId(), match.version().id(), slug, dlUrl);
            }
            WorkspaceModels.ContentSourceType srcType = mrRef != null
                    ? WorkspaceModels.ContentSourceType.MODRINTH
                    : WorkspaceModels.ContentSourceType.LOCAL;
            out.add(new StagedExtraItem(
                    category,
                    f.relPath(),
                    f.filename(),
                    srcType,
                    srcType == WorkspaceModels.ContentSourceType.LOCAL ? f.diskPath() : null,
                    f.sha256(),
                    f.sha512(),
                    f.size(),
                    false,
                    false,
                    mrRef
            ));
        }
    }

    private PreviewSession buildPreviewSession(
            String previewId,
            Path stagingRoot,
            ModpackFormat format,
            String packName,
            String packVersion,
            String mcVersion,
            ModLoaderType loaderType,
            String loaderVersion,
            List<StagedModItem> mods,
            List<StagedConfigItem> configs,
            List<StagedExtraItem> extraItems,
            List<StagedExtraDir> extraDirs,
            int ignoredCount,
            int unbundledCfCount,
            boolean lookupDegraded,
            String lookupWarning,
            WorkspaceModels.WorkspaceState existingWs,
            List<String> extraWarnings
    ) {
        int mrCount = 0;
        long mrBytes = 0L;
        int selfCount = 0;
        long selfBytes = 0L;
        int optModsCount = 0;
        int rpCount = 0;
        int spCount = 0;

        for (StagedModItem m : mods) {
            if (m.optional()) {
                optModsCount++;
            }
            if (m.sourceType() == WorkspaceModels.ContentSourceType.MODRINTH) {
                mrCount++;
                mrBytes += Math.max(0L, m.sizeBytes());
            } else {
                selfCount++;
                selfBytes += Math.max(0L, m.sizeBytes());
            }
        }
        for (StagedExtraItem e : extraItems) {
            if (e.category() == WorkspaceModels.ExtraItemCategory.RESOURCEPACK) rpCount++;
            if (e.category() == WorkspaceModels.ExtraItemCategory.SHADERPACK) spCount++;
            if (e.sourceType() == WorkspaceModels.ContentSourceType.MODRINTH) {
                mrCount++;
                mrBytes += Math.max(0L, e.sizeBytes());
            } else {
                selfCount++;
                selfBytes += Math.max(0L, e.sizeBytes());
            }
        }
        for (StagedConfigItem c : configs) {
            selfCount++;
            selfBytes += Math.max(0L, c.sizeBytes());
        }
        for (StagedExtraDir d : extraDirs) {
            selfCount += d.fileCount();
            selfBytes += Math.max(0L, d.totalBytes());
        }

        int totalFiles = mrCount + selfCount;
        int existingMods = existingWs.mods().size();
        int existingCfgs = existingWs.configs().size();
        int existingExtras = existingWs.extraItems().size();
        boolean hasExisting = existingMods > 0 || existingCfgs > 0 || existingExtras > 0 || !existingWs.denseDirectories().isEmpty();

        List<String> warnings = new ArrayList<>(extraWarnings);
        if (lookupDegraded && lookupWarning != null) {
            warnings.add(lookupWarning);
        }

        Instant now = clock.instant();
        AnalyzeReport report = new AnalyzeReport(
                previewId,
                format,
                packName,
                packVersion,
                mcVersion,
                loaderType,
                loaderVersion != null ? loaderVersion : "",
                EnvironmentSpec.inferDefaultJavaMajor(mcVersion),
                totalFiles,
                mrCount,
                mrBytes,
                selfCount,
                selfBytes,
                mods.size(),
                optModsCount,
                configs.size(),
                rpCount,
                spCount,
                extraDirs.size(),
                ignoredCount,
                unbundledCfCount,
                lookupDegraded,
                lookupWarning,
                hasExisting,
                existingMods,
                existingCfgs,
                existingExtras,
                List.copyOf(warnings)
        );
        return new PreviewSession(
                previewId,
                now,
                now.plus(previewTtl),
                stagingRoot,
                report,
                List.copyOf(mods),
                List.copyOf(configs),
                List.copyOf(extraItems),
                List.copyOf(extraDirs)
        );
    }

    // ==================== Zip Safety & Extraction Helpers ====================

    private static ZipFile openZipSafely(Path archiveFile) throws IOException {
        try {
            return new ZipFile(archiveFile.toFile());
        } catch (ZipException ze) {
            throw new ModpackImportException(
                    400,
                    "invalid_zip",
                    "无法打开该压缩包（文件可能已损坏或不是标准 ZIP/.mrpack 格式）。"
            );
        }
    }

    static String validateAndNormalizeZipEntryName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            throw new ModpackImportException(400, "zip_slip_blocked", "压缩包包含空路径条目，已拦截。");
        }
        if (rawName.indexOf('\0') >= 0) {
            throw new ModpackImportException(400, "zip_slip_blocked", "压缩包路径包含非法空字符，已拦截。");
        }
        String normalized = rawName.replace('\\', '/');
        if (normalized.startsWith("/") || normalized.contains(":")) {
            throw new ModpackImportException(400, "zip_slip_blocked", "检测到越权绝对路径条目（Zip Slip），已拦截：" + rawName);
        }
        String[] parts = normalized.split("/");
        List<String> clean = new ArrayList<>(parts.length);
        for (String p : parts) {
            if (p.isEmpty() || ".".equals(p)) {
                continue;
            }
            if ("..".equals(p)) {
                throw new ModpackImportException(400, "zip_slip_blocked", "检测到路径穿越条目（Zip Slip），已拦截：" + rawName);
            }
            clean.add(p);
        }
        if (clean.isEmpty()) {
            return "";
        }
        return Normalizer.normalize(String.join("/", clean), Normalizer.Form.NFC);
    }

    private static final class ByteBudget {
        private final long maxSingleEntry;
        private final long maxTotal;
        private long totalRead;

        ByteBudget(long maxSingleEntry, long maxTotal) {
            this.maxSingleEntry = maxSingleEntry;
            this.maxTotal = maxTotal;
        }

        void consume(long entryBytesSoFar, int delta) {
            if (entryBytesSoFar > maxSingleEntry) {
                throw new ModpackImportException(400, "zip_bomb_detected", "压缩包内单个文件解压体积超过安全上限，已中止解析。");
            }
            totalRead += delta;
            if (totalRead > maxTotal) {
                throw new ModpackImportException(400, "zip_bomb_detected", "压缩包总解压体积超过安全上限，疑似 Zip Bomb，已中止解析。");
            }
        }
    }

    private int extractPrefixedEntries(
            ZipFile zipFile,
            Map<String, ZipEntry> entries,
            String prefix,
            Path targetRoot,
            WorkspaceModels.WorkspaceIgnores ignores,
            ByteBudget budget
    ) throws IOException {
        Path normRoot = targetRoot.toAbsolutePath().normalize();
        int ignoredCount = 0;
        byte[] buf = new byte[16 * 1024];

        for (Map.Entry<String, ZipEntry> e : entries.entrySet()) {
            String fullNorm = e.getKey();
            if (!fullNorm.startsWith(prefix)) {
                continue;
            }
            String rel = fullNorm.substring(prefix.length());
            if (rel.isEmpty()) {
                continue;
            }
            if (!shouldExtractGameRelativePath(rel)) {
                ignoredCount++;
                continue;
            }
            WorkspaceIgnoreRules.IgnoreEvaluation eval = WorkspaceIgnoreRules.evaluate(
                    rel, ignores.unignoredPaths(), ignores.customPatterns()
            );
            if (eval.ignored()) {
                ignoredCount++;
                continue;
            }

            Path targetFile = normRoot.resolve(rel).toAbsolutePath().normalize();
            if (!targetFile.startsWith(normRoot)) {
                throw new ModpackImportException(400, "zip_slip_blocked", "检测到解压路径逃逸（Zip Slip），已拦截：" + rel);
            }
            Files.createDirectories(targetFile.getParent());
            long entryBytes = 0L;
            try (InputStream in = zipFile.getInputStream(e.getValue()); OutputStream out = Files.newOutputStream(targetFile)) {
                int n;
                while ((n = in.read(buf)) != -1) {
                    entryBytes += n;
                    budget.consume(entryBytes, n);
                    out.write(buf, 0, n);
                }
            }
        }
        return ignoredCount;
    }

    private static boolean shouldExtractGameRelativePath(String rel) {
        String lower = rel.toLowerCase(Locale.ROOT);
        if (lower.startsWith("mods/") && lower.endsWith(".jar") && !lower.substring("mods/".length()).contains("/")) {
            return true;
        }
        if (lower.startsWith("resourcepacks/") && lower.endsWith(".zip") && !lower.substring("resourcepacks/".length()).contains("/")) {
            return true;
        }
        if (lower.startsWith("shaderpacks/") && lower.endsWith(".zip") && !lower.substring("shaderpacks/".length()).contains("/")) {
            return true;
        }
        if (lower.startsWith("config/")) {
            return true;
        }
        int slash = lower.indexOf('/');
        if (slash > 0) {
            String topDir = lower.substring(0, slash);
            return EXTRA_DIR_NAMES.contains(topDir);
        }
        return false;
    }

    private static byte[] readEntryBytesBounded(ZipFile zipFile, ZipEntry entry, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        long total = 0L;
        try (InputStream in = zipFile.getInputStream(entry)) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new ModpackImportException(400, "zip_bomb_detected", "整合包清单文件体积异常，已中止解析。");
                }
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static String parseInstanceCfgName(ZipFile zipFile, ZipEntry cfgEntry) {
        if (cfgEntry == null) return null;
        try {
            byte[] raw = readEntryBytesBounded(zipFile, cfgEntry, 256 * 1024);
            String text = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
            for (String line : text.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.startsWith("name=")) {
                    String val = trimmed.substring("name=".length()).trim();
                    if (!val.isBlank()) return val;
                }
            }
        } catch (IOException | RuntimeException ignored) {
        }
        return null;
    }

    private static String selectMrpackDownloadUrl(JsonValue downloadsVal) {
        if (!(downloadsVal instanceof JsonValue.JsonArray arr) || arr.isEmpty()) {
            return null;
        }
        String fallback = null;
        for (int i = 0; i < arr.size(); i++) {
            if (arr.get(i) instanceof JsonValue.JsonString s) {
                String u = s.value().trim();
                if (!u.toLowerCase(Locale.ROOT).startsWith("https://")) {
                    continue;
                }
                if (u.toLowerCase(Locale.ROOT).startsWith("https://cdn.modrinth.com/")) {
                    return u;
                }
                if (fallback == null) {
                    fallback = u;
                }
            }
        }
        return fallback;
    }

    private static WorkspaceModels.ModrinthRef buildMrpackModrinthRef(String downloadUrl, String relPath) {
        Matcher m = MODRINTH_CDN_PATH_PATTERN.matcher(downloadUrl);
        if (m.matches()) {
            String pid = m.group(1);
            String vid = m.group(2);
            return new WorkspaceModels.ModrinthRef(pid, vid, stripExt(extractFileName(relPath)), downloadUrl);
        }
        return new WorkspaceModels.ModrinthRef(null, null, stripExt(extractFileName(relPath)), downloadUrl);
    }

    private static void mergeUniqueMods(List<StagedModItem> base, List<StagedModItem> overrides) {
        Map<String, Integer> byFile = new LinkedHashMap<>();
        for (int i = 0; i < base.size(); i++) {
            byFile.put(base.get(i).filename().toLowerCase(Locale.ROOT), i);
        }
        for (StagedModItem m : overrides) {
            Integer idx = byFile.get(m.filename().toLowerCase(Locale.ROOT));
            if (idx != null) {
                base.set(idx, m);
            } else {
                byFile.put(m.filename().toLowerCase(Locale.ROOT), base.size());
                base.add(m);
            }
        }
    }

    private static void mergeUniqueExtras(List<StagedExtraItem> base, List<StagedExtraItem> overrides) {
        Map<String, Integer> byTarget = new LinkedHashMap<>();
        for (int i = 0; i < base.size(); i++) {
            byTarget.put(base.get(i).targetRelPath().toLowerCase(Locale.ROOT), i);
        }
        for (StagedExtraItem item : overrides) {
            Integer idx = byTarget.get(item.targetRelPath().toLowerCase(Locale.ROOT));
            if (idx != null) {
                base.set(idx, item);
            } else {
                byTarget.put(item.targetRelPath().toLowerCase(Locale.ROOT), base.size());
                base.add(item);
            }
        }
    }

    private static List<LocalExtractedFile> collectFlatFiles(Path rootDir, String subDirName, String suffix) throws IOException {
        Path sub = rootDir.resolve(subDirName);
        if (!Files.isDirectory(sub, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(sub)) {
            return List.of();
        }
        List<Path> children = new ArrayList<>();
        try (var stream = Files.list(sub)) {
            stream.forEach(children::add);
        }
        children.sort(Comparator.comparing(p -> p.getFileName().toString().toLowerCase(Locale.ROOT)));
        List<LocalExtractedFile> out = new ArrayList<>();
        for (Path p : children) {
            if (Files.isSymbolicLink(p) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            String name = p.getFileName().toString();
            if (!name.toLowerCase(Locale.ROOT).endsWith(suffix)) {
                continue;
            }
            String rel = toForwardSlashRelative(rootDir, p);
            if (SensitiveFilePolicy.isHardBlockedSensitivePath(rel)) {
                continue;
            }
            out.add(new LocalExtractedFile(p, rel, name, Files.size(p), HashUtil.sha256Hex(p), HashUtil.sha512Hex(p)));
        }
        return out;
    }

    private static List<Path> collectAllRegularFiles(Path dir) throws IOException {
        List<Path> files = new ArrayList<>();
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes attrs) {
                return Files.isSymbolicLink(d) ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (!Files.isSymbolicLink(file) && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        files.sort(Comparator.comparing(p -> p.toString().toLowerCase(Locale.ROOT)));
        return files;
    }

    private static void copyDirectoryNoSymlinks(Path srcDir, Path destDir) throws IOException {
        Files.createDirectories(destDir);
        Files.walkFileTree(srcDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(dir)) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                Files.createDirectories(destDir.resolve(srcDir.relativize(dir)));
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    return FileVisitResult.CONTINUE;
                }
                Path dest = destDir.resolve(srcDir.relativize(file));
                Files.createDirectories(dest.getParent());
                Files.copy(file, dest, StandardCopyOption.REPLACE_EXISTING);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private void pruneExpiredAndExcessSessions() {
        Instant now = clock.instant();
        List<String> expiredIds = new ArrayList<>();
        for (Map.Entry<String, PreviewSession> e : sessions.entrySet()) {
            if (!now.isBefore(e.getValue().expiresAt())) {
                expiredIds.add(e.getKey());
            }
        }
        for (String id : expiredIds) {
            PreviewSession removed = sessions.remove(id);
            if (removed != null) {
                deleteDirectoryQuietly(removed.stagingRoot());
            }
        }
    }

    private void enforceMaxActivePreviews(String keepId) {
        if (sessions.size() <= maxActivePreviews) {
            return;
        }
        List<PreviewSession> all = new ArrayList<>(sessions.values());
        all.sort(Comparator.comparing(PreviewSession::createdAt));
        int toRemove = sessions.size() - maxActivePreviews;
        for (PreviewSession s : all) {
            if (toRemove <= 0) break;
            if (s.previewId().equals(keepId)) continue;
            PreviewSession removed = sessions.remove(s.previewId());
            if (removed != null) {
                deleteDirectoryQuietly(removed.stagingRoot());
                toRemove--;
            }
        }
    }

    private static void deleteDirectoryQuietly(Path dir) {
        if (dir == null || !Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try {
            Files.walkFileTree(dir, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    AtomicFileOps.deleteQuietly(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path d, IOException exc) {
                    AtomicFileOps.deleteQuietly(d);
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException ignored) {
        }
    }

    private static String findSingleTopLevelFolderPrefix(Set<String> names) {
        String candidate = null;
        for (String name : names) {
            int slash = name.indexOf('/');
            if (slash <= 0) {
                return null;
            }
            String top = name.substring(0, slash + 1);
            if (candidate == null) {
                candidate = top;
            } else if (!candidate.equals(top)) {
                return null;
            }
        }
        return candidate;
    }

    private static boolean hasEntriesWithPrefix(Set<String> names, String prefix) {
        for (String n : names) {
            if (n.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static String findOwnerModId(String configRelPath, Map<String, String> modIdByNorm) {
        if (!configRelPath.toLowerCase(Locale.ROOT).startsWith("config/")) {
            return null;
        }
        String sub = configRelPath.substring("config/".length());
        int slash = sub.indexOf('/');
        if (slash > 0) {
            String topDir = normalizeModKey(sub.substring(0, slash));
            if (modIdByNorm.containsKey(topDir)) {
                return modIdByNorm.get(topDir);
            }
        }
        String fileName = slash >= 0 ? sub.substring(sub.lastIndexOf('/') + 1) : sub;
        String baseName = stripExt(fileName).toLowerCase(Locale.ROOT);
        String exact = modIdByNorm.get(normalizeModKey(baseName));
        if (exact != null) {
            return exact;
        }
        String best = null;
        int bestLen = 0;
        for (String mid : modIdByNorm.values()) {
            if (mid.length() < 3) continue;
            if (baseName.equals(mid) || baseName.startsWith(mid + "-") || baseName.startsWith(mid + "_") || baseName.startsWith(mid + ".")) {
                if (mid.length() > bestLen) {
                    best = mid;
                    bestLen = mid.length();
                }
            }
        }
        return best;
    }

    private static String extractFileName(String relPath) {
        int slash = relPath.lastIndexOf('/');
        return slash >= 0 ? relPath.substring(slash + 1) : relPath;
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

    private static String optStr(JsonValue.JsonObject obj, String key, String def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value().trim() : def;
    }

    private static long optLong(JsonValue.JsonObject obj, String key, long def) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asLongExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return def;
    }
}
